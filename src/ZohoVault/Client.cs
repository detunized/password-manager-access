// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

// Uncomment to deliberately make auth-flow requests look bot-like so the server demands a
// CAPTCHA on the lookup endpoint. Used to exercise WithCaptchaRetry / SolveCaptcha against
// the live server. Must NOT ship enabled.
//#define TRIGGER_CAPTCHA

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using OneOf;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.ZohoVault.Ui;
using R = PasswordManagerAccess.ZohoVault.Response;

namespace PasswordManagerAccess.ZohoVault
{
    using HttpCookies = Dictionary<string, string>;
    using HttpHeaders = Dictionary<string, string>;
    using PostParameters = Dictionary<string, object>;

    public static class Client
    {
        //
        // Public API
        //

        //
        // Single shot
        //

        public static Vault Open(Credentials credentials, Settings settings, IUi ui, ISecureStorage storage) =>
            Open(transport => Open(credentials, settings, ui, storage, transport));

        // OAuth 2.0 device-flow variant. Offloads the captcha/TOTP/trust to the interactive browser session.
        public static Vault Open(OAuthCredentials credentials, Settings settings, IUi ui, ISecureStorage storage) =>
            Open(transport => Open(credentials, settings, ui, storage, transport));

        // OAuth 2.0 Self Client (Client-Credentials grant). No user interaction.
        public static Vault Open(SelfClientCredentials credentials, Settings settings, ISecureStorage storage) =>
            Open(transport => Open(credentials, settings, storage, transport));

        //
        // LogIn, DownloadVault, LogOut sequence
        //

        // Username/password flow
        public static Session LogIn(Credentials credentials, IUi ui, ISecureStorage storage) =>
            LogIn(transport => LogIn(credentials, ui, storage, transport));

        // OAuth 2.0 device-flow variant. Offloads the captcha/TOTP/trust to the interactive browser session.
        public static Session LogIn(OAuthCredentials credentials, IUi ui, ISecureStorage storage) =>
            LogIn(transport => LogIn(credentials, ui, storage, transport));

        // OAuth 2.0 Self Client (Client-Credentials grant). No user interaction.
        public static Session LogIn(SelfClientCredentials credentials, ISecureStorage storage) =>
            LogIn(transport => LogIn(credentials, storage, transport));

        public static Vault DownloadVault(Session session)
        {
            var vaultResponse = FetchVault(session);
            var sharingKey = DecryptSharingKey(vaultResponse, session.VaultKey);
            var accounts = ParseAccounts(vaultResponse, session.VaultKey, sharingKey);

            return new Vault(accounts);
        }

        public static void LogOut(Session session, ISecureStorage storage)
        {
            try
            {
                // OAuth sessions have no server-side logout. The access token expires in ~1 h on
                // its own, and the refresh token stays in storage so the next login is headless.
                if (session.AccessToken == null)
                {
                    EraseCookies(storage);
                    LogOut(session.Cookies, session.Domain, session.Rest);
                }
            }
            finally
            {
                session.Dispose();
            }
        }

        public static OneOf<Account, NoItem> GetItem(string itemId, Session session)
        {
            var maybeSecret = FetchSecret(session, itemId);

            if (maybeSecret.TryPickT1(out var noItem, out var secret))
                return noItem;

            if (secret.IsTrashed)
                return NoItem.Deleted;

            // When the item is shared, we need to potentially get the sharing key if it's the first time. After that we can use the cached one.
            var key = secret.IsShared switch
            {
                "NO" => session.VaultKey,
                "YES" => session.SharingKey ??= GetSharingKey(session),
                _ => throw new InternalErrorException($"Unexpected value for 'IsShared': '{secret.IsShared}'"),
            };

            return ParseAccount(ConvertToSecret(secret), key);
        }

        //
        // Internal
        //

        internal static Vault Open(Func<IRestTransport, Vault> open)
        {
            using var transport = new RestTransport();
            return open(transport);
        }

        internal static Vault Open(Credentials credentials, Settings settings, IUi ui, ISecureStorage storage, IRestTransport transport) =>
            Open(LogIn(credentials, ui, storage, transport), settings, storage);

        internal static Vault Open(OAuthCredentials credentials, Settings settings, IUi ui, ISecureStorage storage, IRestTransport transport) =>
            Open(LogIn(credentials, ui, storage, transport), settings, storage);

        internal static Vault Open(SelfClientCredentials credentials, Settings settings, ISecureStorage storage, IRestTransport transport) =>
            Open(LogIn(credentials, storage, transport), settings, storage);

        private static Vault Open(Session session, Settings settings, ISecureStorage storage)
        {
            try
            {
                return DownloadVault(session);
            }
            finally
            {
                if (settings.KeepSession)
                    session.Dispose();
                else
                    LogOut(session, storage);
            }
        }

        internal static Session LogIn(Func<IRestTransport, Session> logIn)
        {
            var transport = new RestTransport();
            try
            {
                return logIn(transport);
            }
            catch (Exception)
            {
                transport.Dispose();
                throw;
            }
        }

        internal static Session LogIn(Credentials credentials, IUi ui, ISecureStorage storage, IRestTransport transport)
        {
            var rest = new RestClient(transport, defaultHeaders: Headers);
            var domain = DomainOf(credentials.Region);

            // Cache hit: skip the lookup endpoint entirely. The lookup is unauthenticated and the
            // server demands a CAPTCHA on every fresh visit; cached cookies already authenticate
            // us against the vault API, so we validate them with AuthInfo directly.
            if (TryDeserializeJson<HttpCookies>(storage.LoadString(Cookies), out var cachedCookies))
            {
                try
                {
                    return OpenSession(cachedCookies, credentials.Passphrase, domain, rest, transport);
                }
                catch (InvalidTicketException)
                {
                    EraseCookies(storage);
                }
            }

            // Full login. Cookies accumulate across the flow (loginPage -> lookup -> password ->
            // totp -> trust), mirroring how a browser tab carries state forward and keeping the
            // server's anti-bot path satisfied.
            var (token, cookies) = RequestToken(domain, rest);
            var userInfo = RequestUserInfo(credentials.Username, token, domain, cookies, ui, rest);
            LogIn(userInfo, credentials.Password, token, cookies, ui, storage, rest);
            SaveCookies(cookies, storage);

            try
            {
                return OpenSession(cookies, credentials.Passphrase, userInfo.Domain, rest, transport);
            }
            catch (InvalidTicketException e)
            {
                EraseCookies(storage);
                throw new InternalErrorException("Server rejected the freshly issued login session", e);
            }
        }

        // Validates the cookie session against the vault API, derives the vault key, and wraps
        // it all up in a Session. Throws InvalidTicketException if the server rejects the session.
        internal static Session OpenSession(HttpCookies cookies, string passphrase, string domain, RestClient rest, IRestTransport transport)
        {
            var authInfo = RequestAuthInfo(cookies, accessToken: null, domain, rest);
            var vaultKey = DeriveAndVerifyVaultKey(passphrase, authInfo);
            return new Session(cookies, domain, rest, transport, vaultKey);
        }

        internal static Session LogIn(OAuthCredentials credentials, IUi ui, ISecureStorage storage, IRestTransport transport)
        {
            var rest = new RestClient(transport, defaultHeaders: Headers);
            var domain = DomainOf(credentials.Region);
            var stored = LoadOAuthTokens(storage);

            // 1. Try the cached access token. On rejection drop it but keep the refresh token.
            var cached = TryGetCachedAccessToken(stored);
            if (cached != null)
            {
                if (TryCompleteOAuthLogin(cached, credentials.Passphrase, domain, rest, transport, out var session))
                    return session;

                stored = InvalidateAccessToken(stored, storage);
            }

            // 2. Exchange the refresh token for a new access token. On rejection wipe everything.
            var refreshed = TryRefreshAccessToken(stored, domain, storage, rest);
            if (refreshed != null)
            {
                if (TryCompleteOAuthLogin(refreshed, credentials.Passphrase, domain, rest, transport, out var session))
                    return session;

                EraseOAuthTokens(storage);
            }

            // 3. Run the device flow. Prompts the user exactly once. The failure here is final.
            var token = RunDeviceFlowAndStore(domain, ui, rest, storage);
            if (TryCompleteOAuthLogin(token, credentials.Passphrase, domain, rest, transport, out var freshSession))
                return freshSession;

            throw new InternalErrorException("OAuth authentication succeeded but the server rejected the freshly issued access token");
        }

        internal static Session LogIn(SelfClientCredentials credentials, ISecureStorage storage, IRestTransport transport)
        {
            var rest = new RestClient(transport, defaultHeaders: Headers);
            var domain = DomainOf(credentials.Region);

            // 1. Try the cached access token. On server-side rejection wipe it and re-exchange.
            var cached = GetOrRefreshSelfClientAccessToken(credentials, domain, storage, rest);
            if (TryCompleteOAuthLogin(cached, credentials.Passphrase, domain, rest, transport, out var session))
                return session;

            EraseSelfClientTokens(storage);

            // 2. Fresh exchange. If this one also gets rejected the failure is final.
            var fresh = GetOrRefreshSelfClientAccessToken(credentials, domain, storage, rest);
            if (TryCompleteOAuthLogin(fresh, credentials.Passphrase, domain, rest, transport, out var freshSession))
                return freshSession;

            throw new InternalErrorException("Self Client token exchange succeeded but the server rejected the freshly issued access token");
        }

        internal static bool TryCompleteOAuthLogin(
            string accessToken,
            string passphrase,
            string domain,
            RestClient rest,
            IRestTransport transport,
            out Session session
        )
        {
            try
            {
                var authInfo = RequestAuthInfo(cookies: null, accessToken, domain, rest);
                var vaultKey = DeriveAndVerifyVaultKey(passphrase, authInfo);
                session = new Session(accessToken, domain, rest, transport, vaultKey);
                return true;
            }
            catch (InvalidTicketException)
            {
                session = null;
                return false;
            }
        }

        // See https://accounts.zoho.eu/oauth/serverinfo
        internal static string DomainOf(Region region) =>
            region switch
            {
                Region.Us => "zoho.com",
                Region.Eu => "zoho.eu",
                Region.Au => "zoho.com.au",
                Region.Sg => "zoho.sg",
                Region.In => "zoho.in",
                Region.InEc => "zohohq.in",
                Region.Jp => "zoho.jp",
                Region.Uk => "zoho.uk",
                Region.Ca => "zohocloud.ca",
                Region.Sa => "zoho.sa",
                _ => throw new InternalErrorException($"Unknown Zoho region: {region}"),
            };

        // Use https://accounts.zoho.eu/oauth/serverinfo to find all domains
        internal static string UrlToDomain(string url)
        {
            const string hostPrefix = "accounts.";

            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || !uri.Host.StartsWith(hostPrefix))
                throw new InternalErrorException($"Expected a valid URL with a domain starting with '{hostPrefix}', got '{url}'");

            // Everywhere in the code we use the main domain name, like zoho.com or zohocloud.ca.
            return uri.Host.Substring(hostPrefix.Length);
        }

        // Visits the login page and returns the iamcsr CSRF token plus the full cookie set the
        // server handed back (iamcsr, zalb_*, stk, ...). Subsequent auth calls pass the same dict
        // so cookies accumulate the way they would in a browser tab.
        internal static (string token, HttpCookies cookies) RequestToken(string domain, RestClient rest)
        {
            var loginPage = rest.Get(LoginPageUrl(domain));
            if (!loginPage.IsSuccessful)
                throw MakeErrorOnFailedRequest(loginPage);

            var cookies = loginPage.Cookies != null ? new HttpCookies(loginPage.Cookies) : new HttpCookies();
            if (!cookies.TryGetValue("iamcsr", out var token) || token.IsNullOrEmpty())
                throw MakeInvalidResponseError("'iamcsr' cookie is not set by the server");

            return (token, cookies);
        }

        // Layers `from` over `into`, mutating `into` in place. Used after each auth-flow request
        // to fold any newly issued cookies back into the running session bag.
        private static void MergeCookies(HttpCookies into, IReadOnlyDictionary<string, string> from)
        {
            if (from == null)
                return;
            foreach (var (k, v) in from)
                into[k] = v;
        }

        internal class UserInfo
        {
            public string Id { get; }
            public string Digest { get; }
            public string Domain { get; }

            public UserInfo(string id, string digest, string domain)
            {
                Id = id;
                Digest = digest;
                Domain = domain;
            }
        }

        internal static UserInfo RequestUserInfo(string username, string token, string domain, HttpCookies cookies, IUi ui, RestClient rest)
        {
            var response = WithCaptchaRetry<R.Lookup>(
                token,
                domain,
                cookies,
                ui,
                rest,
                captcha =>
                {
                    var parameters = new PostParameters
                    {
                        ["mode"] = "primary",
                        ["cli_time"] = Os.UnixMilliseconds(),
                        ["servicename"] = ServiceName,
                    };
                    if (captcha != null)
                    {
                        parameters["captcha"] = captcha.Answer;
                        parameters["cdigest"] = captcha.Cdigest;
                    }

                    return rest.PostForm<R.Lookup>(
                        LookupUrl(domain, username),
                        parameters,
                        headers: AuthFlowHeaders(domain, token),
#if TRIGGER_CAPTCHA
                        cookies: new HttpCookies { ["iamcsr"] = token }
#else
                        cookies: cookies
#endif
                    );
                }
            );

            MergeCookies(cookies, response.Cookies);

            var status = response.Data;
            if (status.StatusCode / 100 == 2)
            {
                var result = status.Result;
                if (result == null)
                    throw MakeInvalidResponseError("lookup result not found");

                return new UserInfo(result.UserId, result.Digest, UrlToDomain(result.Href));
            }

            var error = GetError(status);
            switch (error.Code)
            {
                // User exists in another data center
                case "U400":
                    var redirect = status.Redirect;
                    if (redirect == null)
                        throw MakeInvalidResponseError("redirect info not found");

                    return RequestUserInfo(username, token, UrlToDomain(redirect.RedirectUrl), cookies, ui, rest);

                // User doesn't exist
                case "U401":
                    throw new BadCredentialsException("The username is invalid");
            }

            throw MakeInvalidResponseError(status);
        }

        internal static void LogIn(
            UserInfo userInfo,
            string password,
            string token,
            HttpCookies cookies,
            IUi ui,
            ISecureStorage storage,
            RestClient rest
        )
        {
            // Layer the saved "remember me" device-trust cookie onto the running session, if any.
            var (rememberMeKey, rememberMeValue) = LoadRememberMeToken(storage);
            if (!rememberMeKey.IsNullOrEmpty() && !rememberMeValue.IsNullOrEmpty())
                cookies[rememberMeKey] = rememberMeValue;

            // The password endpoint expects captcha/cdigest as URL query params, not in the body.
            var response = WithCaptchaRetry<R.LogIn>(
                token,
                userInfo.Domain,
                cookies,
                ui,
                rest,
                captcha =>
                {
                    var url = LogInUrl(userInfo, Os.UnixMilliseconds());
                    if (captcha != null)
                        url += $"&captcha={Uri.EscapeDataString(captcha.Answer)}&cdigest={Uri.EscapeDataString(captcha.Cdigest)}";

                    return rest.PostJson<R.LogIn>(
                        url,
                        parameters: new PostParameters { ["passwordauth"] = new Dictionary<string, string> { ["password"] = password } },
                        headers: AuthFlowHeaders(userInfo.Domain, token),
                        cookies: cookies
                    );
                }
            );

            MergeCookies(cookies, response.Cookies);

            var status = response.Data;
            if (status.StatusCode / 100 == 2)
            {
                if (SuccessErrorCodes.Contains(status.Code))
                    return;

                if (status.Code == "MFA302")
                {
                    LogInMfa(userInfo, status.Result, token, cookies, ui, storage, rest);
                    return;
                }

                throw MakeInvalidResponseError(status);
            }

            var error = GetError(status);
            if (error.Code == "IN102")
                throw new BadCredentialsException("The password is incorrect");

            throw MakeInvalidResponseError(status);
        }

        internal static void LogInMfa(
            UserInfo userInfo,
            R.LogInResult logInResult,
            string token,
            HttpCookies cookies,
            IUi ui,
            ISecureStorage storage,
            RestClient rest
        )
        {
            void CheckCancel(Passcode passcode)
            {
                if (passcode == Passcode.Cancel)
                    throw new CanceledMultiFactorException("Second factor step is canceled by the user");
            }

            var methods = logInResult.MfaMethods?.AllowedMethods;
            if (methods == null)
                throw MakeInvalidResponseError("allowed MFA methods not found");

            Passcode code;

            if (methods.Contains("totp"))
            {
                code = ui.ProvideGoogleAuthPasscode();
                CheckCancel(code);
                SubmitTotp(userInfo, code, token, logInResult.MfaToken, cookies, rest);
            }
            else if (methods.Contains("yubikey"))
            {
                throw new UnsupportedFeatureException("Zoho removed support for the classic YubiKey. FIDO U2F is not supported yet.");
            }
            else
            {
                var unsupportedMethods = methods.JoinToString(", ");
                throw new UnsupportedFeatureException($"MFA methods '{unsupportedMethods}' are not supported");
            }

            // Has to be done regardless of the "remember me" setting
            MarkDeviceTrusted(userInfo, code.RememberMe, token, logInResult.MfaToken, cookies, rest);

            if (code.RememberMe)
                FindAndSaveRememberMeToken(cookies, storage);
            else
                EraseRememberMeToken(storage);
        }

        internal static void SubmitTotp(UserInfo userInfo, Passcode passcode, string token, string mfaToken, HttpCookies cookies, RestClient rest)
        {
            var response = rest.PostJson<R.Totp>(
                TotpUrl(userInfo, Os.UnixMilliseconds()),
                parameters: new PostParameters { ["totpsecauth"] = new Dictionary<string, string> { ["code"] = passcode.Code } },
                headers: AuthFlowHeaders(userInfo.Domain, token, mfaToken),
                cookies: cookies
            );

            MergeCookies(cookies, response.Cookies);

            if (!response.IsSuccessful)
                throw MakeErrorOnFailedRequest(response);

            var status = response.Data;

            // Success (200..299)
            if (status.StatusCode / 100 == 2 && string.Equals(status.Result.Status, "success", StringComparison.OrdinalIgnoreCase))
                return;

            var error = GetError(status);
            if (error.Code == "IN105")
                throw new BadMultiFactorException("MFA code is incorrect");

            throw MakeInvalidResponseError(status);
        }

        internal static void MarkDeviceTrusted(UserInfo userInfo, bool trust, string token, string mfaToken, HttpCookies cookies, RestClient rest)
        {
            var response = rest.PostJson<R.TrustMfa>(
                TrustUrl(userInfo),
                new PostParameters { ["trustmfa"] = new Dictionary<string, object> { ["trust"] = trust } },
                headers: AuthFlowHeaders(userInfo.Domain, token, mfaToken),
                cookies: cookies
            );

            MergeCookies(cookies, response.Cookies);

            if (!response.IsSuccessful)
                throw MakeErrorOnFailedRequest(response);

            var status = response.Data;
            if (status.StatusCode / 100 == 2 && SuccessErrorCodes.Contains(status.Code))
                return;

            throw MakeInvalidResponseError(status);
        }

        // The (answer, digest) pair the caller weaves into the next attempt of a CAPTCHA-guarded
        // request. Where it goes -- form params, URL query, JSON body -- is endpoint-specific.
        internal record CaptchaInput(string Answer, string Cdigest);

        // Runs `request` until the server stops returning IN107/IN108. On a CAPTCHA error the
        // helper fetches the image, asks the UI, and re-invokes `request` with a non-null
        // CaptchaInput so the caller can splice it where its endpoint expects. Returns the first
        // non-CAPTCHA response; caller still owns success and other-error handling. The shared
        // `cookies` bag accumulates cookies from the captcha image GET so the next retry sends
        // them, mirroring browser behavior.
        internal static RestResponse<string, T> WithCaptchaRetry<T>(
            string token,
            string domain,
            HttpCookies cookies,
            IUi ui,
            RestClient rest,
            Func<CaptchaInput, RestResponse<string, T>> request
        )
            where T : R.Status
        {
            CaptchaInput captcha = null;

            for (var attempt = 1; ; attempt++)
            {
                var response = request(captcha);
                if (!response.IsSuccessful)
                    throw MakeErrorOnFailedRequest(response);

                var status = response.Data;
                if (status.StatusCode / 100 == 2 || status.Errors == null || status.Errors.Length == 0)
                    return response;

                var error = status.Errors[0];
                if (error.Code is not ("IN107" or "IN108"))
                    return response;

                // Wrong-answer IN107 doesn't include a fresh `cdigest`, and the previous one is
                // single-use -- the server invalidates it on submit, right or wrong. Drop the
                // stale answer and re-issue the underlying request without one so the server
                // hands us a new challenge.
                if (captcha != null && status.Cdigest.IsNullOrEmpty())
                {
                    captcha = null;
                    continue;
                }

                captcha = SolveCaptcha(status, token, domain, cookies, ui, attempt, rest);
            }
        }

        // Fetches the CAPTCHA image and hands it to the UI. Throws CanceledMultiFactorException
        // if the user cancels.
        internal static CaptchaInput SolveCaptcha(
            R.Status status,
            string token,
            string domain,
            HttpCookies cookies,
            IUi ui,
            int attempt,
            RestClient rest
        )
        {
            if (status.Cdigest.IsNullOrEmpty())
                throw MakeInvalidResponseError("CAPTCHA was requested but 'cdigest' is missing");

            var image = RequestCaptcha(domain, status.Cdigest, token, cookies, rest);
            var result = ui.SolveCaptcha(image, attempt, CancellationToken.None);
            if (result.TryPickT1(out var canceled, out var solution))
                throw new CanceledMultiFactorException($"CAPTCHA solving was canceled: {canceled.Reason}");
            if (solution.Answer.IsNullOrEmpty())
                throw new CanceledMultiFactorException("CAPTCHA solving was canceled: empty answer");

            return new CaptchaInput(solution.Answer, status.Cdigest);
        }

        internal static byte[] RequestCaptcha(string domain, string cdigest, string token, HttpCookies cookies, RestClient rest)
        {
            var response = rest.Get<R.Captcha>(CaptchaUrl(domain, cdigest), cookies: cookies);

            MergeCookies(cookies, response.Cookies);

            if (!response.IsSuccessful)
                throw MakeErrorOnFailedRequest(response);

            var bytes = response.Data?.Image?.ImageBytes;
            if (bytes.IsNullOrEmpty())
                throw MakeInvalidResponseError("CAPTCHA image is missing in the response");

            // The server returns a `data:image/png;base64,<payload>` URL.
            const string prefix = "data:image/png;base64,";
            if (!bytes.StartsWith(prefix, StringComparison.Ordinal))
                throw MakeInvalidResponseError($"CAPTCHA image has unexpected encoding: '{bytes[..Math.Min(40, bytes.Length)]}...'");

            return bytes[prefix.Length..].Decode64();
        }

        internal static void LogOut(HttpCookies cookies, string domain, RestClient rest)
        {
            // It's ok to have 2XX or 3XX HTTP status. Sometimes the server sends a redirect.
            // There's no need to follow it to complete a logout.
            var response = rest.Get(LogoutUrl(domain), cookies: cookies, maxRedirects: 0);
            if (response.HasError || (int)response.StatusCode / 100 > 3)
                throw MakeErrorOnFailedRequest(response);
        }

        internal readonly struct AuthInfo
        {
            public readonly int IterationCount;
            public readonly byte[] Salt;
            public readonly byte[] EncryptionCheck;

            public AuthInfo(int iterationCount, byte[] salt, byte[] encryptionCheck)
            {
                IterationCount = iterationCount;
                Salt = salt;
                EncryptionCheck = encryptionCheck;
            }
        }

        // Exactly one of `cookies` or `accessToken` is expected to be non-null. Password flow
        // passes cookies; OAuth passes an access token.
        internal static AuthInfo RequestAuthInfo(HttpCookies cookies, string accessToken, string domain, RestClient rest)
        {
            var info = GetWrapped<R.AuthInfo>(AuthInfoUrl(domain), cookies, accessToken, rest);

            if (info.KdfMethod != "PBKDF2_AES")
                throw new UnsupportedFeatureException($"KDF method '{info.KdfMethod}' is not supported");

            return new AuthInfo(info.Iterations, info.Salt.ToBytes(), info.Passphrase.Decode64());
        }

        internal static R.Vault FetchVault(Session session, int limit = -1) =>
            GetWrapped<R.Vault>(VaultUrl(session.Domain, limit), session.Cookies, session.AccessToken, session.Rest);

        internal static OneOf<R.SingleSecret, NoItem> FetchSecret(Session session, string itemId)
        {
            var headers = session.AccessToken != null ? AuthHeader(session.AccessToken) : null;
            var response = session.Rest.Get<R.ResponseEnvelope<R.SingleSecret>>(
                SecretUrl(session.Domain, itemId),
                headers: headers,
                cookies: session.Cookies
            );
            if (IsSuccessful(response))
                return response.Data.Payload;

            // Special case: the item not found
            if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
                return NoItem.NotFound;

            throw MakeErrorOnFailedRequest(response);
        }

        internal static byte[] GetSharingKey(Session session) => DecryptSharingKey(FetchVault(session, 0), session.VaultKey);

        internal record Secret(string Id, string Name, string Url, string Note, string Data, string IsShared);

        internal static Secret ConvertToSecret(R.SingleSecret secret)
        {
            return new Secret(secret.Id, secret.Name ?? "", secret.Url ?? "", secret.Notes ?? "", secret.Data ?? "{}", secret.IsShared ?? "");
        }

        internal static Secret ConvertToSecret(R.Secret secret)
        {
            return new Secret(secret.Id, secret.Name ?? "", secret.Url ?? "", secret.Note ?? "", secret.Data ?? "{}", secret.IsShared ?? "");
        }

        internal static byte[] DeriveAndVerifyVaultKey(string passphrase, AuthInfo authInfo)
        {
            // Decryption key
            var key = Util.ComputeKey(passphrase, authInfo.Salt, authInfo.IterationCount);

            // Verify that the key is correct
            // AuthInfo.EncryptionCheck contains some encrypted JSON that could be
            // decrypted and parsed to check if the passphrase is correct. We have
            // to rely here on the encrypted JSON simply not parsing correctly and
            // producing some sort of error.
            var decrypted = Util.Decrypt(authInfo.EncryptionCheck, key).ToUtf8(); // TODO: See if ToUtf8 could throw something

            JToken parsed = null;
            try
            {
                parsed = JToken.Parse(decrypted);
            }
            catch (JsonException) { }

            // This would be null in case of JSON exception or if Parse returned null (would it?)
            if (parsed == null)
                throw new BadCredentialsException("Passphrase is incorrect");

            return key;
        }

        internal static byte[] DecryptSharingKey(R.Vault vaultResponse, byte[] key)
        {
            if (vaultResponse.PrivateKey.IsNullOrEmpty() || vaultResponse.SharingKey.IsNullOrEmpty())
                return null;

            var privateKeyComponents = Util.Decrypt(vaultResponse.PrivateKey.Decode64(), key).ToUtf8().Split(',');
            if (privateKeyComponents.Length != 8)
                throw new InternalErrorException("Invalid RSA key format");

            var rsaKey = new RSAParameters
            {
                Modulus = privateKeyComponents[0].DecodeHexLoose(),
                Exponent = privateKeyComponents[1].ToBigInt().ToByteArray(),
                D = privateKeyComponents[2].DecodeHexLoose(),
                P = privateKeyComponents[3].DecodeHexLoose(),
                Q = privateKeyComponents[4].DecodeHexLoose(),
                DP = privateKeyComponents[5].DecodeHexLoose(),
                DQ = privateKeyComponents[6].DecodeHexLoose(),
                InverseQ = privateKeyComponents[7].DecodeHexLoose(),
            };

            return Crypto.DecryptRsaPkcs1(vaultResponse.SharingKey.DecodeHex(), rsaKey);
        }

        internal static Account[] ParseAccounts(R.Vault vaultResponse, byte[] vaultKey, byte[] sharingKey)
        {
            // TODO: Maybe collect parsing errors and return them to the user.
            return vaultResponse
                .Secrets.Select(x => ParseAccount(ConvertToSecret(x), x.IsShared == "YES" ? sharingKey : vaultKey))
                .Where(x => x.IsT0)
                .Select(x => x.AsT0)
                .ToArray();
        }

        // Returns null on accounts that don't parse
        internal static OneOf<Account, NoItem> ParseAccount(Secret secret, byte[] key)
        {
            try
            {
                // TODO: The secret type is never checked since it's not trivial. ZV has somewhat
                //       overengineered secret types which have custom IDs for each user. So we only
                //       rely on the parsing errors to determine if the secret is supported or not.
                var data = JsonConvert.DeserializeObject<R.SecretData>(secret.Data);
                return new Account(
                    secret.Id,
                    secret.Name,
                    Util.DecryptStringLoose(data.Username, key),
                    Util.DecryptStringLoose(data.Password, key),
                    secret.Url,
                    Util.DecryptStringLoose(secret.Note, key)
                );
            }
            catch (JsonException)
            {
                // If it doesn't parse, then it's some other kind of unsupported secret type. Ignore.
                return NoItem.UnsupportedType;
            }
        }

        // Exactly one of `cookies` or `accessToken` is expected to be non-null.
        internal static T GetWrapped<T>(string url, HttpCookies cookies, string accessToken, RestClient rest)
        {
            var headers = accessToken != null ? AuthHeader(accessToken) : null;
            var response = rest.Get<R.ResponseEnvelope<T>>(url, headers: headers, cookies: cookies);
            if (!IsSuccessful(response))
                throw MakeErrorOnFailedRequest(response);

            return response.Data.Payload;
        }

        private static HttpHeaders AuthHeader(string accessToken) => new() { ["Authorization"] = $"Zoho-oauthtoken {accessToken}" };

        // Headers that mimic a same-origin XHR from the signin page. Browsers always send these on
        // the auth-flow endpoints and Zoho's anti-bot path appears to gate CAPTCHA presentation on
        // their absence. The mfaToken is only set on the post-password (TOTP, trust) calls.
        private static HttpHeaders AuthFlowHeaders(string domain, string token, string mfaToken = null)
        {
            var headers = new HttpHeaders { ["X-ZCSRF-TOKEN"] = $"iamcsrcoo={token}" };
#if !TRIGGER_CAPTCHA
            headers["Origin"] = $"https://accounts.{domain}";
            headers["Referer"] = $"https://accounts.{domain}/signin?servicename={ServiceName}";
            headers["Sec-Fetch-Dest"] = "empty";
            headers["Sec-Fetch-Mode"] = "cors";
            headers["Sec-Fetch-Site"] = "same-origin";
#endif
            if (mfaToken != null)
                headers["Z-Authorization"] = $"Zoho-ticket {mfaToken}";
            return headers;
        }

        internal static R.StatusError GetError(R.Status status)
        {
            if (status.Errors == null || status.Errors.Length == 0)
                throw MakeInvalidResponseError(
                    $"request failed with code '{status.StatusCode}/{status.Code}' and message '{status.Message}' but error wasn't provided"
                );

            return status.Errors[0];
        }

        internal static void FindAndSaveRememberMeToken(HttpCookies cookies, ISecureStorage storage)
        {
            var name = cookies.Keys.FirstOrDefault(x => RememberMeCookieNamePattern.IsMatch(x));
            if (name.IsNullOrEmpty())
                return;

            SaveRememberMeToken(name, cookies[name!], storage);
        }

        internal static bool TryDeserializeJson<T>(string json, out T result)
        {
            try
            {
                result = JsonConvert.DeserializeObject<T>(json ?? "");
                return result != null;
            }
            catch (JsonException)
            {
                result = default;
                return false;
            }
        }

        //
        // OAuth 2.0 device flow
        //

        // Returns the cached access token if it's still locally valid (within TokenRefreshThreshold of expiry).
        internal static string TryGetCachedAccessToken(Model.OAuthTokens stored)
        {
            if (stored == null || stored.AccessToken.IsNullOrEmpty())
                return null;

            if (stored.AccessTokenExpiresAt - TokenRefreshThreshold <= Os.UnixMilliseconds())
                return null;

            return stored.AccessToken;
        }

        // Exchanges the stored refresh token for a fresh access token. Returns the access token on
        // success or null if there's no refresh token or the exchange fails -- in the latter case
        // storage is wiped.
        internal static string TryRefreshAccessToken(Model.OAuthTokens stored, string domain, ISecureStorage storage, RestClient rest)
        {
            if (stored == null || stored.RefreshToken.IsNullOrEmpty())
                return null;

            try
            {
                var refreshed = RefreshAccessToken(stored.RefreshToken, domain, rest);
                var updated = stored with
                {
                    AccessToken = refreshed.AccessToken,
                    AccessTokenExpiresAt = Os.UnixMilliseconds() + refreshed.ExpiresInSec * 1000L,
                };
                SaveOAuthTokens(storage, updated);
                return updated.AccessToken;
            }
            catch (BaseException)
            {
                EraseOAuthTokens(storage);
                return null;
            }
        }

        // Runs the interactive device flow and persists the tokens. Polling runs on a worker
        // thread so the UI can block (e.g. show a modal) and signal cancellation by returning early.
        internal static string RunDeviceFlowAndStore(string domain, IUi ui, RestClient rest, ISecureStorage storage)
        {
            var deviceCode = RequestDeviceCode(domain, rest);
            var tokens = RunDeviceFlow(deviceCode, domain, rest, ui);
            var forStoring = new Model.OAuthTokens
            {
                AccessToken = tokens.AccessToken,
                AccessTokenExpiresAt = Os.UnixMilliseconds() + tokens.ExpiresInSec * 1000L,
                RefreshToken = tokens.RefreshToken,
            };
            SaveOAuthTokens(storage, forStoring);
            return forStoring.AccessToken;
        }

        // Clears the access token while preserving the refresh token, so the next attempt can
        // exchange refresh for a new access token without going interactive. Returns the updated model.
        internal static Model.OAuthTokens InvalidateAccessToken(Model.OAuthTokens stored, ISecureStorage storage)
        {
            if (stored == null)
                return null;

            var updated = stored with { AccessToken = "", AccessTokenExpiresAt = 0 };
            SaveOAuthTokens(storage, updated);
            return updated;
        }

        internal static R.OAuthToken RunDeviceFlow(R.DeviceCode deviceCode, string domain, RestClient rest, IUi ui)
        {
            // The browser runs on a single thread
            if (OperatingSystem.IsBrowser())
                throw new UnsupportedFeatureException("OAuth login is not supported in the browser");

            using var pollCts = new CancellationTokenSource();
            using var uiCts = new CancellationTokenSource();

            R.OAuthToken tokens = null;
            Exception pollError = null;
            var pollThread = new Thread(() =>
            {
                try
                {
                    tokens = PollForDeviceToken(deviceCode, domain, rest, pollCts.Token);
                }
                catch (OperationCanceledException)
                {
                    // Ignore
                }
                catch (Exception e)
                {
                    pollError = e;
                }
                finally
                {
                    uiCts.Cancel();
                }
            });
            pollThread.Start();

            try
            {
                ui.AuthorizeOAuth(deviceCode.VerificationUrl, uiCts.Token);
            }
            finally
            {
                pollCts.Cancel();
                pollThread.Join();
            }

            if (pollError != null)
                throw pollError;

            if (tokens == null)
                throw new CanceledMultiFactorException("User canceled the OAuth authorization");

            return tokens;
        }

        internal static R.DeviceCode RequestDeviceCode(string domain, RestClient rest)
        {
            var response = rest.PostForm<R.DeviceCode>(
                DeviceCodeUrl(domain),
                new PostParameters
                {
                    ["scope"] = OAuthScopes,
                    ["client_id"] = OAuthClientId,
                    ["grant_type"] = "device_request",
                    ["access_type"] = "offline",
                }
            );

            if (!response.IsSuccessful)
                throw MakeErrorOnFailedRequest(response);

            return response.Data;
        }

        internal static R.OAuthToken PollForDeviceToken(R.DeviceCode deviceCode, string domain, RestClient rest, CancellationToken cancellationToken)
        {
            // Zoho's `interval` and `expires_in` are in milliseconds despite the OAuth spec saying seconds.
            var intervalMs = (int)Math.Max(deviceCode.PollIntervalMs, 1000);
            var deadline = Os.UnixMilliseconds() + deviceCode.ExpiresInMs;

            while (Os.UnixMilliseconds() < deadline)
            {
                // WaitOne returns true when the token is canceled (signaled), false on timeout.
                if (cancellationToken.WaitHandle.WaitOne(intervalMs))
                    throw new OperationCanceledException(cancellationToken);

                var response = rest.PostForm<R.OAuthToken>(
                    DeviceTokenUrl(domain),
                    new PostParameters
                    {
                        ["code"] = deviceCode.Code,
                        ["client_id"] = OAuthClientId,
                        ["client_secret"] = OAuthClientSecret,
                        ["grant_type"] = "device_token",
                    }
                );

                if (!response.IsSuccessful)
                    throw MakeErrorOnFailedRequest(response);

                var payload = response.Data;
                if (!payload.AccessToken.IsNullOrEmpty())
                    return payload;

                switch (payload.Error)
                {
                    case "authorization_pending":
                        continue;
                    case "slow_down":
                        intervalMs += 1000;
                        continue;
                    case "access_denied":
                        throw new CanceledMultiFactorException("User denied the OAuth authorization request");
                    case "expired_token":
                        throw new InternalErrorException("Device code expired before the user approved it");
                    default:
                        throw MakeInvalidResponseError($"OAuth device-token poll failed with error '{payload.Error}'");
                }
            }

            throw new InternalErrorException("Device code expired before the user approved it");
        }

        internal static R.OAuthToken RefreshAccessToken(string refreshToken, string domain, RestClient rest)
        {
            var response = rest.PostForm<R.OAuthToken>(
                RefreshTokenUrl(domain),
                new PostParameters
                {
                    ["refresh_token"] = refreshToken,
                    ["client_id"] = OAuthClientId,
                    ["client_secret"] = OAuthClientSecret,
                    ["grant_type"] = "refresh_token",
                }
            );

            if (!response.IsSuccessful)
                throw MakeErrorOnFailedRequest(response);

            var payload = response.Data;
            if (payload.AccessToken.IsNullOrEmpty())
                throw MakeInvalidResponseError($"OAuth refresh failed with error '{payload.Error}'");

            return payload;
        }

        internal static Model.OAuthTokens LoadOAuthTokens(ISecureStorage storage) =>
            TryDeserializeJson<Model.OAuthTokens>(storage.LoadString(OAuthTokensKey), out var tokens) ? tokens : null;

        internal static void SaveOAuthTokens(ISecureStorage storage, Model.OAuthTokens tokens)
        {
            storage.StoreString(OAuthTokensKey, JsonConvert.SerializeObject(tokens));
        }

        internal static void EraseOAuthTokens(ISecureStorage storage)
        {
            storage.StoreString(OAuthTokensKey, null);
        }

        //
        // OAuth 2.0 Self Client (Client-Credentials grant)
        //

        // Returns a valid access token: cached one if still live, otherwise exchanges the Self
        // Client credentials for a fresh one. There's no refresh token, so every cache miss is
        // a full re-exchange.
        internal static string GetOrRefreshSelfClientAccessToken(
            SelfClientCredentials credentials,
            string domain,
            ISecureStorage storage,
            RestClient rest
        )
        {
            var stored = LoadSelfClientTokens(storage);

            // A different Self Client invalidates the cache.
            if (stored != null && stored.ClientId != credentials.ClientId)
            {
                EraseSelfClientTokens(storage);
                stored = null;
            }

            if (stored != null && !stored.AccessToken.IsNullOrEmpty() && stored.AccessTokenExpiresAt - TokenRefreshThreshold > Os.UnixMilliseconds())
                return stored.AccessToken;

            var token = ExchangeSelfClientCredentials(credentials, domain, rest);
            var fresh = new Model.SelfClientTokens
            {
                ClientId = credentials.ClientId,
                AccessToken = token.AccessToken,
                AccessTokenExpiresAt = Os.UnixMilliseconds() + token.ExpiresInSec * 1000L,
            };
            SaveSelfClientTokens(storage, fresh);
            return fresh.AccessToken;
        }

        internal static R.ClientCredentialsToken ExchangeSelfClientCredentials(SelfClientCredentials credentials, string domain, RestClient rest)
        {
            var response = rest.PostForm<R.ClientCredentialsToken>(
                RefreshTokenUrl(domain),
                new PostParameters
                {
                    ["client_id"] = credentials.ClientId,
                    ["client_secret"] = credentials.ClientSecret,
                    ["grant_type"] = "client_credentials",
                    ["scope"] = SelfClientOAuthScopes,
                }
            );

            if (!response.IsSuccessful)
                throw MakeErrorOnFailedRequest(response);

            var payload = response.Data;
            if (payload.AccessToken.IsNullOrEmpty())
                throw MakeInvalidResponseError($"Self Client token exchange failed with error '{payload.Error}'");

            return payload;
        }

        internal static Model.SelfClientTokens LoadSelfClientTokens(ISecureStorage storage) =>
            TryDeserializeJson<Model.SelfClientTokens>(storage.LoadString(SelfClientTokensKey), out var tokens) ? tokens : null;

        internal static void SaveSelfClientTokens(ISecureStorage storage, Model.SelfClientTokens tokens)
        {
            storage.StoreString(SelfClientTokensKey, JsonConvert.SerializeObject(tokens));
        }

        internal static void EraseSelfClientTokens(ISecureStorage storage)
        {
            storage.StoreString(SelfClientTokensKey, null);
        }

        //
        // Private
        //

        private class InvalidTicketException : BaseException
        {
            public InvalidTicketException(string operation)
                : base($"Operation '{operation}' failed", null) { }
        }

        private static bool IsSuccessful<T>(RestResponse<string, R.ResponseEnvelope<T>> response)
        {
            return response.IsSuccessful && string.Equals(response.Data?.Operation?.Result?.Status, "success", StringComparison.OrdinalIgnoreCase);
        }

        private static BaseException MakeErrorOnFailedRequest(RestResponse response)
        {
            if (response.IsNetworkError)
                return NetworkErrorError(response);

            return new InternalErrorException($"Request to {response.RequestUri} failed with HTTP status {(int)response.StatusCode}", response.Error);
        }

        private static BaseException MakeErrorOnFailedRequest<T>(RestResponse<string, R.ResponseEnvelope<T>> response)
        {
            if (response.IsNetworkError)
                return NetworkErrorError(response);

            var operation = response.Data.Operation;
            var result = operation.Result;

            // INVALID_TICKET / Z223: expired login cookies. INVALID_OAUTHTOKEN: rejected OAuth
            // access token (device-flow cache stale, or Self Client token revoked/corrupted).
            // All three mean "this credential is dead, re-auth and try again".
            if (result is { Status: "failed", ErrorCode: "INVALID_TICKET" or "Z223" or "INVALID_OAUTHTOKEN" })
                return new InvalidTicketException(operation.Name);

            return new InternalErrorException(
                $"Operation '{operation.Name}' failed with status '{result.Status}', error code '{result.ErrorCode}' and message '{result.Message}'"
            );
        }

        private static InternalErrorException MakeInvalidResponseError(string message, Exception original = null)
        {
            return new InternalErrorException($"Unexpected response: {message}", original);
        }

        private static InternalErrorException MakeInvalidResponseError(R.Status status)
        {
            var message = $"message: '{status.Message}', status code: '{status.StatusCode}/{status.Code}'";
            if (status.Errors?.Length > 0)
            {
                var error = GetError(status);
                message += $", error code: '{error.Code}'error message: '{error.Message}'";
            }

            return MakeInvalidResponseError(message);
        }

        private static NetworkErrorException NetworkErrorError(RestResponse response)
        {
            return new NetworkErrorException($"Request to {response.RequestUri} failed with a network error", response.Error);
        }

        private static (string key, string value) LoadRememberMeToken(ISecureStorage storage)
        {
            return (storage.LoadString(RememberMeTokenKey), storage.LoadString(RememberMeTokenValue));
        }

        private static void SaveRememberMeToken(string key, string value, ISecureStorage storage)
        {
            storage.StoreString(RememberMeTokenKey, key);
            storage.StoreString(RememberMeTokenValue, value);
        }

        private static void EraseRememberMeToken(ISecureStorage storage)
        {
            SaveRememberMeToken(null, null, storage);
        }

        private static void SaveCookies(HttpCookies cookies, ISecureStorage storage)
        {
            storage.StoreString(Cookies, JsonConvert.SerializeObject(cookies));
        }

        private static void EraseCookies(ISecureStorage storage)
        {
            storage.StoreString(Cookies, null);
        }

        //
        // Data
        //

        private const string ServiceName = "ZohoVault";
        private const string OAuthScope = "ZohoVault.secrets.READ";

        private static string LoginPageUrl(string domain) =>
            $"https://accounts.{domain}/oauth/v2/auth?response_type=code&scope={OAuthScope}&prompt=consent";

        private static string LookupUrl(string domain, string username) => $"https://accounts.{domain}/signin/v2/lookup/{username}";

        private static string LogInUrl(UserInfo user, long timestamp) =>
            $"https://accounts.{user.Domain}/signin/v2/primary/{user.Id}/password?digest={user.Digest}&cli_time={timestamp}&servicename={ServiceName}";

        private static string TotpUrl(UserInfo user, long timestamp) =>
            $"https://accounts.{user.Domain}/signin/v2/secondary/{user.Id}/totp?digest={user.Digest}&cli_time={timestamp}&servicename={ServiceName}";

        private static string TrustUrl(UserInfo user) => $"https://accounts.{user.Domain}/signin/v2/secondary/{user.Id}/trust";

        private static string CaptchaUrl(string domain, string cdigest) => $"https://accounts.{domain}/webclient/v1/captcha/{cdigest}?darkmode=false";

        private static string AuthInfoUrl(string domain) => $"https://vault.{domain}/api/json/login?OPERATION_NAME=GET_LOGIN";

        private static string VaultUrl(string domain, int limit) => $"https://vault.{domain}/api/json/login?OPERATION_NAME=OPEN_VAULT&limit={limit}";

        private static string SecretUrl(string domain, string itemId) => $"https://vault.{domain}/api/rest/json/v1/secrets/{itemId}";

        private static string LogoutUrl(string domain) => $"https://accounts.{domain}/logout?servicename=ZohoVault";

        // Modern Chrome on macOS. Zoho's anti-bot heuristics treat outdated UAs (and a missing UA)
        // more aggressively, so keeping this current matters.
        private const string UserAgent =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";

        private static readonly string[] SuccessErrorCodes = { "SI200", "SI300", "SI301", "SI302", "SI303", "SI304" };

        // Browser-like defaults sent on every request. Zoho's anti-bot path is tuned for Chrome,
        // so the more we look like Chrome, the less likely a CAPTCHA is presented on the lookup.
        private static readonly Dictionary<string, string> Headers =
            new()
            {
                ["User-Agent"] = UserAgent,
                ["Accept-Language"] = "en-US,en;q=0.9",
                ["sec-ch-ua"] = "\"Google Chrome\";v=\"147\", \"Not.A/Brand\";v=\"8\", \"Chromium\";v=\"147\"",
                ["sec-ch-ua-mobile"] = "?0",
                ["sec-ch-ua-platform"] = "\"macOS\"",
            };

        private static readonly Regex RememberMeCookieNamePattern = new(@"^IAM.*TFATICKET_\d+$");

        private const string RememberMeTokenKey = "remember-me-token-key";
        private const string RememberMeTokenValue = "remember-me-token-value";
        private const string Cookies = "cookies";

        //
        // OAuth 2.0 device flow
        //

        private static string DeviceCodeUrl(string domain) => $"https://accounts.{domain}/oauth/v3/device/code";

        private static string DeviceTokenUrl(string domain) => $"https://accounts.{domain}/oauth/v3/device/token";

        private static string RefreshTokenUrl(string domain) => $"https://accounts.{domain}/oauth/v2/token";

        // Embedded credentials from Zoho's official Vault CLI. They're shipped in the public binary,
        // so treating them as a "public client" is consistent with how Zoho designed their device flow.
        // A production distribution should register its own OAuth client with Zoho and swap these out.
        private const string OAuthClientId = "1004.TY5ZEKIP84H0627578LGYY18TZLB2H";
        private const string OAuthClientSecret = "35d15c880d053987150acfc0b88710996a981c0cfa";

        // Exact scope string the official CLI requests (read/write to user + secrets). Trimming it to
        // .READ-only isn't accepted by the server on the device-flow path -- confirmed via live testing.
        private const string OAuthScopes =
            "ZohoVault.user.READ,ZohoVault.user.UPDATE,ZohoVault.user.CREATE,ZohoVault.user.DELETE,"
            + "ZohoVault.secrets.READ,ZohoVault.secrets.UPDATE,ZohoVault.secrets.CREATE,ZohoVault.secrets.DELETE";

        // Self Client doesn't impersonate the official CLI, so we can ask for only what this
        // library actually uses: reading the vault and individual secrets. The user registers
        // their Self Client with at least this scope in the API console.
        private const string SelfClientOAuthScopes = "ZohoVault.user.READ,ZohoVault.secrets.READ";

        private const string OAuthTokensKey = "oauth-tokens";
        private const string SelfClientTokensKey = "self-client-tokens";

        // Safety margin before actual expiry, so we don't race the server clock.
        private const long TokenRefreshThreshold = 60_000;
    }
}
