// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using OneOf;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.ProtonPass.Protobuf;
using PgpCore;

namespace PasswordManagerAccess.ProtonPass
{
    public static class Client
    {
        //
        // Single shot
        //

        public static async Task<Vault[]> OpenAll(
            string username,
            string password,
            IAsyncUi ui,
            IAsyncSecureStorage storage,
            CancellationToken cancellationToken
        )
        {
            var session = await LogIn(username, password, ui, storage, cancellationToken).ConfigureAwait(false);
            try
            {
                return await DownloadAllVaults(session, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                await LogOut(session, cancellationToken).ConfigureAwait(false);
            }
        }

        //
        // LogIn, Download, LogOut sequence
        //

        public static async Task<Session> LogIn(
            string username,
            string password,
            IAsyncUi ui,
            IAsyncSecureStorage storage,
            CancellationToken cancellationToken
        )
        {
            var transport = new RestTransport();
            try
            {
                return await LogIn(username, password, ui, storage, transport, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Only dispose the transport if we got an exception, otherwise it's stored in the session.
                transport.Dispose();
                throw;
            }
        }

        public static async Task<VaultInfo[]> ListAllVaults(Session session, CancellationToken cancellationToken)
        {
            var vaultShares = await RequestAllVaultShares(session.Rest, cancellationToken).ConfigureAwait(false);

            // Initiate the parallel downloads
            var downloads = vaultShares
                .Select(share => DownloadVaultInfo(share, session.PrimaryKey, session.KeyPassphrase, session.Rest, cancellationToken))
                .ToArray();

            // Wait for all the downloads to finish
            return await Task.WhenAll(downloads).ConfigureAwait(false);
        }

        public static async Task<Vault[]> DownloadAllVaults(Session session, CancellationToken cancellationToken)
        {
            // TODO: See if it's possible to refactor this function to use the ListAllVaults() above.

            // 1. Get all vault shares info
            var vaultShares = await RequestAllVaultShares(session.Rest, cancellationToken).ConfigureAwait(false);
            if (vaultShares.Length == 0)
                throw new InternalErrorException("Expected at least one share");

            // 2. Initiate the parallel downloads
            var downloads = vaultShares
                .Select(share => DownloadVaultContent(share, session.PrimaryKey, session.KeyPassphrase, session.Rest, cancellationToken))
                .ToArray();

            // 3. Wait for all the downloads to finish
            return await Task.WhenAll(downloads).ConfigureAwait(false);
        }

        public static async Task<Vault> DownloadVault(VaultInfo vaultInfo, Session session, CancellationToken cancellationToken)
        {
            var items = await DownloadVaultItems(vaultInfo.Id, vaultInfo.VaultKey, session.Rest, cancellationToken).ConfigureAwait(false);
            return new Vault(vaultInfo, items.ToArray());
        }

        public static async Task<OneOf<Vault, NoVault>> DownloadVault(string vaultId, Session session, CancellationToken cancellationToken)
        {
            var maybeVaultInfo = await GetOrDownloadVaultInfo(vaultId, session, cancellationToken).ConfigureAwait(false);
            if (maybeVaultInfo.IsT1)
                return maybeVaultInfo.AsT1; // NoVault

            return await DownloadVault(maybeVaultInfo.AsT0, session, cancellationToken).ConfigureAwait(false);
        }

        public static async Task<OneOf<Account, NoItem, NoVault>> GetItem(
            string vaultId,
            string itemId,
            Session session,
            CancellationToken cancellationToken
        )
        {
            var maybeVaultInfo = await GetOrDownloadVaultInfo(vaultId, session, cancellationToken).ConfigureAwait(false);
            if (maybeVaultInfo.IsT1)
                return maybeVaultInfo.AsT1; // NoVault

            var vaultInfo = maybeVaultInfo.AsT0;
            var maybeItem = await DownloadVaultItem(vaultInfo.Id, itemId, vaultInfo.VaultKey, session.Rest, cancellationToken).ConfigureAwait(false);
            return maybeItem.Index switch
            {
                0 => maybeItem.AsT0, // Account
                1 => maybeItem.AsT1, // NoItem
                _ => throw new InternalErrorException($"Logic error: unexpected OneOf index {maybeItem.Index}"),
            };
        }

        public static Task LogOut(Session session, CancellationToken cancellationToken)
        {
            session.Dispose();
            return Task.CompletedTask;
        }

        //
        // Internal
        //

        internal static async Task<OneOf<VaultInfo, NoVault>> GetOrDownloadVaultInfo(
            string vaultId,
            Session session,
            CancellationToken cancellationToken
        )
        {
            // See if we have the vault info in the cache already
            if (!session.VaultInfos.TryGetValue(vaultId, out var vaultInfo))
            {
                var maybeVaultInfo = await DownloadVaultInfo(vaultId, session, cancellationToken).ConfigureAwait(false);
                if (maybeVaultInfo.IsT1)
                    return maybeVaultInfo.AsT1; // NoVault

                vaultInfo = maybeVaultInfo.AsT0;
                session.VaultInfos[vaultId] = vaultInfo;
            }

            return vaultInfo;
        }

        // Alternative flows through the state machine (the numbered items are not consecutive steps):
        // 1. New session: Authenticate -> LoadKeys -> done.
        // 2. Saved session: LoadKeys -> done; if scopes are unknown, Refresh -> LoadKeys -> done.
        // 3. Missing pass scope: (LoadKeys or Refresh) -> UnlockPass -> Refresh -> LoadKeys.
        // 4. Expired access token: (LoadKeys, UnlockPass, or UnlockAccount) -> Refresh -> LoadKeys.
        // 5. Missing locked scope: (LoadKeys, Refresh, or UnlockPass) -> UnlockAccount -> retry.
        // 6. Expired refresh token: Refresh -> Authenticate -> LoadKeys.
        //
        // "done" means returning a session after LoadKeys succeeds and confirms the pass scope.
        // Recovery flags reset after full authentication, with at most two full logins per call.
        // Repeated failures, other errors, and cancellation end login.
        internal enum LoginStep
        {
            Authenticate, // Verify the account password and complete any required 2FA.
            UnlockAccount, // Restore the locked scope on the current session with the account password.
            Refresh, // Obtain new tokens and current scopes using the refresh token.
            UnlockPass, // Verify the separate Pass password.
            LoadKeys, // Fetch salts and the primary key, then check Pass access before finishing.
        }

        internal record AuthSession
        {
            public required string Id { get; init; }
            public required string AccessToken { get; init; }
            public required string RefreshToken { get; init; }
            public required string[] Scopes { get; init; }
        }

        internal static async Task<Session> LogIn(
            string username,
            string password,
            IAsyncUi ui,
            IAsyncSecureStorage storage,
            IRestTransport transport,
            CancellationToken cancellationToken
        )
        {
            // This is our "seed" rest client. Later the default headers are updated, possibly multiple times.
            var rest = new RestClient(
                transport,
                BaseUrl,
                defaultHeaders: new Dictionary<string, string>
                {
                    // Same order as the Android client
                    ["X-Pm-Appversion"] = AppVersion,
                    ["X-Pm-Locale"] = "en",
                    ["User-Agent"] = UserAgent,
                    ["Accept"] = "application/vnd.protonmail.v1+json",
                },
                useSystemJson: true
            );

            var step = LoginStep.Authenticate;

            var authSession = await LoadSession(storage, cancellationToken).ConfigureAwait(false);
            if (authSession != null)
            {
                SetAuthHeaders(authSession.Id, authSession.AccessToken, rest);

                // Older saved sessions have no scopes. Refresh them to find out whether an extra password is needed.
                step = authSession.Scopes is [] ? LoginStep.Refresh : LoginStep.LoadKeys;
            }

            // Each recovery runs once per session; full logins are capped separately.
            var fullLoginAttempts = 0;
            var hadTokenExpired = false;
            var unlockedAccount = false;
            var unlockedPass = false;
            var resumeAfterAccountUnlock = LoginStep.LoadKeys;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                try
                {
                    switch (step)
                    {
                        case LoginStep.Authenticate:
                        {
                            if (fullLoginAttempts >= MaxFullLoginAttempts)
                                throw new InternalErrorException("Failed to log in: the new session expired again.");

                            fullLoginAttempts++;

                            // Obtain account credentials through the password handshake and any required 2FA.
                            await GetBasicSessionAndUpdate(storage, rest, cancellationToken).ConfigureAwait(false);
                            authSession = await LoginAndUpdate(username, password, ui, storage, rest, cancellationToken).ConfigureAwait(false);
                            hadTokenExpired = false;
                            unlockedAccount = false;
                            unlockedPass = false;
                            step = LoginStep.LoadKeys;
                            break;
                        }
                        case LoginStep.UnlockAccount:
                        {
                            await UnlockAccount(username, password, rest, cancellationToken).ConfigureAwait(false);
                            unlockedAccount = true;
                            step = resumeAfterAccountUnlock;
                            break;
                        }
                        case LoginStep.Refresh:
                        {
                            // Replace expired tokens or pick up scopes granted since the token was issued.
                            authSession = await TryRefreshAuthSessionAndUpdate(authSession!, storage, rest, cancellationToken).ConfigureAwait(false);
                            if (authSession == null)
                            {
                                step = LoginStep.Authenticate;
                                break;
                            }

                            step = LoginStep.LoadKeys;
                            break;
                        }
                        case LoginStep.UnlockPass:
                        {
                            if (unlockedPass)
                                throw new InternalErrorException("Failed to log in: pass scope is still missing after the extra password.");

                            // This is the Pass-specific extra password, separate from account login and 2FA.
                            await DoAuthWithExtraPassword(username, ui, rest, cancellationToken).ConfigureAwait(false);
                            unlockedPass = true;

                            // Unlocking grants access, but only a refreshed token carries the new scope.
                            step = LoginStep.Refresh;
                            break;
                        }
                        case LoginStep.LoadKeys:
                        {
                            // Request salts first to detect expired or locked tokens before prompting.
                            // This endpoint can reject stale tokens that still work for other requests.
                            var salts = await RequestKeySalts(rest, cancellationToken).ConfigureAwait(false);
                            var primaryKey = await RequestUserPrimaryKey(rest, cancellationToken).ConfigureAwait(false);

                            // Core endpoints can succeed even when the token cannot access Pass.
                            if (!authSession!.Scopes.Contains("pass"))
                            {
                                step = LoginStep.UnlockPass;
                                break;
                            }

                            // Older accounts may have no salt, in which case the password is the key passphrase.
                            var keyPassphrase = DeriveKeyPassphrase(password, salts.FirstOrDefault(x => x.Id == primaryKey.Id)?.Salt);
                            return new Session(primaryKey, keyPassphrase, rest, transport);
                        }
                        default:
                            throw new InternalErrorException($"Unexpected login step: {step}");
                    }
                }
                // Authentication can install intermediate credentials for 2FA. Don't recover it using the previous authSession.
                catch (TokenExpiredException) when (step is LoginStep.LoadKeys or LoginStep.UnlockPass or LoginStep.UnlockAccount)
                {
                    if (hadTokenExpired)
                        throw new InternalErrorException("Failed to log in: access token expired again after refreshing.");

                    hadTokenExpired = true;
                    step = LoginStep.Refresh;
                }
                catch (MissingLockedScopeException) when (step is LoginStep.LoadKeys or LoginStep.Refresh or LoginStep.UnlockPass)
                {
                    if (unlockedAccount)
                        throw new InternalErrorException("Failed to log in: the locked scope is still missing after account unlock.");

                    resumeAfterAccountUnlock = step;
                    step = LoginStep.UnlockAccount;
                }
                catch (MissingPassScopeException) when (step is LoginStep.LoadKeys or LoginStep.Refresh)
                {
                    step = LoginStep.UnlockPass;
                }
                catch (TokenExpiredException e)
                {
                    throw new InternalErrorException($"Failed to log in: access token expired during {step}.", e);
                }
                catch (MissingLockedScopeException e)
                {
                    throw new InternalErrorException($"Failed to log in: locked scope is missing during {step}.", e);
                }
                catch (MissingPassScopeException e)
                {
                    throw new InternalErrorException($"Failed to log in: pass scope is missing during {step}.", e);
                }
            }
        }

        // Side effects: modifies the storage, updates the headers on the rest client
        internal static async Task GetBasicSessionAndUpdate(IAsyncSecureStorage storage, RestClient rest, CancellationToken cancellationToken)
        {
            // Recovery may leave expired credentials or a verification token on the previous session.
            rest.RemoveHeader("Authorization");
            rest.RemoveHeader("X-Pm-Uid");
            rest.RemoveHeader("X-Pm-Human-Verification-Token");
            rest.RemoveHeader("X-Pm-Human-Verification-Token-Type");

            // To request this session we don't need any authentication. This session is only good for requesting the auth info.
            var session = await RequestNewAuthSession(rest, cancellationToken).ConfigureAwait(false);

            // Basic session tokens are only good for requesting auth info. Save the session after login instead.
            await StoreSession(null, storage, cancellationToken).ConfigureAwait(false);

            SetAuthHeaders(session.Id, session.AccessToken, rest);
        }

        internal static async Task<(Model.AuthInfo Info, Srp.Proofs Proof)> RequestAccountSrpProofs(
            string username,
            string password,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var info = await RequestAuthInfo(username, rest, cancellationToken).ConfigureAwait(false);
            var proof = Srp.GenerateProofs(
                version: info.Version,
                password: password,
                username: username,
                saltBytes: info.Salt.Decode64(),
                serverEphemeralBytes: info.ServerEphemeral.Decode64(),
                modulusBytes: Srp.ParseModulus(info.Modulus)
            );

            return (info, proof);
        }

        // This function is full of side effects. It modifies the REST client, the storage and the UI.
        // The REST is expected to be configured with a basic session at this point.
        internal static async Task<AuthSession> LoginAndUpdate(
            string username,
            string password,
            IAsyncUi ui,
            IAsyncSecureStorage storage,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            // 1. Request the challenge and generate the SRP proof.
            var (authInfo, proof) = await RequestAccountSrpProofs(username, password, rest, cancellationToken).ConfigureAwait(false);

            // TODO: How many attempts do we need here? Do we need more than 2?
            for (var attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    // 2. Submit the SRP proof to the server. At this point we could get the CAPTCHA challenge.
                    var auth = await SubmitSrpProof(username, authInfo.SrpSession, proof, rest, cancellationToken).ConfigureAwait(false);

                    if (auth.PasswordMode == PasswordModeTwoPassword)
                        throw new UnsupportedFeatureException("Proton account two-password mode is not supported yet");

                    // Update the session auth
                    SetAuthHeaders(auth.SessionId, auth.AccessToken, rest);

                    // 3. Check if we need to provide 2FA. Required JSON properties may still contain null.
                    var scopes =
                        auth.Mfa.Enabled != 0
                            ? await DoMultiFactorAuth(auth.Mfa, ui, rest, cancellationToken).ConfigureAwait(false)
                            : auth.Scopes ?? throw new InternalErrorException("Account login response did not include scopes");

                    var session = new AuthSession
                    {
                        Id = auth.SessionId,
                        AccessToken = auth.AccessToken,
                        RefreshToken = auth.RefreshToken,
                        Scopes = scopes,
                    };
                    await UpdateSession(session, storage, rest, cancellationToken).ConfigureAwait(false);

                    rest.RemoveHeader("X-Pm-Human-Verification-Token-Type");
                    rest.RemoveHeader("X-Pm-Human-Verification-Token");

                    // Done
                    return session;
                }
                catch (NeedCaptchaException e)
                {
                    rest.RemoveHeader("X-Pm-Human-Verification-Token-Type");
                    rest.RemoveHeader("X-Pm-Human-Verification-Token");

                    // TODO: Support other types of human verification
                    var result = await ui.SolveCaptcha(e.Url, e.HumanVerificationToken, cancellationToken).ConfigureAwait(false);

                    // Explicitly canceled
                    if (result == IAsyncUi.CaptchaResult.Cancel)
                        throw new CanceledMultiFactorException("CAPTCHA verification cancelled by the user");

                    // Failed or something went wrong
                    if (!result.Solved)
                        throw new InternalErrorException("CAPTCHA verification failed");

                    // Update the HV token
                    rest.AddOrUpdateHeader("X-Pm-Human-Verification-Token-Type", "captcha");
                    rest.AddOrUpdateHeader("X-Pm-Human-Verification-Token", result.Token);

                    // Go another round
                }
            }

            throw new InternalErrorException("Failed to login");
        }

        internal static async Task UnlockAccount(string username, string password, RestClient rest, CancellationToken cancellationToken)
        {
            var (authInfo, proof) = await RequestAccountSrpProofs(username, password, rest, cancellationToken).ConfigureAwait(false);

            var response = await rest.PutJsonAsync<Model.Unlock>(
                    "core/v4/users/unlock",
                    new Dictionary<string, object>
                    {
                        ["ClientEphemeral"] = proof.ClientEphemeral.ToBase64(),
                        ["ClientProof"] = proof.ClientProof.ToBase64(),
                        ["SRPSession"] = authInfo.SrpSession,
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (!response.IsSuccessful)
                throw MakeError(response);

            if (!CryptographicOperations.FixedTimeEquals(response.Data!.ServerProof.Decode64(), proof.ServerProof))
                throw new InternalErrorException("Unexpected server proof during account unlock");
        }

        // Returns the scopes granted after the selected 2FA method succeeds.
        internal static async Task<string[]> DoMultiFactorAuth(Model.Mfa mfa, IAsyncUi ui, RestClient rest, CancellationToken cancellationToken)
        {
            // TODO: Allow the user to choose the 2FA method when there are multiple enabled

            if ((mfa.Enabled & MfaGoogleAuthEnabled) != 0)
            {
                return await DoTotpMultiFactorAuth(mfa, ui, rest, cancellationToken).ConfigureAwait(false);
            }

            if ((mfa.Enabled & MfaFido2Enabled) != 0)
            {
                return await DoFido2MultiFactorAuth(mfa, ui, rest, cancellationToken).ConfigureAwait(false);
            }

            throw new InternalErrorException($"Unknown 2FA method {mfa.Enabled}");
        }

        // Returns the scopes from the successful TOTP verification response.
        internal static async Task<string[]> DoTotpMultiFactorAuth(Model.Mfa mfa, IAsyncUi ui, RestClient rest, CancellationToken cancellationToken)
        {
            for (var attempt = 0; attempt < MaxGoogleAuthAttempts; attempt++)
            {
                var result = await ui.ProvideGoogleAuthPasscode(attempt, cancellationToken).ConfigureAwait(false);
                if (result == IAsyncUi.PasscodeResult.Cancel)
                    throw new CanceledMultiFactorException("Google Authenticator 2FA step cancelled by the user");

                var response = await rest.PostJsonAsync<Model.GrantedScopes>(
                        "auth/v4/2fa",
                        new Dictionary<string, object> { ["TwoFactorCode"] = result.Passcode },
                        cancellationToken
                    )
                    .ConfigureAwait(false);

                UpdateCookies(response, rest);

                // A required JSON property may still contain null.
                if (response.IsSuccessful)
                    return response.Data!.Scopes ?? throw new InternalErrorException("TOTP verification response did not include scopes");

                var error = MakeError(response);
                if (error is not BadCredentialsException)
                    throw error;
            }

            throw new BadMultiFactorException("Too many failed attempts to provide the Google Authenticator passcode");
        }

        // FIDO2 would return the granted scopes, but this method is not implemented yet.
        internal static Task<string[]> DoFido2MultiFactorAuth(Model.Mfa mfa, IAsyncUi ui, RestClient rest, CancellationToken cancellationToken)
        {
            throw new UnsupportedFeatureException($"FIDO2 2FA is not supported yet");
        }

        internal static async Task DoAuthWithExtraPassword(string username, IAsyncUi ui, RestClient rest, CancellationToken cancellationToken)
        {
            // TODO: Add cancellation token checks!
            for (var attempt = 0; attempt < MaxExtraPasswordAttempts; attempt++)
            {
                // 1. Check the session and request the SRP challenge.
                var srpData = await RequestExtraAuthInfo(username, rest, cancellationToken).ConfigureAwait(false);

                // 2. Get the extra password from the user.
                var extraPassword = await ui.ProvideExtraPassword(attempt, cancellationToken).ConfigureAwait(false);
                if (extraPassword == IAsyncUi.PasscodeResult.Cancel)
                    throw new CanceledMultiFactorException("The extra password step cancelled by the user");

                // 3. Generate the SRP challenge response.
                var proof = Srp.GenerateProofs(
                    version: srpData.Version,
                    password: extraPassword.Passcode,
                    username: username,
                    saltBytes: srpData.Salt.Decode64(),
                    serverEphemeralBytes: srpData.ServerEphemeral.Decode64(),
                    modulusBytes: Srp.ParseModulus(srpData.Modulus)
                );

                // 4. Submit the SRP proof to the server.
                try
                {
                    await SubmitExtraSrpProof(srpData.SessionId, proof, rest, cancellationToken).ConfigureAwait(false);
                    return;
                }
                catch (InvalidExtraPasswordException)
                {
                    // Do nothing, retry.
                }
                catch (TooManyInvalidExtraPasswordAttemptsException)
                {
                    break;
                }
            }

            throw new BadMultiFactorException("Too many failed attempts to provide the extra password");
        }

        internal static async Task<AuthSession?> TryRefreshAuthSessionAndUpdate(
            AuthSession authSession,
            IAsyncSecureStorage storage,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            try
            {
                var session = await RefreshAuthSession(authSession.Id, authSession.RefreshToken, rest, cancellationToken).ConfigureAwait(false);
                var updatedSession = new AuthSession
                {
                    Id = session.Id,
                    AccessToken = session.AccessToken,
                    RefreshToken = session.RefreshToken,
                    Scopes = session.Scopes ?? throw new InternalErrorException("Auth refresh response did not include scopes"),
                };

                await UpdateSession(updatedSession, storage, rest, cancellationToken).ConfigureAwait(false);
                return updatedSession;
            }
            catch (TokenExpiredException)
            {
                // The refresh token is expired as well. Erase everything and start from scratch.
                await StoreSession(null, storage, cancellationToken).ConfigureAwait(false);

                return null;
            }
        }

        internal static async Task UpdateSession(
            AuthSession session,
            IAsyncSecureStorage storage,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            await StoreSession(session, storage, cancellationToken).ConfigureAwait(false);
            SetAuthHeaders(session.Id, session.AccessToken, rest);
        }

        internal static void SetAuthHeaders(string sessionId, string accessToken, RestClient rest)
        {
            rest.AddOrUpdateHeader("X-Pm-Uid", sessionId);
            rest.AddOrUpdateHeader("Authorization", $"Bearer {accessToken}");
        }

        internal static void UpdateCookies(RestResponse response, RestClient rest)
        {
            if (response.Cookies == null)
                return;

            foreach (var name in ApiCookieNames)
            {
                if (!response.Cookies.TryGetValue(name, out var value))
                    continue;

                if (value.Length == 0)
                    rest.RemoveCookie(name);
                else
                    rest.AddOrUpdateCookie(name, value);
            }
        }

        internal static async Task<AuthSession?> LoadSession(IAsyncSecureStorage storage, CancellationToken cancellationToken)
        {
            // TODO: Convert this to a single JSON object
            var sessionId = await storage.LoadString("session-id", cancellationToken).ConfigureAwait(false);
            var accessToken = await storage.LoadString("access-token", cancellationToken).ConfigureAwait(false);
            var refreshToken = await storage.LoadString("refresh-token", cancellationToken).ConfigureAwait(false);
            var scopes = await storage.LoadString("scopes", cancellationToken).ConfigureAwait(false);

            if (sessionId.IsNullOrEmpty() || accessToken.IsNullOrEmpty() || refreshToken.IsNullOrEmpty())
                return null;

            return new AuthSession
            {
                Id = sessionId,
                AccessToken = accessToken,
                RefreshToken = refreshToken,

                // Older stored sessions have no scopes; refresh them to discover the current scopes.
                Scopes = scopes?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [],
            };
        }

        internal static async Task StoreSession(AuthSession? session, IAsyncSecureStorage storage, CancellationToken cancellationToken)
        {
            await storage.StoreString("session-id", session?.Id, cancellationToken).ConfigureAwait(false);
            await storage.StoreString("access-token", session?.AccessToken, cancellationToken).ConfigureAwait(false);
            await storage.StoreString("refresh-token", session?.RefreshToken, cancellationToken).ConfigureAwait(false);
            await storage.StoreString("scopes", session == null ? null : string.Join(" ", session.Scopes), cancellationToken).ConfigureAwait(false);
        }

        internal static async Task<Model.Session> RequestNewAuthSession(RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.PostJsonAsync<Model.Session>(
                    "auth/v4/sessions",
                    new Dictionary<string, object> { ["Payload"] = Challenge.CreatePayload(forLogin: false) },
                    cancellationToken
                )
                .ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (response.IsSuccessful)
                return response.Data!;

            throw MakeError(response);
        }

        internal static async Task<Model.Session> RefreshAuthSession(
            string sessionId,
            string refreshToken,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var response = await rest.PostJsonAsync<Model.Session>(
                    "auth/v4/refresh",
                    new Dictionary<string, object>
                    {
                        ["UID"] = sessionId,
                        ["RefreshToken"] = refreshToken,
                        ["ResponseType"] = "token",
                        ["GrantType"] = "refresh_token",
                        ["RedirectURI"] = "http://protonmail.ch",
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (response.IsSuccessful)
                return response.Data!;

            throw MakeError(response);
        }

        internal static async Task<Model.AuthInfo> RequestAuthInfo(string username, RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.PostJsonAsync<Model.AuthInfo>(
                    "auth/v4/info",
                    new Dictionary<string, object> { ["Username"] = username, ["Intent"] = "Proton" },
                    cancellationToken
                )
                .ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (response.IsSuccessful)
                return response.Data!;

            throw MakeError(response);
        }

        internal static async Task<Model.SrpData> RequestExtraAuthInfo(string username, RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync<Model.ExtraAuthInfo>(
                    $"pass/v1/user/srp/info?Username={username.EncodeUriData()}&Intent=Proton",
                    cancellationToken
                )
                .ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (response.IsSuccessful)
                return response.Data!.SrpData;

            throw MakeError(response);
        }

        internal static async Task<Model.Auth> SubmitSrpProof(
            string username,
            string srpSession,
            Srp.Proofs proof,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var response = await rest.PostJsonAsync<Model.Auth>(
                    "auth/v4",
                    new Dictionary<string, object>
                    {
                        ["Username"] = username,
                        ["ClientEphemeral"] = proof.ClientEphemeral.ToBase64(),
                        ["ClientProof"] = proof.ClientProof.ToBase64(),
                        ["SRPSession"] = srpSession,
                        ["Payload"] = Challenge.CreatePayload(forLogin: true),
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (response.IsSuccessful)
                return response.Data!;

            throw MakeError(response);
        }

        internal static async Task SubmitExtraSrpProof(string srpSession, Srp.Proofs proof, RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.PostJsonAsync<Model.Response>(
                    "pass/v1/user/srp/auth",
                    new Dictionary<string, object>
                    {
                        ["ClientEphemeral"] = proof.ClientEphemeral.ToBase64(),
                        ["ClientProof"] = proof.ClientProof.ToBase64(),
                        ["SrpSessionID"] = srpSession,
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (response.IsSuccessful)
                return;

            throw MakeError(response);
        }

        internal static async Task<OneOf<VaultInfo, NoVault>> DownloadVaultInfo(string vaultId, Session session, CancellationToken cancellationToken)
        {
            var maybeVaultShare = await RequestVaultShare(vaultId, session.Rest, cancellationToken).ConfigureAwait(false);
            if (maybeVaultShare.IsT1)
                return maybeVaultShare.AsT1; // NoVault

            return await DownloadVaultInfo(maybeVaultShare.AsT0, session.PrimaryKey, session.KeyPassphrase, session.Rest, cancellationToken)
                .ConfigureAwait(false);
        }

        internal static async Task<VaultInfo> DownloadVaultInfo(
            Model.Share vaultShare,
            Model.UserKey primaryKey,
            string keyPassphrase,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            // 1. Get the keys for the share
            var latestShareKey = await RequestShareKey(vaultShare.Id, rest, cancellationToken).ConfigureAwait(false);

            // 2. Make sure the user has a matching key
            if (latestShareKey.UserKeyId != primaryKey.Id)
                throw new InternalErrorException($"Share {vaultShare.Id} key {latestShareKey.UserKeyId} that doesn't match the user primary key");

            // 3. Decrypt the share key
            var vaultKey = await DecryptMessage(latestShareKey.Key, primaryKey.PrivateKey, keyPassphrase).ConfigureAwait(false);

            // 4. Decrypt vault info
            var vaultInfo = DecryptVaultInfo(vaultShare, vaultKey);

            // 6. Done
            return new VaultInfo(vaultShare.Id, vaultInfo.Name, vaultInfo.Description) { VaultKey = vaultKey };
        }

        internal static async Task<Vault> DownloadVaultContent(
            Model.Share vaultShare,
            Model.UserKey primaryKey,
            string keyPassphrase,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            // 1. Download the vault info
            var vaultInfo = await DownloadVaultInfo(vaultShare, primaryKey, keyPassphrase, rest, cancellationToken).ConfigureAwait(false);

            // 2. Get all the vault items
            var accounts = await DownloadVaultItems(vaultInfo.Id, vaultInfo.VaultKey, rest, cancellationToken);

            // 3. Done
            return new Vault(vaultInfo, accounts.ToArray());
        }

        internal static async Task<List<Account>> DownloadVaultItems(
            string vaultId,
            byte[] vaultKey,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var accounts = new List<Account>();
            var nextBatchMarker = "";

            // 5. Get all the vault items in batches
            do
            {
                // One batch at a time
                nextBatchMarker = await GetVaultNextItems(vaultId, vaultKey, nextBatchMarker, accounts, rest, cancellationToken)
                    .ConfigureAwait(false);
            } while (nextBatchMarker != "");

            return accounts;
        }

        internal static async Task<OneOf<Account, NoItem>> DownloadVaultItem(
            string vaultId,
            string itemId,
            byte[] vaultKey,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var response = await rest.GetAsync<Model.SingleItem>($"pass/v1/share/{vaultId}/item/{itemId}", cancellationToken).ConfigureAwait(false);

            // All good
            if (response.IsSuccessful)
                return ParseItem(response.Data!.Item, vaultKey);

            // Special case
            if (IsInvalidIdError(response))
                return NoItem.NotFound;

            // Some other error
            throw MakeError(response);
        }

        internal static async Task<Model.KeySalt[]> RequestKeySalts(RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync<Model.SaltsResponse>("core/v4/keys/salts", cancellationToken).ConfigureAwait(false);

            UpdateCookies(response, rest);

            if (response.IsSuccessful)
                return response.Data!.KeySalts;

            throw MakeError(response);
        }

        internal static async Task<Model.UserKey> RequestUserPrimaryKey(RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync<Model.UserResponse>("core/v4/users", cancellationToken).ConfigureAwait(false);
            UpdateCookies(response, rest);
            if (!response.IsSuccessful)
                throw MakeError(response);

            var user = response.Data!.User;
            if (user.Keys.Length == 0)
                throw new InternalErrorException("Expected at least one user key");

            var primaryKey = user.Keys.FirstOrDefault(x => x.Primary == 1);
            if (primaryKey == null)
                throw new InternalErrorException("Expected a primary key");

            return primaryKey;
        }

        internal static async Task<Model.Share[]> RequestAllVaultShares(RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync<Model.AllShares>("pass/v1/share", cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessful)
                throw MakeError(response);

            var shares = response.Data!.Shares;

            // Filter out only the vault shares
            return shares.Where(x => x.TargetType == Model.TargetType.Vault).ToArray();
        }

        internal static async Task<OneOf<Model.Share, NoVault>> RequestVaultShare(
            string vaultId,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var response = await rest.GetAsync<Model.SingleShare>($"pass/v1/share/{vaultId}", cancellationToken).ConfigureAwait(false);

            // All good
            if (response.IsSuccessful)
                return response.Data!.Share;

            // Special case
            if (IsInvalidIdError(response))
                return NoVault.NotFound;

            // Some other error
            throw MakeError(response);
        }

        internal static async Task<Model.ShareKey> RequestShareKey(string shareId, RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync<Model.ShareKeysRoot>($"pass/v1/share/{shareId}/key", cancellationToken).ConfigureAwait(false);

            if (!response.IsSuccessful)
                throw MakeError(response);

            var shareKeys = response.Data!.ShareKeys.Keys;
            if (shareKeys.Length == 0)
                throw new InternalErrorException("Expected at least one share key");

            // Find the latest key
            var latestShareKey = shareKeys.MaxBy(x => x.KeyRotation);
            if (latestShareKey == null)
                throw new InternalErrorException("Expected at least one share key");

            return latestShareKey;
        }

        internal static Protobuf.Vault DecryptVaultInfo(Model.Share vaultShare, byte[] vaultKey)
        {
            // The content is encoded with Protobuf and then encrypted with AES-GCM
            var encryptedShareInfo = vaultShare.Content.Decode64();
            var shareInfoProto = OnePassword.AesGcm.Decrypt(
                key: vaultKey,
                ciphertext: encryptedShareInfo.Sub(12, encryptedShareInfo.Length - 12),
                iv: encryptedShareInfo.Sub(0, 12),
                adata: "vaultcontent".ToBytes()
            );

            return Protobuf.Vault.Parser.ParseFrom(shareInfoProto);
        }

        // Appends the account to the list and returns the next batch marker
        internal static async Task<string> GetVaultNextItems(
            string shareId,
            byte[] vaultKey,
            string nextBatchMarker,
            List<Account> accounts,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var url = $"pass/v1/share/{shareId}/item";
            if (nextBatchMarker != "")
                url += $"?Since={nextBatchMarker}";

            var response = await rest.GetAsync<Model.VaultResponse>(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessful)
                throw MakeError(response);

            var vault = response.Data!.Items;

            // Reserve space
            accounts.Capacity = Math.Max(accounts.Capacity, accounts.Count + vault.Items.Length);

            foreach (var item in vault.Items)
                ParseItem(item, vaultKey).Switch(accounts.Add, _ => { });

            return vault.LastToken ?? "";
        }

        internal static OneOf<Account, NoItem> ParseItem(Model.VaultItem item, byte[] vaultKey)
        {
            // Handle deleted items
            if (item.State != ItemStateRegular)
                return NoItem.Deleted;

            var encryptedKey = item.ItemKey.Decode64();
            var key = OnePassword.AesGcm.Decrypt(
                key: vaultKey,
                ciphertext: encryptedKey.Sub(12, encryptedKey.Length - 12),
                iv: encryptedKey.Sub(0, 12),
                adata: "itemkey".ToBytes()
            );

            var encryptedContent = item.Content.Decode64();
            var content = OnePassword.AesGcm.Decrypt(
                key: key,
                ciphertext: encryptedContent.Sub(12, encryptedContent.Length - 12),
                iv: encryptedContent.Sub(0, 12),
                adata: "itemcontent".ToBytes()
            );

            var parsedItem = Item.Parser.ParseFrom(content);

            // Handle unsupported item types
            if (parsedItem.Content.ContentCase != Content.ContentOneofCase.Login)
                return NoItem.UnsupportedType;

            var metadata = parsedItem.Metadata;
            var login = parsedItem.Content.Login;

            return new Account
            {
                Id = item.Id,
                Name = metadata.Name ?? "",
                Email = login.ItemEmail ?? "",
                Username = login.ItemUsername ?? "",
                Password = login.Password ?? "",
                Urls = login.Urls?.ToArray() ?? [],
                Totp = login.TotpUri ?? "",
                Note = metadata.Note,
            };
        }

        internal static string DeriveKeyPassphrase(string password, string? saltBase64)
        {
            if (saltBase64.IsNullOrEmpty())
                return password;

            return DeriveKeyPassphrase(password, saltBase64.Decode64());
        }

        internal static string DeriveKeyPassphrase(string password, byte[] salt)
        {
            return Srp.BCryptHashPassword(password, Srp.EncodeBase64(salt, 16)).Substring(29);
        }

        internal static async Task<byte[]> DecryptMessage(string messageBase64, string privateKey, string passphrase)
        {
            return await DecryptMessage(messageBase64.Decode64(), privateKey, passphrase).ConfigureAwait(false);
        }

        internal static async Task<byte[]> DecryptMessage(byte[] message, string privateKey, string passphrase)
        {
            using var pgp = new PGP(new EncryptionKeys(privateKey, passphrase));
            using var inputStream = new MemoryStream(message);
            using var outputStream = new MemoryStream();
            await pgp.DecryptAsync(inputStream, outputStream).ConfigureAwait(false);
            return outputStream.ToArray();
        }

        internal class TokenExpiredException() : BaseException("Access token expired");

        internal class MissingLockedScopeException() : BaseException("Missing locked scope");

        internal class MissingPassScopeException() : BaseException("Missing pass scope");

        internal class InvalidExtraPasswordException() : BaseException("Invalid extra password");

        internal class TooManyInvalidExtraPasswordAttemptsException() : BaseException("Too many invalid extra password attempts");

        internal class NeedCaptchaException(string url, string humanVerificationToken) : BaseException("CAPTCHA verification required")
        {
            public string Url { get; } = url;
            public string HumanVerificationToken { get; } = humanVerificationToken;
        }

        internal static bool IsInvalidIdError(RestResponse<string> response) =>
            RestClient.TryDeserialize<Model.Error>(response.Content ?? "", out var error) && error.Code == 2061;

        internal static BaseException MakeError<T>(RestResponse<string, T> response)
        {
            if (response.IsNetworkError)
                return new NetworkErrorException($"Network error during the request to {response.RequestUri}", response.Error);

            if (!response.IsHttpOk)
            {
                // Try to parse the error object from the response
                var errorCode = 0;
                var errorText = "";
                if (RestClient.TryDeserialize<Model.Error>(response.Content ?? "", out var error))
                {
                    errorCode = error!.Code;
                    errorText = error.Text ?? "";
                }

                return errorCode switch
                {
                    401 or 10013 => new TokenExpiredException(),
                    // TODO: Check what kind of other human verification methods are there
                    // TODO: Verify that the url and the token are set
                    9001 when HasHumanVerificationMethod(error, "captcha") => new NeedCaptchaException(
                        error!.Details!.Url!,
                        error.Details.HumanVerificationToken!
                    ),
                    8002 => new BadCredentialsException("Invalid credentials"),
                    // Handle "locked" first, in case there are both "locked" and "pass"
                    9101 when HasMissingScope(error, "locked") => new MissingLockedScopeException(),
                    9108 when HasMissingScope(error, "pass") => new MissingPassScopeException(),
                    2011 => new InvalidExtraPasswordException(),
                    2026 => new TooManyInvalidExtraPasswordAttemptsException(),
                    _ => new InternalErrorException(
                        $"Request to '{response.RequestUri}' failed with HTTP status {response.StatusCode} and error {errorCode}: '{errorText}'"
                    ),
                };
            }

            if (response.Error is JsonException e)
                return new InternalErrorException("Failed to parse the response JSON", e);

            return new InternalErrorException($"Request to '{response.RequestUri}' failed", response.Error);
        }

        internal static bool HasHumanVerificationMethod(Model.Error? error, string method) =>
            error?.Details?.HumanVerificationMethods?.Contains(method) == true;

        internal static bool HasMissingScope(Model.Error? error, string scope) => error?.Details?.MissingScopes?.Contains(scope) == true;

        //
        // Data
        //

        // Android protocol
        internal const string BaseUrl = "https://pass-api.proton.me";

        // Keep the version, User-Agent and Challenge.CreateDeviceFrame paired, as in the Proton Pass Android client.
        // Android builds the User-Agent from Build.BRAND, which is lowercase on Pixel phones.
        internal const string AppVersion = "android-pass@1.40.3";
        internal const string UserAgent = "ProtonPass/1.40.3 (Android 16; google Pixel 9)";

        // These API cookies accompany authentication and subsequent vault requests.
        internal static readonly string[] ApiCookieNames = ["Session-Id", "Tag"];

        internal const int MaxExtraPasswordAttempts = 3;
        internal const int MaxFullLoginAttempts = 2;
        internal const int PasswordModeTwoPassword = 2;
        internal const int ItemStateRegular = 1;

        internal const int MfaGoogleAuthEnabled = 1;
        internal const int MfaFido2Enabled = 2;

        internal const int MaxGoogleAuthAttempts = 3;
    }
}
