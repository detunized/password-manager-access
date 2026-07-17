// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Collections.Generic;
using System.Linq;
using Newtonsoft.Json;
using PasswordManagerAccess.Common;
using R = PasswordManagerAccess.Dashlane.Response;

namespace PasswordManagerAccess.Dashlane
{
    internal static class Client
    {
        public static (R.Vault Vault, string ServerKey) OpenVault(string username, Ui ui, ISecureStorage storage, IRestTransport transport)
        {
            // See if we have access keys stored in the previous run
            // Server key is a server provided part of the password used in the vault decryption.
            // We do not store it. For OTP2 accounts it must be refreshed with a fresh OTP at every login.
            var accessKeys = LoadAccessKeys(storage);

            // If we have access keys we can try to fetch the vault
            if (accessKeys.IsValid)
            {
                try
                {
                    // OTP2 accounts require a fresh server key (obtained with an OTP) at every login.
                    // This reuses the registered device, so no browser registration is needed. For all
                    // other accounts it's a no-op that returns an empty server key.
                    var serverKey = RefreshOtp2ServerKey(username, accessKeys, ui, MakeAppRestClient(transport));
                    return (Fetch(username, accessKeys, transport), serverKey);
                }
                catch (BadCredentialsException)
                {
                    // Erase the access keys and fall through to the full login
                    EraseAccessKeys(storage);
                }
            }

            // Either we failed to fetch the vault or we didn't have access keys in the first place.
            var result = RegisterNewDeviceWithMultipleAttempts(username, ui, MakeAppRestClient(transport));

            // Store the device keys so future logins skip the browser registration. For OTP2 accounts only
            // the device keys are stored, the server key is refreshed with an OTP on each subsequent login.
            if (result.RememberMe)
                StoreAccessKeys(result.AccessKeys, storage);

            return (Fetch(username, result.AccessKeys, transport), result.AccessKeys.ServerKey);
        }

        //
        // Internal
        //

        internal record AccessKeys(string AccessKey, string SecretKey, string ServerKey)
        {
            public bool IsValid => !AccessKey.IsNullOrEmpty() && !SecretKey.IsNullOrEmpty();
            public bool IsOtp2 => !ServerKey.IsNullOrEmpty();
        }

        internal record RegisterResult(AccessKeys AccessKeys, bool RememberMe);

        internal static RegisterResult RegisterNewDeviceWithMultipleAttempts(string username, Ui ui, RestClient rest)
        {
            var mfaMethods = RequestDeviceRegistration(username, rest);
            var mfaMethod = ChooseMfaMethod(mfaMethods);

            // The device registration is completed in the browser. The page returns a token request id
            // that has to be sent to the server together with the verification code. For email 2FA the
            // page also triggers the verification email.
            var tokenRequestId = OpenRegistrationPage(username, 0, ui);

            for (var attempt = 0; ; attempt++)
            {
                var code = mfaMethod switch
                {
                    MfaMethod.Email => ui.ProvideEmailPasscode(attempt),
                    MfaMethod.Otp => ui.ProvideGoogleAuthPasscode(attempt),
                    _ => throw new InternalErrorException("Logical error"),
                };

                if (code == Ui.Passcode.Cancel)
                    throw new CanceledMultiFactorException("MFA canceled by the user");

                if (code == Ui.Passcode.Resend)
                {
                    if (mfaMethod == MfaMethod.Email)
                    {
                        // Re-open the browser to trigger a fresh email and get a new token request id
                        tokenRequestId = OpenRegistrationPage(username, attempt, ui);
                        --attempt; // There was no attempt yet, we're just resending the token
                        continue;
                    }

                    throw new InternalErrorException("Return value Resend is invalid in this context");
                }

                // Both the email token and the GA OTP are 6 digits long. When we have something else the server
                // returns a "malformed request" error. It's hard to distinguish a legitimately malformed request
                // and a wrong code. So we make sure it's always 6 digits before we send it to the server.
                switch (mfaMethod)
                {
                    case MfaMethod.Email:
                    case MfaMethod.Otp:
                        if (!(code.Code.Length == 6 && code.Code.All(char.IsDigit)))
                        {
                            --attempt; // There was no attempt yet, we're re-requesting the code from the user
                            continue;
                        }
                        break;

                    // Future proofing
                    default:
                        throw new InternalErrorException("Logical error");
                }

                string ticket;
                try
                {
                    ticket = SubmitToken(username, tokenRequestId, code.Code, rest);
                }
                catch (BadMultiFactorException)
                {
                    if (attempt == MaxMfaAttempts - 1)
                        throw new BadMultiFactorException("MFA failed too many times");

                    // Do nothing, try again
                    continue;
                }

                var info = RegisterDevice(username, ticket, code.RememberMe, rest);

                return new RegisterResult(new AccessKeys(info.AccessKey, info.SecretKey, info.ServerKey ?? ""), code.RememberMe);
            }
        }

        internal static R.VerificationMethod[] RequestDeviceRegistration(string username, RestClient rest)
        {
            return PostJson<R.VerificationMethods>(
                "authentication/GetAuthenticationMethodsForDevice",
                new Dictionary<string, object>
                {
                    ["login"] = username,
                    ["methods"] = new[] { "email_token", "totp", "duo_push", "dashlane_authenticator" },
                },
                rest
            ).Methods;
        }

        // Returns the token request id displayed by the registration page
        internal static string OpenRegistrationPage(string username, int attempt, Ui ui)
        {
            var url = $"https://www.dashlane.com/cli-device-registration?login={username.EncodeUriData()}";
            var tokenRequestId = ui.OpenInBrowser(url, attempt);

            if (tokenRequestId.IsNullOrEmpty())
                throw new CanceledMultiFactorException("Device registration canceled by the user");

            return tokenRequestId;
        }

        private enum MfaMethod
        {
            Email,
            Otp,
        }

        private static MfaMethod ChooseMfaMethod(R.VerificationMethod[] mfaMethods)
        {
            if (mfaMethods.Length == 0)
                throw new InternalErrorException("No MFA methods are provided by the server");

            if (mfaMethods.Any(x => x.Name == "totp"))
                return MfaMethod.Otp;

            if (mfaMethods.Any(x => x.Name == "email_token"))
                return MfaMethod.Email;

            var names = mfaMethods.Select(x => x.Name).JoinToString(", ");
            throw new UnsupportedFeatureException($"None of the available MFA methods are supported: [{names}]");
        }

        // Returns auth ticket
        internal static string SubmitToken(string username, string tokenRequestId, string token, RestClient rest)
        {
            return PostJson<R.TokenVerification>(
                "authentication/PerformTokenVerification",
                new Dictionary<string, object>
                {
                    ["login"] = username,
                    ["verification"] = new Dictionary<string, object>
                    {
                        ["token"] = token,
                        ["tokenRequestId"] = tokenRequestId,
                        ["intent"] = "new_device",
                    },
                },
                rest
            ).AuthTicket.Ticket;
        }

        internal static R.DeviceInfo RegisterDevice(string username, string ticket, bool rememberMe, RestClient rest)
        {
            return PostJson<R.DeviceInfo>(
                "authentication/CompleteDeviceRegistrationWithAuthTicket",
                new Dictionary<string, object>
                {
                    ["device"] = new Dictionary<string, object>
                    {
                        ["deviceName"] = ClientName,
                        ["appVersion"] = AppVersion,
                        ["platform"] = Platform,
                        ["osCountry"] = "en_US",
                        ["osLanguage"] = "en_US",
                        ["temporary"] = !rememberMe,
                    },
                    ["login"] = username,
                    ["authTicket"] = ticket,
                },
                rest
            );
        }

        // OTP2 accounts require an OTP at every login. This obtains a fresh server key using the already
        // registered device (no browser registration), so the user only enters the OTP. Returns the server
        // key, or an empty string when the account does not require OTP at every login.
        internal static string RefreshOtp2ServerKey(string username, AccessKeys accessKeys, Ui ui, RestClient rest)
        {
            if (Get2FaStatus(username, rest) != Otp2Status)
                return "";

            for (var attempt = 0; ; attempt++)
            {
                var code = ui.ProvideGoogleAuthPasscode(attempt);

                if (code == Ui.Passcode.Cancel)
                    throw new CanceledMultiFactorException("MFA canceled by the user");

                // The OTP is always 6 digits. Anything else is a malformed request, so re-request the code.
                if (!(code.Code.Length == 6 && code.Code.All(char.IsDigit)))
                {
                    --attempt;
                    continue;
                }

                try
                {
                    var ticket = SubmitLoginToken(username, accessKeys.AccessKey, code.Code, rest);
                    return CompleteLogin(username, accessKeys.AccessKey, ticket, rest);
                }
                catch (BadMultiFactorException)
                {
                    if (attempt == MaxMfaAttempts - 1)
                        throw new BadMultiFactorException("MFA failed too many times");

                    // Do nothing, try again
                }
            }
        }

        internal static string Get2FaStatus(string username, RestClient rest)
        {
            return PostJson<R.MfaStatus>(
                "authentication/Get2FAStatusUnauthenticated",
                new Dictionary<string, object> { ["login"] = username },
                rest
            ).Kind;
        }

        // Returns the auth ticket for a login with an already registered device
        internal static string SubmitLoginToken(string username, string deviceAccessKey, string token, RestClient rest)
        {
            return PostJson<R.TokenVerification>(
                "authentication/PerformTokenVerification",
                new Dictionary<string, object>
                {
                    ["login"] = username,
                    ["verification"] = new Dictionary<string, object>
                    {
                        ["token"] = token,
                        ["deviceAccessKey"] = deviceAccessKey,
                        ["intent"] = "login",
                    },
                },
                rest
            ).AuthTicket.Ticket;
        }

        // Returns the server key used to decrypt the vault of an OTP2 account
        internal static string CompleteLogin(string username, string deviceAccessKey, string ticket, RestClient rest)
        {
            return PostJson<R.LoginResult>(
                    "authentication/CompleteLoginWithAuthTicket",
                    new Dictionary<string, object>
                    {
                        ["login"] = username,
                        ["authTicket"] = ticket,
                        ["deviceAccessKey"] = deviceAccessKey,
                    },
                    rest
                ).ServerKey ?? "";
        }

        internal static T PostJson<T>(string endpoint, Dictionary<string, object> parameters, RestClient rest)
        {
            var response = rest.PostJson<R.Envelope<T>>(
                endpoint,
                parameters,
                headers: new Dictionary<string, string> { ["Accept"] = "application/json" }
            );

            if (response.IsSuccessful)
                return response.Data.Data;

            throw MakeSpecializedError(response, TryParseAuthError);
        }

        internal static R.Vault Fetch(string username, AccessKeys accessKeys, IRestTransport transport) =>
            Fetch(MakeDeviceRestClient(transport, username, accessKeys));

        internal static R.Vault Fetch(RestClient rest)
        {
            var parameters = new Dictionary<string, object>
            {
                ["timestamp"] = 0,
                ["needsKeys"] = false,
                ["teamAdminGroups"] = false,
                ["transactions"] = Array.Empty<string>(),
            };

            return PostJson<R.Vault>("sync/GetLatestContent", parameters, rest);
        }

        //
        // Error handling
        //

        internal static BaseException MakeSpecializedError(RestResponse<string> response, Func<RestResponse<string>, BaseException> parseError)
        {
            var uri = response.RequestUri;

            if (response.IsNetworkError)
                return new NetworkErrorException($"A network error occurred during a request to {uri}", response.Error);

            // First try to parse the error JSON. It has a different schema.
            var error = parseError(response);
            if (error != null)
                return error;

            // The original JSON didn't parse either. This is usually due to changed format.
            if (response.Error is JsonException)
                return new InternalErrorException($"Failed to parse JSON response from {uri} (HTTP status: ${response.StatusCode})", response.Error);

            return new InternalErrorException($"Unexpected response from {uri} (HTTP status: ${response.StatusCode})", response.Error);
        }

        internal static BaseException TryParseAuthError(RestResponse<string> response)
        {
            var uri = response.RequestUri;
            R.ErrorEnvelope errorResponse;
            try
            {
                errorResponse = JsonConvert.DeserializeObject<R.ErrorEnvelope>(response.Content);
            }
            catch (JsonException e)
            {
                return new InternalErrorException($"Invalid JSON in response from '{uri}'", e);
            }

            if (errorResponse.Errors.Length == 0)
                return null;

            var error = errorResponse.Errors[0];
            switch (error.Code?.ToLowerInvariant())
            {
                case "user_not_found":
                    return new BadCredentialsException($"Invalid username: '{error.Message}'");
                case "invalid_authentication":
                case "unknown_userdevice_key":
                    return new BadCredentialsException($"Invalid access codes: '{error.Message}'");
                case "verification_failed":
                    return new BadMultiFactorException($"MFA failed: '{error.Message}'");
                default:
                    return new InternalErrorException($"Request failed with error: '{error.Message}'");
            }
        }

        internal static BaseException TryParseFetchError(RestResponse<string> response)
        {
            var uri = response.RequestUri;
            R.FetchError error;
            try
            {
                error = JsonConvert.DeserializeObject<R.FetchError>(response.Content);
            }
            catch (JsonException e)
            {
                return new InternalErrorException($"Invalid JSON in response from '{uri}'", e);
            }

            // "authentification" misspelled on the Dashlane side
            if (error.Type == "message" && error.Content == "Incorrect authentification")
                return new BadCredentialsException("Invalid credentials");

            return new InternalErrorException($"Request failed with error: '{error.Content}'");
        }

        //
        // Rest clients
        //

        internal static RestClient MakeAppRestClient(IRestTransport transport) => MakeRestClient(new Dl1AppRequestSigner(), transport);

        internal static RestClient MakeDeviceRestClient(IRestTransport transport, string username, AccessKeys accessKeys) =>
            MakeRestClient(
                new Dl1DeviceRequestSigner
                {
                    Username = username,
                    DeviceAccessKey = accessKeys.AccessKey,
                    DeviceSecretKey = accessKeys.SecretKey,
                },
                transport
            );

        internal static RestClient MakeRestClient(IRequestSigner signer, IRestTransport transport) =>
            new(
                transport,
                AuthApiBaseUrl,
                signer,
                defaultHeaders: new Dictionary<string, string>(2) { ["Dashlane-Client-Agent"] = ClientAgent, ["User-Agent"] = UserAgent }
            );

        //
        // Storage
        //

        internal static AccessKeys LoadAccessKeys(ISecureStorage storage) =>
            // We don't store the server key
            new(storage.LoadString(DeviceAccessKeyKey), storage.LoadString(DeviceSecretKeyKey), "");

        internal static void StoreAccessKeys(AccessKeys accessKeys, ISecureStorage storage)
        {
            // We don't store the server key
            storage.StoreString(DeviceAccessKeyKey, accessKeys.AccessKey);
            storage.StoreString(DeviceSecretKeyKey, accessKeys.SecretKey);
        }

        internal static void EraseAccessKeys(ISecureStorage storage)
        {
            storage.StoreString(DeviceAccessKeyKey, "");
            storage.StoreString(DeviceSecretKeyKey, "");
        }

        //
        // Data
        //

        // Storage keys
        private const string DeviceAccessKeyKey = "device-access-key";
        private const string DeviceSecretKeyKey = "device-secret-key";

        private const string AuthApiBaseUrl = "https://api.dashlane.com/v1/";
        private const string UserAgent = "Dashlane CLI v6.2628.1";
        private const string AppVersion = "6.2628.1";
        private const string Platform = "server_cli";
        private const string ClientName = "hostname.local - darwin-arm64";
        private const int MaxMfaAttempts = 3;

        // Get2FAStatusUnauthenticated returns this when the account requires an OTP at every login (OTP2)
        private const string Otp2Status = "totp_login";
        private const string ClientAgent =
            $$"""{"version":"{{AppVersion}}","platform":"{{Platform}}","osversion":"darwin-arm64","partner":"dashlane"}""";
    }
}
