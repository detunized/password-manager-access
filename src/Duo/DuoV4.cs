// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using HtmlAgilityPack;
using OneOf;
using PasswordManagerAccess.Common;
using R = PasswordManagerAccess.Duo.ResponseV4;
using R1 = PasswordManagerAccess.Duo.ResponseV1;

namespace PasswordManagerAccess.Duo
{
    internal static class DuoV4
    {
        public static DuoResult Authenticate(string authUrl, IDuoUi ui, IRestTransport transport, ISimpleLogger logger = null)
        {
            return AuthenticateAsync(authUrl, [], new DuoUiToAsyncUiAdapter(ui), transport, logger, CancellationToken.None)
                .GetAwaiter()
                .GetResult()
                .AsT0;
        }

        public static async Task<OneOf<DuoResult, MfaMethod, DuoCancelled>> AuthenticateAsync(
            string authUrl,
            MfaMethod[] otherMethods,
            IDuoAsyncUi ui,
            IRestTransport transport,
            ISimpleLogger logger,
            CancellationToken cancellationToken
        )
        {
            var rest = new RestClient(transport, defaultHeaders: Browser.Headers, logger: logger);

            // 1. First get the main page
            var (html, url, cookies) = await GetMainHtml(authUrl, rest, cancellationToken).ConfigureAwait(false);

            // Traditional prompts redirect to a frameless V3 URL but still use the form-based flow.
            if (html.DocumentNode.SelectSingleNode("//form[@id='plugin_form']") != null)
            {
                if (url.Contains("/frame/frameless/v3/auth"))
                    return await Traditional
                        .AuthenticateAsync(html, url, cookies, otherMethods, ui, transport, logger, cancellationToken)
                        .ConfigureAwait(false);

                return await Legacy
                    .AuthenticateAsync(html, url, cookies, otherMethods, ui, transport, logger, cancellationToken)
                    .ConfigureAwait(false);
            }

            // A frameless V3 redirect without the expected form cannot be handled here.
            if (url.Contains("/frame/frameless/v3/auth"))
                return DuoResult.RedirectToV1;

            return await AuthenticatePrompt(html, url, cookies, otherMethods, ui, transport, logger, cancellationToken).ConfigureAwait(false);
        }

        //
        // Internal
        //

        internal record struct MainHtml(HtmlDocument Html, string RedirectUrl, Dictionary<string, string> Cookies);

        internal static async Task<MainHtml> GetMainHtml(string authUrl, RestClient rest, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync(authUrl, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessful)
                throw Util.MakeSpecializedError(response);

            return new MainHtml(Util.Parse(response.Content), response.RequestUri.AbsoluteUri, response.Cookies);
        }

        internal record struct CodeState(string Code, string State);

        internal static CodeState ExtractResult(string redirectUrl)
        {
            var code =
                Url.ExtractQueryParameter(redirectUrl, "code")
                ?? Url.ExtractQueryParameter(redirectUrl, "duo_code")
                ?? throw Util.MakeInvalidResponseError("failed to find the 'duo_code' auth token");

            var state = Url.ExtractQueryParameter(redirectUrl, "state") ?? "";

            return new CodeState(code, state);
        }

        //
        // Duo V4 prompt flow. The HTML only bootstraps the prompt root; device
        // and factor state is fetched from /prompt/{sid}/... JSON endpoints.
        //

        internal record struct Keys(string AKey, string AuthKey);

        internal static Keys ExtractKeys(HtmlDocument html)
        {
            var root = html.DocumentNode.SelectSingleNode("//div[@id='pwl-prompt-root']");
            if (root == null)
                throw Util.MakeInvalidResponseError("Duo HTML: pwl-prompt-root is not found");

            var aKey = root.GetAttributeValue("data-akey", "");
            if (aKey.IsNullOrEmpty())
                throw Util.MakeInvalidResponseError("Duo HTML: data-akey is missing from pwl-prompt-root");

            var authKey = root.GetAttributeValue("data-authkey", "");
            if (authKey.IsNullOrEmpty())
                throw Util.MakeInvalidResponseError("Duo HTML: data-authkey is missing from pwl-prompt-root");

            return new Keys(aKey, authKey);
        }

        internal static async Task<OneOf<DuoResult, MfaMethod, DuoCancelled>> AuthenticatePrompt(
            HtmlDocument html,
            string url,
            Dictionary<string, string> cookies,
            MfaMethod[] otherMethods,
            IDuoAsyncUi ui,
            IRestTransport transport,
            ISimpleLogger logger,
            CancellationToken cancellationToken
        )
        {
            var keys = ExtractKeys(html);
            var rest = new RestClient(
                transport,
                $"https://{new Uri(url).Host}/prompt/{keys.AKey}/",
                defaultHeaders: Browser.Headers,
                defaultCookies: cookies,
                logger: logger
            );
            var bareRest = new RestClient(transport, defaultHeaders: Browser.Headers, defaultCookies: cookies, logger: logger);
            var devices = await GetDevices(keys.AuthKey, rest, cancellationToken).ConfigureAwait(false);
            if (devices.Length == 0)
                throw Util.MakeInvalidResponseError("no devices are registered for authentication");

            const int maxAttempts = 3;
            try
            {
                for (var attempt = 0; attempt < maxAttempts; attempt += 1)
                {
                    var factorResult = await ui.ChooseDuoFactor(devices, otherMethods, cancellationToken).ConfigureAwait(false);

                    switch (factorResult.Value)
                    {
                        case MfaMethod mfa:
                            return mfa;
                        case DuoCancelled cancelled:
                            return cancelled;
                    }

                    var choice = factorResult.AsT0;
                    var result = await AuthenticateChoice(choice, keys.AuthKey, ui, rest, bareRest, cancellationToken).ConfigureAwait(false);
                    switch (result.Value)
                    {
                        case RetryChoice:
                            continue;
                        case DuoCancelled cancelled:
                            return cancelled;
                        case CodeState codeState:
                            return new DuoResult(codeState.Code, codeState.State, choice.RememberMe);
                        default:
                            throw Util.MakeInvalidResponseError($"unexpected Duo choice result: {result.Value}");
                    }
                }

                return new DuoCancelled($"Duo: too many failed attempts ({maxAttempts})");
            }
            finally
            {
                await ui.DuoDone(cancellationToken).ConfigureAwait(false);
            }
        }

        private readonly record struct RetryChoice;

        private static async Task<OneOf<CodeState, RetryChoice, DuoCancelled>> AuthenticateChoice(
            DuoChoice choice,
            string authKey,
            IDuoAsyncUi ui,
            RestClient rest,
            RestClient bareRest,
            CancellationToken cancellationToken
        )
        {
            if (choice.Factor == DuoFactor.SendPasscodesBySms)
            {
                await SendSmsCode(authKey, choice, rest, cancellationToken).ConfigureAwait(false);

                return await SubmitPasscodeChoice(
                        choice,
                        authKey,
                        ui,
                        rest,
                        bareRest,
                        cancellationToken,
                        code => SubmitSmsCode(authKey, choice, code, ui, rest, cancellationToken)
                    )
                    .ConfigureAwait(false);
            }

            if (IsHardtoken(choice))
                return await SubmitPasscodeChoice(
                        choice,
                        authKey,
                        ui,
                        rest,
                        bareRest,
                        cancellationToken,
                        code => SubmitHardtokenCode(authKey, code, ui, rest, cancellationToken)
                    )
                    .ConfigureAwait(false);

            if (choice.Factor == DuoFactor.Passcode)
                return await SubmitPasscodeChoice(
                        choice,
                        authKey,
                        ui,
                        rest,
                        bareRest,
                        cancellationToken,
                        code => SubmitMobileOtpCode(authKey, code, ui, rest, cancellationToken)
                    )
                    .ConfigureAwait(false);

            return await SubmitPollingChoice(choice, authKey, ui, rest, bareRest, cancellationToken).ConfigureAwait(false);
        }

        private static async Task<OneOf<CodeState, RetryChoice, DuoCancelled>> SubmitPasscodeChoice(
            DuoChoice choice,
            string authKey,
            IDuoAsyncUi ui,
            RestClient rest,
            RestClient bareRest,
            CancellationToken cancellationToken,
            Func<string, Task<bool>> submitCode
        )
        {
            var passcodeResult = await ui.ProvideDuoPasscode(choice.Device, cancellationToken).ConfigureAwait(false);
            switch (passcodeResult.Value)
            {
                case DuoPasscode p:
                    if (!await submitCode(p.Passcode).ConfigureAwait(false))
                        return new RetryChoice();

                    var codeState = await FetchResult(authKey, rest, bareRest, cancellationToken).ConfigureAwait(false);
                    return codeState;
                case DuoCancelled cancelled:
                    return cancelled;
            }

            throw Util.MakeInvalidResponseError("unexpected Duo passcode result");
        }

        private static async Task<OneOf<CodeState, RetryChoice, DuoCancelled>> SubmitPollingChoice(
            DuoChoice choice,
            string authKey,
            IDuoAsyncUi ui,
            RestClient rest,
            RestClient bareRest,
            CancellationToken cancellationToken
        )
        {
            var result = await SubmitInteractiveFactorAndWaitForResult(authKey, choice, ui, rest, bareRest, cancellationToken).ConfigureAwait(false);
            if (result == null)
            {
                // Duo's own UI treats a declined call as terminal (shows "Try again" but doesn't auto-retry),
                // so don't loop back into ChooseDuoFactor and dial the user again.
                if (choice.Factor == DuoFactor.Call)
                    return new DuoCancelled("Phone call declined");

                return new RetryChoice();
            }

            return result.Value;
        }

        internal static async Task<DuoDevice[]> GetDevices(
            HtmlDocument html,
            string url,
            Dictionary<string, string> cookies,
            IRestTransport transport,
            ISimpleLogger logger,
            CancellationToken cancellationToken
        )
        {
            var keys = ExtractKeys(html);
            var rest = new RestClient(
                transport,
                $"https://{new Uri(url).Host}/prompt/{keys.AKey}/",
                defaultHeaders: Browser.Headers,
                defaultCookies: cookies,
                logger: logger
            );
            return await GetDevices(keys.AuthKey, rest, cancellationToken).ConfigureAwait(false);
        }

        internal static async Task<DuoDevice[]> GetDevices(string authKey, RestClient rest, CancellationToken cancellationToken)
        {
            var encodedAuthKey = authKey.EncodeUriData();
            var encodedBrowserFeatures = BrowserFeatures.EncodeUriData();

            await GetPromptResponse(rest, $"auth/payload?authkey={encodedAuthKey}&browser_features={encodedBrowserFeatures}", cancellationToken)
                .ConfigureAwait(false);

            var evaluation = await GetPromptResponse<R.PromptEvaluation>(
                    rest,
                    $"pre_authn/evaluation?authkey={encodedAuthKey}&browser_features={encodedBrowserFeatures}",
                    cancellationToken
                )
                .ConfigureAwait(false);

            return ParseEvaluation(evaluation);
        }

        internal static async Task GetPromptResponse(RestClient rest, string endpoint, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync<Response.Envelope<object>>(endpoint, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessful)
                throw Util.MakeSpecializedError((RestResponse)response);

            if (response.Data.Status == "OK")
                return;

            throw Util.MakeSpecializedError(response);
        }

        internal static async Task<T> GetPromptResponse<T>(RestClient rest, string endpoint, CancellationToken cancellationToken)
        {
            var response = await rest.GetAsync<Response.Envelope<T>>(endpoint, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessful)
                throw Util.MakeSpecializedError((RestResponse)response);

            if (response.Data.Status == "OK" && response.Data.Payload != null)
                return response.Data.Payload;

            throw Util.MakeSpecializedError(response);
        }

        internal static async Task<T> PostPromptResponse<T>(
            RestClient rest,
            string endpoint,
            Dictionary<string, object> parameters,
            CancellationToken cancellationToken
        )
        {
            var response = await rest.PostJsonAsync<Response.Envelope<T>>(endpoint, parameters, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessful)
                throw Util.MakeSpecializedError((RestResponse)response);

            if (response.Data.Status == "OK" && response.Data.Payload != null)
                return response.Data.Payload;

            throw Util.MakeSpecializedError(response);
        }

        // Used only for factors that follow the "submit → poll" pattern (push and phone call).
        // The single-shot factors (mobile_otp, hardtoken, sms_otp) have their own submit helpers
        // that return the verdict directly, without involving SubmitFactor or PollForResultUrl.
        internal static async Task<string> SubmitFactor(string authKey, DuoChoice choice, RestClient rest, CancellationToken cancellationToken)
        {
            var parameters = new Dictionary<string, object> { ["authkey"] = authKey, ["pkey"] = choice.Device.Id };

            // Phone call posts to /auth/factors/phone_call directly; push takes the /auth suffix.
            var slug = GetFactorEndpoint(choice.Factor);
            var endpoint = choice.Factor == DuoFactor.Call ? $"auth/factors/{slug}" : $"auth/factors/{slug}/auth";

            var submit = await PostPromptResponse<R.FactorSubmit>(rest, endpoint, parameters, cancellationToken).ConfigureAwait(false);

            return submit.PushTransactionId ?? submit.TransactionId ?? "";
        }

        // Mobile OTP submission is single-shot: POST to /auth/factors/mobile_otp with the Duo Mobile
        // passcode (and no pkey — Duo doesn't tie a Duo Mobile code to a specific enrolled phone).
        internal static async Task<bool> SubmitMobileOtpCode(
            string authKey,
            string code,
            IDuoAsyncUi ui,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var parameters = new Dictionary<string, object> { ["authkey"] = authKey, ["mobile_otp"] = code };
            var response = await PostPromptResponse<R.AuthResult>(rest, "auth/factors/mobile_otp", parameters, cancellationToken)
                .ConfigureAwait(false);

            var isAllowed = response.AuthnEvaluation?.IsAllowed ?? false;
            var label = AuthStatusLabel(response.AuthnEvaluation?.StatusEnum ?? 0);
            await Util.UpdateUi(isAllowed ? DuoStatus.Success : DuoStatus.Error, label, ui, cancellationToken).ConfigureAwait(false);
            return isAllowed;
        }

        // Hardtoken submission is single-shot: POST to /auth/factors/hardtoken with the typed code,
        // no pkey (the token isn't device-bound), no poll afterwards. Response is the standard
        // AuthResult shape — authn_evaluation.is_allowed is the verdict.
        internal static async Task<bool> SubmitHardtokenCode(
            string authKey,
            string code,
            IDuoAsyncUi ui,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var parameters = new Dictionary<string, object> { ["authkey"] = authKey, ["hardtoken_code"] = code };
            var response = await PostPromptResponse<R.AuthResult>(rest, "auth/factors/hardtoken", parameters, cancellationToken)
                .ConfigureAwait(false);

            var isAllowed = response.AuthnEvaluation?.IsAllowed ?? false;
            var label = AuthStatusLabel(response.AuthnEvaluation?.StatusEnum ?? 0);
            await Util.UpdateUi(isAllowed ? DuoStatus.Success : DuoStatus.Error, label, ui, cancellationToken).ConfigureAwait(false);
            return isAllowed;
        }

        internal static async Task SendSmsCode(string authKey, DuoChoice choice, RestClient rest, CancellationToken cancellationToken)
        {
            var transactionId = await InitializeSms(authKey, choice, rest, cancellationToken).ConfigureAwait(false);
            if (transactionId.IsNullOrEmpty())
                throw Util.MakeInvalidResponseError("SMS transaction ID (txid) is expected but wasn't found");

            await PollSms(authKey, transactionId, rest, cancellationToken).ConfigureAwait(false);
        }

        internal static async Task<string> InitializeSms(string authKey, DuoChoice choice, RestClient rest, CancellationToken cancellationToken)
        {
            var parameters = new Dictionary<string, object> { ["authkey"] = authKey, ["pkey"] = choice.Device.Id };
            var submit = await PostPromptResponse<R.FactorSubmit>(rest, "auth/factors/sms_otp/initialize", parameters, cancellationToken)
                .ConfigureAwait(false);

            return submit.TransactionId ?? submit.PushTransactionId ?? "";
        }

        internal static Task PollSms(string authKey, string transactionId, RestClient rest, CancellationToken cancellationToken) =>
            GetPromptResponse(
                rest,
                $"auth/factors/sms_otp/poll?authkey={authKey.EncodeUriData()}&txid={transactionId.EncodeUriData()}",
                cancellationToken
            );

        internal static async Task<bool> SubmitSmsCode(
            string authKey,
            DuoChoice choice,
            string code,
            IDuoAsyncUi ui,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            var parameters = new Dictionary<string, object>
            {
                ["authkey"] = authKey,
                ["code"] = code,
                ["pkey"] = choice.Device.Id,
            };
            var response = await PostPromptResponse<R.AuthResult>(rest, "auth/factors/sms_otp/auth", parameters, cancellationToken)
                .ConfigureAwait(false);

            var isAllowed = response.AuthnEvaluation?.IsAllowed ?? false;
            var label = AuthStatusLabel(response.AuthnEvaluation?.StatusEnum ?? 0);
            await Util.UpdateUi(isAllowed ? DuoStatus.Success : DuoStatus.Error, label, ui, cancellationToken).ConfigureAwait(false);
            return isAllowed;
        }

        internal static async Task<CodeState?> SubmitInteractiveFactorAndWaitForResult(
            string authKey,
            DuoChoice choice,
            IDuoAsyncUi ui,
            RestClient rest,
            RestClient bareRest,
            CancellationToken cancellationToken
        )
        {
            var transactionId = await SubmitFactor(authKey, choice, rest, cancellationToken).ConfigureAwait(false);
            if (transactionId.IsNullOrEmpty())
                throw Util.MakeInvalidResponseError("transaction ID (txid) is expected but wasn't found");

            if (!await PollForResultUrl(authKey, choice, transactionId, ui, rest, cancellationToken).ConfigureAwait(false))
                return null;

            return await FetchResult(authKey, rest, bareRest, cancellationToken).ConfigureAwait(false);
        }

        internal static async Task<bool> PollForResultUrl(
            string authKey,
            DuoChoice choice,
            string transactionId,
            IDuoAsyncUi ui,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            if (choice.Factor == DuoFactor.Call)
                return await PollPhoneCallForResult(authKey, transactionId, ui, rest, cancellationToken).ConfigureAwait(false);

            const int maxPollAttempts = 100;
            var endpoint =
                $"auth/factors/{GetFactorEndpoint(choice.Factor)}/status?authkey={authKey.EncodeUriData()}&push_txid={transactionId.EncodeUriData()}";

            for (var i = 0; i < maxPollAttempts; i += 1)
            {
                var response = await GetPromptResponse<R.FactorStatusEnvelope>(rest, endpoint, cancellationToken).ConfigureAwait(false);
                if (response.Result == null)
                    continue;

                // "STATUS" means "still polling"; "SUCCESS"/"FAILURE" are terminal.
                // For terminal responses the outer outcome string lies (it says "SUCCESS" even on denial);
                // authn_evaluation.is_allowed is the real verdict.
                if (string.Equals(response.Result.Outcome, "STATUS", StringComparison.OrdinalIgnoreCase))
                {
                    await Util.UpdateUi(DuoStatus.Info, AuthStatusLabel(response.Result.StatusEnum), ui, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                var verdict = response.Result.AuthResult?.AuthnEvaluation;
                var isAllowed = verdict?.IsAllowed ?? false;
                await Util.UpdateUi(isAllowed ? DuoStatus.Success : DuoStatus.Error, AuthStatusLabel(verdict?.StatusEnum ?? 0), ui, cancellationToken)
                    .ConfigureAwait(false);
                return isAllowed;
            }

            throw Util.MakeInvalidResponseError("expected to receive a valid result or error, got none of it");
        }

        // Phone call poll returns a different shape than push/mobile_otp:
        // {"result":"STATUS","status_enum":N} while ringing; a terminal poll returns "SUCCESS"
        // regardless of outcome and carries the verdict in auth_result.authn_evaluation.is_allowed.
        internal static async Task<bool> PollPhoneCallForResult(
            string authKey,
            string transactionId,
            IDuoAsyncUi ui,
            RestClient rest,
            CancellationToken cancellationToken
        )
        {
            const int maxPollAttempts = 100;
            var endpoint = $"auth/factors/phone_call/poll?authkey={authKey.EncodeUriData()}&txid={transactionId.EncodeUriData()}";

            for (var i = 0; i < maxPollAttempts; i += 1)
            {
                var response = await GetPromptResponse<R.PhoneCallStatus>(rest, endpoint, cancellationToken).ConfigureAwait(false);
                var outcome = response.Result ?? "";

                if (outcome.Equals("STATUS", StringComparison.OrdinalIgnoreCase))
                {
                    await Util.UpdateUi(DuoStatus.Info, AuthStatusLabel(response.StatusEnum), ui, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                var verdict = response.AuthResult?.AuthnEvaluation;
                var isAllowed = verdict?.IsAllowed ?? false;
                await Util.UpdateUi(isAllowed ? DuoStatus.Success : DuoStatus.Error, AuthStatusLabel(verdict?.StatusEnum ?? 0), ui, cancellationToken)
                    .ConfigureAwait(false);
                return isAllowed;
            }

            throw Util.MakeInvalidResponseError("expected to receive a valid result or error, got none of it");
        }

        internal static async Task<CodeState> FetchResult(string authKey, RestClient rest, RestClient bareRest, CancellationToken cancellationToken)
        {
            try
            {
                // 1. The browser sends this before finalize for a side effect only; we don't depend on the result
                await rest.PostJsonAsync("auth/remember_me", new Dictionary<string, object> { ["authkey"] = authKey }, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch
            {
                // Non-fatal
            }

            // 2. Finalize the auth and fetch the URL that starts the redirect chain
            var finalizeAuth = await GetPromptResponse<R.FinalizeAuth>(
                    rest,
                    $"auth/finalize_auth?authkey={authKey.EncodeUriData()}",
                    cancellationToken
                )
                .ConfigureAwait(false);

            if (finalizeAuth.Url.IsNullOrEmpty())
                throw Util.MakeInvalidResponseError("finalize auth URL is expected but wasn't found");

            // 3. Walk the redirect chain. It terminates either at an https response or at a non-http(s) deep link
            // like onepassword://; both carry the code and state in the URL.
            var done = await bareRest.GetAsync(finalizeAuth.Url, cancellationToken).ConfigureAwait(false);
            if (done.IsHttpOk || done.IsHttpRedirect)
                return ExtractResult(done.RequestUri.AbsoluteUri);

            throw Util.MakeSpecializedError(done);
        }

        internal static DuoDevice[] ParseEvaluation(R.PromptEvaluation evaluation)
        {
            // Prefer the nested location (present on all tenants); fall back to the legacy top-level one.
            var factors = (evaluation?.AuthFactorsContext?.AvailableFactors ?? evaluation?.AvailableFactors)?.Factors;
            if (factors == null)
                return [];

            var names = new Dictionary<string, string>();
            var order = new List<string>();
            var factorsByDevice = new Dictionary<string, List<DuoFactor>>();

            void AddFactor(string pKey, string name, DuoFactor duoFactor)
            {
                if (!factorsByDevice.TryGetValue(pKey, out var deviceFactors))
                {
                    factorsByDevice[pKey] = deviceFactors = [];
                    order.Add(pKey);
                }

                if (!deviceFactors.Contains(duoFactor))
                    deviceFactors.Add(duoFactor);

                // A factor carrying device_info/phone_info knows the device name;
                // a factor with only pkeys[] doesn't. Let any named factor fill it in.
                if (!name.IsNullOrEmpty() && !names.ContainsKey(pKey))
                    names[pKey] = name;
            }

            foreach (var factor in factors.Where(x => x != null))
            {
                var duoFactor = MapFactor(factor.Type);
                if (duoFactor == null)
                    continue;

                // Hardtokens are not tied to a registered device, surface them as a single synthetic device.
                if (factor.Type == "hardtoken")
                {
                    AddFactor(HardtokenDeviceId, HardtokenDeviceName, duoFactor.Value);
                    continue;
                }

                foreach (var pKey in GetDeviceKeys(factor))
                    AddFactor(pKey, GetDeviceName(factor), duoFactor.Value);
            }

            return order.Select(pKey => new DuoDevice(pKey, names.GetValueOrDefault(pKey, pKey), factorsByDevice[pKey].ToArray())).ToArray();
        }

        internal static DuoFactor? MapFactor(string factorType)
        {
            return factorType switch
            {
                "push" => DuoFactor.Push,
                "mobile_otp" => DuoFactor.Passcode,
                "sms_otp" => DuoFactor.SendPasscodesBySms,
                "phone_call" => DuoFactor.Call,
                "hardtoken" => DuoFactor.Passcode,
                _ => null,
            };
        }

        internal static (DuoStatus Status, string Text) GetResponseStatus(R.FactorStatus response)
        {
            var status = response.Outcome switch
            {
                "SUCCESS" => DuoStatus.Success,
                "FAILURE" => DuoStatus.Error,
                _ => DuoStatus.Info,
            };

            return (status, response.Reason ?? "");
        }

        // Subset of Duo's AuthStatusMsgSlim enum covering the status_enum values we encounter on the wire.
        // See entrypoints/auth.js in the Universal Prompt bundle for the full table.
        internal static string AuthStatusLabel(int statusEnum) =>
            statusEnum switch
            {
                1 => "Calling",
                2 => "Dialing",
                4 => "Answered",
                5 => "Authenticated",
                6 => "Login request denied",
                9 => "No keys pressed",
                11 => "Incorrect passcode",
                13 => "Push sent",
                _ => "",
            };

        internal static string GetFactorEndpoint(DuoFactor factor)
        {
            return factor switch
            {
                DuoFactor.Push => "push",
                DuoFactor.Passcode => "mobile_otp",
                DuoFactor.SendPasscodesBySms => "sms_otp",
                DuoFactor.Call => "phone_call",
                _ => throw Util.MakeInvalidResponseError($"unsupported Duo factor: {factor}"),
            };
        }

        private static bool IsHardtoken(DuoChoice choice) => choice.Device.Id == HardtokenDeviceId;

        internal static IEnumerable<string> GetDeviceKeys(R.PromptFactor factor)
        {
            var devicePKey = factor.Device?.PKey;
            if (!devicePKey.IsNullOrEmpty())
            {
                yield return devicePKey;
                yield break;
            }

            var phonePKey = factor.Phone?.PKey;
            if (!phonePKey.IsNullOrEmpty())
            {
                yield return phonePKey;
                yield break;
            }

            if (factor.PKeys != null)
                foreach (var pKey in factor.PKeys)
                    if (!pKey.IsNullOrEmpty())
                        yield return pKey;
        }

        internal static string GetDeviceName(R.PromptFactor factor)
        {
            var name = factor.Device?.Name;
            if (!name.IsNullOrEmpty())
                return name;

            return factor.Phone?.Name ?? "";
        }

        // Synthetic id and name for the hardtoken "device" (hardtokens are not tied to a registered device).
        internal const string HardtokenDeviceId = "hardtoken";
        internal const string HardtokenDeviceName = "Hardware token";

        // Browser feature payload sent before evaluation. Duo validates the shape.
        private const string BrowserFeatures =
            """{"touch_supported":false,"platform_authenticator_status":"available","webauthn_supported":true,"screen_resolution_height":1440,"screen_resolution_width":2560,"screen_color_depth":30,"is_uvpa_available":true,"client_capabilities_uvpa":true}""";

        //
        // Traditional prompt reached through a V4 authorization URL. The initial form redirects to
        // the V3 prompt, while the final result still uses the V4 OIDC code and state.
        //

        internal static class Traditional
        {
            public static async Task<OneOf<DuoResult, MfaMethod, DuoCancelled>> AuthenticateAsync(
                HtmlDocument html,
                string url,
                Dictionary<string, string> cookies,
                MfaMethod[] otherMethods,
                IDuoAsyncUi ui,
                IRestTransport transport,
                ISimpleLogger logger,
                CancellationToken cancellationToken
            )
            {
                var prompt = await Legacy
                    .SubmitSystemProperties(
                        html,
                        url,
                        cookies,
                        new RestClient(transport, defaultHeaders: Browser.Headers, logger: logger),
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                var (sid, devices) = DuoV1.ParseFrame(prompt.Html);
                var xsrf = ExtractXsrf(prompt.Html);

                var rest = new RestClient(
                    transport,
                    $"https://{new Uri(prompt.RedirectUrl).Host}",
                    defaultHeaders: Browser.Headers.MergeCopy(new Dictionary<string, string> { ["X-Xsrftoken"] = xsrf }),
                    defaultCookies: prompt.Cookies,
                    logger: logger
                );

                try
                {
                    while (true)
                    {
                        var factorResult = await ui.ChooseDuoFactor(devices, otherMethods, cancellationToken).ConfigureAwait(false);
                        switch (factorResult.Value)
                        {
                            case MfaMethod mfa:
                                return mfa;
                            case DuoCancelled cancelled:
                                return cancelled;
                        }

                        var choice = factorResult.AsT0;
                        if (choice.Factor == DuoFactor.SendPasscodesBySms)
                        {
                            await DuoV1.SubmitFactor(sid, choice, "", rest, cancellationToken).ConfigureAwait(false);
                            choice = choice with { Factor = DuoFactor.Passcode };
                        }

                        var passcode = "";
                        if (choice.Factor == DuoFactor.Passcode)
                        {
                            var passcodeResult = await ui.ProvideDuoPasscode(choice.Device, cancellationToken).ConfigureAwait(false);
                            switch (passcodeResult.Value)
                            {
                                case DuoPasscode p:
                                    passcode = p.Passcode;
                                    break;
                                case DuoCancelled cancelled:
                                    return cancelled;
                            }
                        }

                        var txid = await DuoV1.SubmitFactor(sid, choice, passcode, rest, cancellationToken).ConfigureAwait(false);
                        if (txid.IsNullOrEmpty())
                            throw Util.MakeInvalidResponseError("transaction ID (txid) is expected but wasn't found");

                        var pollResult = await PollForResult(sid, txid, ui, rest, cancellationToken).ConfigureAwait(false);
                        if (!pollResult.IsSuccess)
                            continue;

                        if (!pollResult.ResultUrl.IsNullOrEmpty())
                            await FetchResult(sid, pollResult.ResultUrl, ui, rest, cancellationToken).ConfigureAwait(false);

                        var result = await Exit(sid, txid, xsrf, rest, cancellationToken).ConfigureAwait(false);
                        return new DuoResult(result.Code, result.State, choice.RememberMe);
                    }
                }
                finally
                {
                    await ui.DuoDone(cancellationToken).ConfigureAwait(false);
                }
            }

            internal static string ExtractXsrf(HtmlDocument html)
            {
                var xsrf = html.DocumentNode.SelectSingleNode("//form[@id='login-form']/input[@name='_xsrf']")?.GetAttributeValue("value", "");
                if (xsrf.IsNullOrEmpty())
                    throw Util.MakeInvalidResponseError("failed to find the 'xsrf' token");

                return xsrf;
            }

            internal readonly record struct PollResult(bool IsSuccess, string ResultUrl);

            internal static async Task<PollResult> PollForResult(
                string sid,
                string txid,
                IDuoAsyncUi ui,
                RestClient rest,
                CancellationToken cancellationToken
            )
            {
                const int maxPollAttempts = 100;

                for (var i = 0; i < maxPollAttempts; i += 1)
                {
                    var response = await Util.PostForm<R1.Poll>(
                            "frame/status",
                            new Dictionary<string, object> { ["sid"] = sid, ["txid"] = txid },
                            rest,
                            cancellationToken
                        )
                        .ConfigureAwait(false);

                    var (status, text) = DuoV1.GetResponseStatus(response);
                    await Util.UpdateUi(status, text, ui, cancellationToken).ConfigureAwait(false);

                    if (status == DuoStatus.Success)
                        return new PollResult(true, response.Url ?? "");

                    if (status == DuoStatus.Error)
                        return new PollResult(false, "");
                }

                throw Util.MakeInvalidResponseError("expected to receive a valid result or error, got none of it");
            }

            internal static async Task FetchResult(string sid, string url, IDuoAsyncUi ui, RestClient rest, CancellationToken cancellationToken)
            {
                var response = await Util.PostForm<R1.Status>(url, new Dictionary<string, object> { ["sid"] = sid }, rest, cancellationToken)
                    .ConfigureAwait(false);
                await DuoV1.UpdateUi(response, ui, cancellationToken).ConfigureAwait(false);
            }

            internal static async Task<CodeState> Exit(string sid, string txid, string xsrf, RestClient rest, CancellationToken cancellationToken)
            {
                var response = await rest.PostFormAsync(
                        "frame/prompt/oidc/exit",
                        new Dictionary<string, object>
                        {
                            ["sid"] = sid,
                            ["txid"] = txid,
                            ["_xsrf"] = xsrf,
                        },
                        cancellationToken
                    )
                    .ConfigureAwait(false);

                if (response.IsHttpOk || response.IsHttpRedirect)
                    return ExtractResult(response.RequestUri.AbsoluteUri);

                throw Util.MakeSpecializedError(response);
            }
        }

        //
        // Legacy form-based Duo V4 prompt flow. The old HTML contains a plugin_form and hidden
        // fields that bootstrap /frame/v4 requests. Newer Duo pages load that state from JSON
        // endpoints instead.
        //

        internal static class Legacy
        {
            public static async Task<OneOf<DuoResult, MfaMethod, DuoCancelled>> AuthenticateAsync(
                HtmlDocument html,
                string url,
                Dictionary<string, string> cookies,
                MfaMethod[] otherMethods,
                IDuoAsyncUi ui,
                IRestTransport transport,
                ISimpleLogger logger,
                CancellationToken cancellationToken
            )
            {
                var rest = new RestClient(transport, defaultHeaders: Browser.Headers, logger: logger);

                // 3. The main page contains the form that we need to POST to
                var prompt = await SubmitSystemProperties(html, url, cookies, rest, cancellationToken).ConfigureAwait(false);
                var host = new Uri(prompt.RedirectUrl).Host;
                cookies = prompt.Cookies;

                // 4. Get `sid`
                var sessionId = ExtractSessionId(url);

                // 5. Extract `xsrf` token. It's used in some requests.
                var xsrf = ExtractXsrf(html);

                // 6. New rest with the API host
                var apiRest = new RestClient(
                    transport,
                    $"https://{host}/frame/v4/",
                    defaultHeaders: Browser.Headers.MergeCopy(new Dictionary<string, string> { ["X-Xsrftoken"] = xsrf }),
                    defaultCookies: cookies,
                    logger: logger
                );

                // 7. Get available devices and their methods
                var devices = await GetDevices(sessionId, apiRest, cancellationToken).ConfigureAwait(false);

                // There should be at least one device to continue
                if (devices.Length == 0)
                    throw Util.MakeInvalidResponseError("no devices are registered for authentication");

                try
                {
                    while (true)
                    {
                        // Ask the user to choose what to do
                        var factorResult = await ui.ChooseDuoFactor(devices, otherMethods, cancellationToken).ConfigureAwait(false);

                        switch (factorResult.Value)
                        {
                            case MfaMethod mfa:
                                return mfa;
                            case DuoCancelled cancelled:
                                return cancelled;
                        }

                        var choice = factorResult.AsT0;

                        // SMS is a special case: it doesn't submit any codes, it rather tells the server to send a new code
                        // to the phone via SMS.
                        if (choice.Factor == DuoFactor.SendPasscodesBySms)
                        {
                            _ = await SubmitFactor(sessionId, choice, "", apiRest, cancellationToken).ConfigureAwait(false);
                            choice = choice with { Factor = DuoFactor.Passcode };
                        }

                        // Ask for the passcode
                        var passcode = "";
                        if (choice.Factor == DuoFactor.Passcode)
                        {
                            var passcodeResult = await ui.ProvideDuoPasscode(choice.Device, cancellationToken).ConfigureAwait(false);
                            switch (passcodeResult.Value)
                            {
                                case DuoPasscode p:
                                    passcode = p.Passcode;
                                    break;
                                case DuoCancelled cancelled:
                                    return cancelled;
                            }
                        }

                        var maybeResult = await SubmitFactorAndWaitForResult(sessionId, xsrf, choice, passcode, ui, apiRest, cancellationToken)
                            .ConfigureAwait(false);

                        // Flow error like an incorrect passcode. The UI has been updated with the error. Keep going.
                        if (maybeResult == null)
                            continue;

                        // All good
                        var result = maybeResult.Value;
                        return new DuoResult(result.Code, result.State, choice.RememberMe);
                    }
                }
                finally
                {
                    await ui.DuoDone(cancellationToken).ConfigureAwait(false);
                }
            }

            internal static async Task<MainHtml> SubmitSystemProperties(
                HtmlDocument html,
                string url,
                Dictionary<string, string> cookies,
                RestClient rest,
                CancellationToken cancellationToken
            )
            {
                // Find the main form
                var form = html.DocumentNode.SelectSingleNode("//form[@id='plugin_form']");
                if (form == null)
                    throw Util.MakeInvalidResponseError("Duo HTML: the main form is not found");

                // Assign the known values. There are might be others defaulted to "". We're going to ignore them as long
                // as it doesn't break the process.
                var properties = new Dictionary<string, object>();
                foreach (var input in form.SelectNodes("./input"))
                {
                    var name = input.GetAttributeValue("name", "");
                    if (name.IsNullOrEmpty())
                        continue;

                    var value = input.GetAttributeValue("value", "");
                    if (value.IsNullOrEmpty())
                        value = KnownSystemProperties.GetOrDefault(name, "");

                    properties[name] = value;
                }

                var response = await rest.PostFormAsync(url, properties, [], cookies, cancellationToken).ConfigureAwait(false);
                if (!response.IsSuccessful)
                    throw Util.MakeSpecializedError(response);

                return new MainHtml(Util.Parse(response.Content), response.RequestUri.AbsoluteUri, response.Cookies);
            }

            internal static string ExtractSessionId(string url)
            {
                return Url.ExtractQueryParameter(url, "sid")
                    ?? throw Util.MakeInvalidResponseError("failed to find the session ID parameter in the URL");
            }

            internal static string ExtractXsrf(HtmlDocument html)
            {
                var xsrf = html.DocumentNode.SelectSingleNode("//form[@id='plugin_form']/input[@name='_xsrf']")?.GetAttributeValue("value", "");

                if (xsrf.IsNullOrEmpty())
                    throw Util.MakeInvalidResponseError("failed to find the 'xsrf' token");

                return xsrf;
            }

            internal static async Task<DuoDevice[]> GetDevices(string sessionId, RestClient rest, CancellationToken cancellationToken)
            {
                var response = await rest.GetAsync<Response.Envelope<R.Data>>(
                        $"auth/prompt/data?post_auth_action=OIDC_EXIT&sid={sessionId}",
                        cancellationToken
                    )
                    .ConfigureAwait(false);

                if (!response.IsSuccessful)
                    throw Util.MakeSpecializedError(response);

                return ParseDeviceData(response.Data.Payload);
            }

            internal static DuoDevice[] ParseDeviceData(R.Data data)
            {
                if (data.Phones == null || data.Methods == null)
                    return [];

                return data.Phones.Where(x => x != null).Select(x => new DuoDevice(x.Id, x.Name, GetDeviceFactors(x.Key, data.Methods))).ToArray();
            }

            internal static DuoFactor[] GetDeviceFactors(string key, R.Method[] methods)
            {
                return methods
                    .Where(x => x != null)
                    .Where(x => x.DeviceKey == key || x.DeviceKey.IsNullOrEmpty())
                    .Where(x => StringToFactor.ContainsKey(x.Factor))
                    .Select(x => StringToFactor[x.Factor])
                    .ToArray();
            }

            internal static async Task<string> SubmitFactor(
                string sid,
                DuoChoice choice,
                string passcode,
                RestClient rest,
                CancellationToken cancellationToken
            )
            {
                var parameters = new Dictionary<string, object>
                {
                    ["sid"] = sid,
                    ["device"] = choice.Device.Id,
                    ["factor"] = Util.GetFactorParameterValue(choice.Factor),
                    ["postAuthDestination"] = "OIDC_EXIT",
                };

                if (!passcode.IsNullOrEmpty())
                    parameters["passcode"] = passcode;

                var response = await Util.PostForm<Response.SubmitFactor>("prompt", parameters, rest, cancellationToken).ConfigureAwait(false);
                return response.TransactionId ?? "";
            }

            // Returns null when a recoverable flow error (like incorrect code or time out) happened
            // TODO: Don't return null, use something more obvious
            internal static async Task<CodeState?> SubmitFactorAndWaitForResult(
                string sid,
                string xsrf,
                DuoChoice choice,
                string passcode,
                IDuoAsyncUi ui,
                RestClient rest,
                CancellationToken cancellationToken
            )
            {
                var txid = await SubmitFactor(sid, choice, passcode, rest, cancellationToken).ConfigureAwait(false);
                if (txid.IsNullOrEmpty())
                    throw Util.MakeInvalidResponseError("transaction ID (txid) is expected but wasn't found");

                if (!await PollForResultUrl(sid, txid, ui, rest, cancellationToken).ConfigureAwait(false))
                    return null;

                return FetchResult(sid, txid, xsrf, choice, rest);
            }

            internal static async Task<bool> PollForResultUrl(
                string sid,
                string txid,
                IDuoAsyncUi ui,
                RestClient rest,
                CancellationToken cancellationToken
            )
            {
                const int maxPollAttempts = 100;

                // Normally it wouldn't poll nearly as many times. Just a few at most. It either bails on error or
                // returns the result. This number here just to prevent an infinite loop, which is never a good idea.
                for (var i = 0; i < maxPollAttempts; i += 1)
                {
                    var response = await Util.PostForm<R.Status>(
                            "status",
                            new Dictionary<string, object> { ["sid"] = sid, ["txid"] = txid },
                            new Dictionary<string, string>
                            {
                                ["Accept"] = "*/*",
                                ["Accept-Language"] = "en-US,en;q=0.5",
                                ["Accept-Encoding"] = "gzip, deflate, br",
                                // TODO: Fix host
                                ["Referer"] = $"https://api-005dde75.duosecurity.com/frame/v4/auth/prompt?sid={sid}",
                                ["Sec-Fetch-Dest"] = "empty",
                                ["Sec-Fetch-Mode"] = "cors",
                                ["Sec-Fetch-Site"] = "same-origin",
                            },
                            rest,
                            cancellationToken
                        )
                        .ConfigureAwait(false);

                    var (status, text) = GetResponseStatus(response);
                    await Util.UpdateUi(status, text, ui, cancellationToken).ConfigureAwait(false);

                    switch (status)
                    {
                        case DuoStatus.Success:
                            return true;
                        case DuoStatus.Error:
                            return false;
                    }

                    // TODO: Need to sleep or wait here!
                }

                throw Util.MakeInvalidResponseError("expected to receive a valid result or error, got none of it");
            }

            internal static (DuoStatus Status, string Text) GetResponseStatus(R.Status response)
            {
                var status = response.Result switch
                {
                    "SUCCESS" => DuoStatus.Success,
                    "FAILURE" => DuoStatus.Error,
                    _ => DuoStatus.Info,
                };

                return (status, response.Reason ?? response.Code ?? "");
            }

            internal static CodeState FetchResult(string sid, string txid, string xsrf, DuoChoice choice, RestClient rest)
            {
                var response = rest.PostForm(
                    "oidc/exit",
                    new Dictionary<string, object>
                    {
                        ["sid"] = sid,
                        ["txid"] = txid,
                        ["factor"] = Util.GetFactorParameterValue(choice.Factor),
                        ["device_key"] = choice.Device.Id,
                        ["_xsrf"] = xsrf,
                        ["dampen_choice"] = "false",
                    }
                );

                // The redirect chain terminates either at an https response or at a non-http(s) deep link
                // like onepassword://; both carry the code and state in the URL.
                if (response.IsHttpOk || response.IsHttpRedirect)
                    return ExtractResult(response.RequestUri.AbsoluteUri);

                throw Util.MakeSpecializedError(response);
            }

            //
            // Data
            //

            private static readonly Dictionary<string, string> KnownSystemProperties =
                new()
                {
                    ["screen_resolution_width"] = "2560",
                    ["screen_resolution_height"] = "1440",
                    ["color_depth"] = "30",
                    ["is_cef_browser"] = "false",
                    ["is_ipad_os"] = "false",
                    ["is_user_verifying_platform_authenticator_available"] = "false",
                    ["react_support"] = "true",
                };

            private static readonly Dictionary<string, DuoFactor> StringToFactor =
                new()
                {
                    ["Duo Push"] = DuoFactor.Push,
                    ["Duo Mobile Passcode"] = DuoFactor.Passcode,
                    ["SMS Passcode"] = DuoFactor.SendPasscodesBySms,
                    ["Phone Call"] = DuoFactor.Call,
                };
        }
    }
}
