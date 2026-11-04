// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using OneOf;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.Duo;
using Shouldly;
using Xunit;
using R = PasswordManagerAccess.Duo.ResponseV4;

namespace PasswordManagerAccess.Test.Duo;

public class DuoV4Test : TestBase
{
    [Fact]
    public void ExtractKeys_returns_aKey_and_authKey()
    {
        // Arrange
        var html = Util.Parse(
            """
            <html>
                <body>
                    <div id="pwl-prompt-root" data-akey="sid" data-authkey="auth"></div>
                </body>
            </html>
            """
        );

        // Act
        var data = DuoV4.ExtractKeys(html);

        // Assert
        data.AKey.ShouldBe("sid");
        data.AuthKey.ShouldBe("auth");
    }

    [Fact]
    public void ExtractKeys_throws_when_root_is_missing()
    {
        // Arrange
        var html = Util.Parse("<html><body></body></html>");

        // Act
        var ex = Should.Throw<InternalErrorException>(() => DuoV4.ExtractKeys(html));

        // Assert
        ex.Message.ShouldBe("Duo: Duo HTML: pwl-prompt-root is not found");
    }

    [Fact]
    public void ExtractKeys_throws_when_aKey_is_missing()
    {
        // Arrange
        var html = Util.Parse("""<div id="pwl-prompt-root" data-authkey="auth"></div>""");

        // Act
        var ex = Should.Throw<InternalErrorException>(() => DuoV4.ExtractKeys(html));

        // Assert
        ex.Message.ShouldBe("Duo: Duo HTML: data-akey is missing from pwl-prompt-root");
    }

    [Fact]
    public void ExtractKeys_throws_when_authKey_is_missing()
    {
        // Arrange
        var html = Util.Parse("""<div id="pwl-prompt-root" data-akey="sid"></div>""");

        // Act
        var ex = Should.Throw<InternalErrorException>(() => DuoV4.ExtractKeys(html));

        // Assert
        ex.Message.ShouldBe("Duo: Duo HTML: data-authkey is missing from pwl-prompt-root");
    }

    [Fact]
    public async Task GetDevices_fetches_prompt_evaluation()
    {
        // Arrange
        var html = Util.Parse("""<div id="pwl-prompt-root" data-akey="sid" data-authkey="auth key"></div>""");
        var cookies = new Dictionary<string, string> { ["duo"] = "cookie" };
        var flow = new RestFlow()
            .Get("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/payload", "authkey=auth%20key", "browser_features=")
            .ExpectCookie("duo", "cookie")
            .Get(
                """
                {
                    "stat": "OK",
                    "response": {
                        "available_unified_auth_factors": {
                            "factors": [
                                {
                                    "factor_type": "push",
                                    "device_info": {
                                        "pkey": "phone-key",
                                        "name": "iPhone"
                                    }
                                }
                            ]
                        }
                    }
                }
                """
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/pre_authn/evaluation", "authkey=auth%20key", "browser_features=")
            .ExpectCookie("duo", "cookie");

        // Act
        var devices = await DuoV4.GetDevices(html, "https://api.duo.test/prompt/sid?authkey=auth%20key", cookies, flow, null, CancellationToken.None);

        // Assert
        devices.Length.ShouldBe(1);
        devices[0].Id.ShouldBe("phone-key");
        devices[0].Name.ShouldBe("iPhone");
        devices[0].Factors.ShouldBe([DuoFactor.Push]);
    }

    [Fact]
    public async Task GetDevices_reads_factors_nested_under_auth_factors_context()
    {
        // Arrange
        // Newer Duo tenants nest available_unified_auth_factors under auth_factors_context.
        var html = Util.Parse("""<div id="pwl-prompt-root" data-akey="sid" data-authkey="auth key"></div>""");
        var cookies = new Dictionary<string, string> { ["duo"] = "cookie" };
        var flow = new RestFlow()
            .Get("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/payload", "authkey=auth%20key", "browser_features=")
            .ExpectCookie("duo", "cookie")
            .Get(
                """
                {
                    "stat": "OK",
                    "response": {
                        "auth_factors_context": {
                            "available_unified_auth_factors": {
                                "factors": [
                                    {
                                        "factor_type": "push",
                                        "device_info": {
                                            "pkey": "phone-key",
                                            "name": "iPhone"
                                        }
                                    }
                                ]
                            }
                        }
                    }
                }
                """
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/pre_authn/evaluation", "authkey=auth%20key", "browser_features=")
            .ExpectCookie("duo", "cookie");

        // Act
        var devices = await DuoV4.GetDevices(html, "https://api.duo.test/prompt/sid?authkey=auth%20key", cookies, flow, null, CancellationToken.None);

        // Assert
        devices.Length.ShouldBe(1);
        devices[0].Id.ShouldBe("phone-key");
        devices[0].Name.ShouldBe("iPhone");
        devices[0].Factors.ShouldBe([DuoFactor.Push]);
    }

    [Fact]
    public async Task AuthenticateAsync_authenticates_prompt_push()
    {
        // Arrange
        var ui = new TestDuoUi { Choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Push]), DuoFactor.Push, true) };
        var flow = new RestFlow()
            .Get(
                """<div id="pwl-prompt-root" data-akey="sid" data-authkey="auth"></div>""",
                cookies: new Dictionary<string, string> { ["duo"] = "cookie" },
                responseUrl: "https://api.duo.test/prompt/sid?authkey=auth"
            )
            .ExpectUrl("https://start.test/auth")
            .ExpectHeader("User-Agent", UserAgent)
            .Get("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/payload", "authkey=auth", "browser_features=")
            .ExpectHeader("User-Agent", UserAgent)
            .ExpectCookie("duo", "cookie")
            .Get(
                """
                {
                    "stat": "OK",
                    "response": {
                        "available_unified_auth_factors": {
                            "factors": [
                                {
                                    "factor_type": "push",
                                    "device_info": {
                                        "pkey": "phone-key",
                                        "name": "iPhone"
                                    }
                                }
                            ]
                        }
                    }
                }
                """
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/pre_authn/evaluation", "authkey=auth", "browser_features=")
            .ExpectHeader("User-Agent", UserAgent)
            .ExpectCookie("duo", "cookie")
            .Post("""{"stat":"OK","response":{"push_txid":"push-tx-id"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/auth")
            .ExpectHeader("User-Agent", UserAgent)
            .ExpectContent("\"authkey\":\"auth\"", "\"pkey\":\"phone-key\"")
            .Get(
                """{"stat":"OK","response":{"result":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":true,"status_enum":5}}}}}"""
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/status", "authkey=auth", "push_txid=push-tx-id")
            .ExpectHeader("User-Agent", UserAgent)
            .Post("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/remember_me")
            .ExpectHeader("User-Agent", UserAgent)
            .Get("""{"stat":"OK","response":{"url":"https://api.duo.test/frame/v4/oidc/external/exit?code=duo-code&state=duo-state"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/finalize_auth", "authkey=auth")
            .ExpectHeader("User-Agent", UserAgent)
            .Get(
                "",
                status: HttpStatusCode.Redirect,
                headers: new Dictionary<string, string> { ["Location"] = "onepassword://mfa?code=app-code&state=app-state" }
            )
            .ExpectUrl("https://api.duo.test/frame/v4/oidc/external/exit", "code=duo-code", "state=duo-state")
            .ExpectHeader("User-Agent", UserAgent);

        // Act
        var result = await DuoV4.AuthenticateAsync("https://start.test/auth", [], ui, flow, null, CancellationToken.None);

        // Assert
        var duoResult = result.AsT0;
        duoResult.Code.ShouldBe("app-code");
        duoResult.State.ShouldBe("app-state");
        duoResult.RememberMe.ShouldBeTrue();
        ui.Devices.Length.ShouldBe(1);
        ui.Done.ShouldBeTrue();
    }

    [Fact]
    public async Task AuthenticateAsync_authenticates_traditional_prompt_push()
    {
        // Arrange
        var ui = new TestDuoUi { Choice = new DuoChoice(new DuoDevice("phone1", "iPhone 16", [DuoFactor.Push]), DuoFactor.Push, true) };
        var flow = new RestFlow()
            .Get(
                """<form id="plugin_form"><input name="_xsrf" value="xsrf"></form>""",
                cookies: new Dictionary<string, string> { ["duo"] = "cookie" },
                responseUrl: "https://api.duo.test/frame/frameless/v3/auth?sid=frameless-sid"
            )
            .ExpectUrl("https://start.test/auth")
            .ExpectHeader("User-Agent", UserAgent)
            .Post(
                """
                <form id="login-form">
                    <input name="sid" value="frameless-sid">
                    <input name="_xsrf" value="xsrf">
                    <select name="device"><option value="phone1">iPhone 16</option></select>
                    <fieldset data-device-index="phone1"><input name="factor" value="Duo Push"></fieldset>
                </form>
                """,
                cookies: new Dictionary<string, string> { ["duo"] = "updated-cookie" },
                responseUrl: "https://api.duo.test/frame/prompt?sid=frameless-sid"
            )
            .ExpectUrl("https://api.duo.test/frame/frameless/v3/auth")
            .ExpectHeader("User-Agent", UserAgent)
            .Post("""{"stat":"OK","response":{"txid":"duo-txid"}}""")
            .ExpectUrl("https://api.duo.test/frame/prompt")
            .ExpectHeader("User-Agent", UserAgent)
            .ExpectHeader("X-Xsrftoken", "xsrf")
            .ExpectCookie("duo", "updated-cookie")
            .Post("""{"stat":"OK","response":{"result":"SUCCESS","status":"Approved","post_auth_action":"oidc_exit"}}""")
            .ExpectUrl("https://api.duo.test/frame/status")
            .ExpectHeader("User-Agent", UserAgent)
            .Post("", responseUrl: "https://lastpass.test/callback?code=duo-code&state=duo-state")
            .ExpectUrl("https://api.duo.test/frame/prompt/oidc/exit")
            .ExpectHeader("User-Agent", UserAgent)
            .ExpectContent("sid=frameless-sid", "txid=duo-txid", "_xsrf=xsrf");

        // Act
        var result = await DuoV4.AuthenticateAsync("https://start.test/auth", [], ui, flow, null, CancellationToken.None);

        // Assert
        var duoResult = result.AsT0;
        duoResult.Code.ShouldBe("duo-code");
        duoResult.State.ShouldBe("duo-state");
        duoResult.RememberMe.ShouldBeTrue();
        ui.Devices.Length.ShouldBe(1);
        ui.Done.ShouldBeTrue();
    }

    [Fact]
    public async Task AuthenticateAsync_returns_cancelled_when_phone_call_is_denied()
    {
        // Arrange
        var ui = new TestDuoUi { Choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Call]), DuoFactor.Call, false) };
        var flow = new RestFlow()
            .Get(
                """<div id="pwl-prompt-root" data-akey="sid" data-authkey="auth"></div>""",
                cookies: new Dictionary<string, string> { ["duo"] = "cookie" },
                responseUrl: "https://api.duo.test/prompt/sid?authkey=auth"
            )
            .ExpectUrl("https://start.test/auth")
            .Get("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/payload", "authkey=auth")
            .Get(
                """
                {
                    "stat": "OK",
                    "response": {
                        "available_unified_auth_factors": {
                            "factors": [
                                { "factor_type": "phone_call", "phone_info": { "pkey": "phone-key", "name": "iPhone" } }
                            ]
                        }
                    }
                }
                """
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/pre_authn/evaluation", "authkey=auth")
            .Post("""{"stat":"OK","response":{"txid":"call-tx-id"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/phone_call")
            .Get("""{"stat":"OK","response":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":false,"status_enum":9}}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/phone_call/poll", "authkey=auth", "txid=call-tx-id");
        // Intentionally no finalize_auth / oidc exit expectations: a declined call must NOT proceed to either,
        // and any extra request would fail the RestFlow with "no expectation."

        // Act
        var result = await DuoV4.AuthenticateAsync("https://start.test/auth", [], ui, flow, null, CancellationToken.None);

        // Assert
        result.IsT2.ShouldBeTrue();
        result.AsT2.Reason.ShouldBe("Phone call declined");
        ui.Done.ShouldBeTrue();
    }

    [Fact]
    public async Task AuthenticateAsync_returns_cancelled_after_three_failed_attempts()
    {
        // Arrange: user keeps entering an invalid Duo Mobile passcode. After 3 attempts the library
        // gives up and returns DuoCancelled instead of looping forever.
        var ui = new TestDuoUi
        {
            Choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Passcode]), DuoFactor.Passcode, false),
            Passcode = "0000000",
        };
        var deniedResponse = """{"stat":"OK","response":{"authn_evaluation":{"is_allowed":false,"status_enum":11}}}""";
        var flow = new RestFlow()
            .Get(
                """<div id="pwl-prompt-root" data-akey="sid" data-authkey="auth"></div>""",
                cookies: new Dictionary<string, string> { ["duo"] = "cookie" },
                responseUrl: "https://api.duo.test/prompt/sid?authkey=auth"
            )
            .ExpectUrl("https://start.test/auth")
            .Get("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/payload")
            .Get(
                """
                {
                    "stat": "OK",
                    "response": {
                        "available_unified_auth_factors": {
                            "factors": [
                                { "factor_type": "mobile_otp", "pkeys": ["phone-key"] },
                                { "factor_type": "push", "device_info": { "pkey": "phone-key", "name": "iPhone" } }
                            ]
                        }
                    }
                }
                """
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/pre_authn/evaluation")
            .Post(deniedResponse)
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/mobile_otp")
            .Post(deniedResponse)
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/mobile_otp")
            .Post(deniedResponse)
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/mobile_otp");
        // Three POSTs, no more — any fourth would fail the RestFlow with "no expectation."

        // Act
        var result = await DuoV4.AuthenticateAsync("https://start.test/auth", [], ui, flow, null, CancellationToken.None);

        // Assert
        result.IsT2.ShouldBeTrue();
        result.AsT2.Reason.ShouldBe("Duo: too many failed attempts (3)");
        ui.Done.ShouldBeTrue();
    }

    [Fact]
    public async Task AuthenticateAsync_submits_sms_code_to_sms_endpoint()
    {
        // Arrange
        var ui = new TestDuoUi
        {
            Choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.SendPasscodesBySms]), DuoFactor.SendPasscodesBySms, false),
            Passcode = "1234567",
        };
        var flow = new RestFlow()
            .Get(
                """<div id="pwl-prompt-root" data-akey="sid" data-authkey="auth"></div>""",
                cookies: new Dictionary<string, string> { ["duo"] = "cookie" },
                responseUrl: "https://api.duo.test/prompt/sid?authkey=auth"
            )
            .ExpectUrl("https://start.test/auth")
            .Get("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/payload", "authkey=auth", "browser_features=")
            .Get(
                """
                {
                    "stat": "OK",
                    "response": {
                        "available_unified_auth_factors": {
                            "factors": [
                                {
                                    "factor_type": "sms_otp",
                                    "device_info": {
                                        "pkey": "phone-key",
                                        "name": "iPhone"
                                    }
                                }
                            ]
                        }
                    }
                }
                """
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/pre_authn/evaluation", "authkey=auth", "browser_features=")
            .Post("""{"stat":"OK","response":{"txid":"send-sms-tx-id"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/sms_otp/initialize")
            .ExpectContent("\"authkey\":\"auth\"", "\"pkey\":\"phone-key\"")
            .Get("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/sms_otp/poll", "authkey=auth", "txid=send-sms-tx-id")
            .Post("""{"stat":"OK","response":{"authn_evaluation":{"is_allowed":true,"status_enum":5}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/sms_otp/auth")
            .ExpectContent("\"authkey\":\"auth\"", "\"pkey\":\"phone-key\"", "\"code\":\"1234567\"")
            .Post("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/remember_me")
            .Get("""{"stat":"OK","response":{"url":"https://api.duo.test/frame/v4/oidc/external/exit?code=duo-code&state=duo-state"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/finalize_auth", "authkey=auth")
            .Get(
                "",
                status: HttpStatusCode.Redirect,
                headers: new Dictionary<string, string> { ["Location"] = "onepassword://mfa?code=app-code&state=app-state" }
            )
            .ExpectUrl("https://api.duo.test/frame/v4/oidc/external/exit", "code=duo-code", "state=duo-state");

        // Act
        var result = await DuoV4.AuthenticateAsync("https://start.test/auth", [], ui, flow, null, CancellationToken.None);

        // Assert
        result.AsT0.Code.ShouldBe("app-code");
        ui.Done.ShouldBeTrue();
    }

    [Fact]
    public async Task SubmitMobileOtpCode_returns_true_when_authn_is_allowed()
    {
        // Arrange
        var ui = new TestDuoUi();
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"authn_evaluation":{"is_allowed":true,"auth_method_type":"mobile_otp","status_enum":5}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/mobile_otp")
            .ExpectContent("\"authkey\":\"auth\"", "\"mobile_otp\":\"922559\"")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.SubmitMobileOtpCode("auth", "922559", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeTrue();
        ui.Status.ShouldBe(DuoStatus.Success);
    }

    [Fact]
    public async Task SubmitMobileOtpCode_returns_false_when_code_is_invalid()
    {
        // Arrange: real wire shape for an invalid Duo Mobile passcode.
        var ui = new TestDuoUi();
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"authn_evaluation":{"is_allowed":false,"auth_method_type":"mobile_otp","status_enum":11}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/mobile_otp")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.SubmitMobileOtpCode("auth", "123456", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeFalse();
        ui.Status.ShouldBe(DuoStatus.Error);
        ui.Text.ShouldBe("Incorrect passcode");
    }

    [Fact]
    public async Task SubmitFactor_returns_push_transaction_id()
    {
        // Arrange
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Push]), DuoFactor.Push, false);
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"push_txid":"push-tx-id"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/auth")
            .ExpectContent("\"authkey\":\"auth\"", "\"pkey\":\"phone-key\"")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var txid = await DuoV4.SubmitFactor("auth", choice, rest, CancellationToken.None);

        // Assert
        txid.ShouldBe("push-tx-id");
    }

    [Fact]
    public async Task SubmitHardtokenCode_returns_true_when_authn_is_allowed()
    {
        // Arrange
        var ui = new TestDuoUi();
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"authn_evaluation":{"is_allowed":true,"auth_method_type":"hardtoken","status_enum":5}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/hardtoken")
            .ExpectContent("\"authkey\":\"auth\"", "\"hardtoken_code\":\"539898\"")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.SubmitHardtokenCode("auth", "539898", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeTrue();
        ui.Status.ShouldBe(DuoStatus.Success);
    }

    [Fact]
    public async Task SubmitHardtokenCode_returns_false_when_code_is_invalid()
    {
        // Arrange: real wire shape for an invalid hardtoken code — 200 OK, is_allowed=false.
        var ui = new TestDuoUi();
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"authn_evaluation":{"is_allowed":false,"auth_method_type":"hardtoken","status_enum":11}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/hardtoken")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.SubmitHardtokenCode("auth", "123456", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeFalse();
        ui.Status.ShouldBe(DuoStatus.Error);
        ui.Text.ShouldBe("Incorrect passcode");
    }

    [Fact]
    public async Task SubmitFactor_posts_phone_call_without_auth_suffix()
    {
        // Arrange
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Call]), DuoFactor.Call, false);
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"txid":"call-tx-id"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/phone_call")
            .ExpectContent("\"authkey\":\"auth\"", "\"pkey\":\"phone-key\"")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var txid = await DuoV4.SubmitFactor("auth", choice, rest, CancellationToken.None);

        // Assert
        txid.ShouldBe("call-tx-id");
    }

    [Fact]
    public async Task PollForResultUrl_polls_phone_call_until_user_accepts()
    {
        // Arrange
        var ui = new TestDuoUi();
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Call]), DuoFactor.Call, false);
        var rest = new RestFlow()
            .Get("""{"stat":"OK","response":{"result":"STATUS","status_enum":1}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/phone_call/poll", "authkey=auth", "txid=call-tx-id")
            .Get("""{"stat":"OK","response":{"result":"STATUS","status_enum":2}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/phone_call/poll", "authkey=auth", "txid=call-tx-id")
            .Get("""{"stat":"OK","response":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":true,"status_enum":5}}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/phone_call/poll", "authkey=auth", "txid=call-tx-id")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.PollForResultUrl("auth", choice, "call-tx-id", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeTrue();
        ui.Status.ShouldBe(DuoStatus.Success);
    }

    [Fact]
    public async Task PollForResultUrl_returns_false_when_user_denies_phone_call()
    {
        // Arrange: terminal poll returns Result="SUCCESS" but authn_evaluation.is_allowed=false (real Duo denial shape).
        var ui = new TestDuoUi();
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Call]), DuoFactor.Call, false);
        var rest = new RestFlow()
            .Get("""{"stat":"OK","response":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":false,"status_enum":9}}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/phone_call/poll", "authkey=auth", "txid=call-tx-id")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.PollForResultUrl("auth", choice, "call-tx-id", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeFalse();
        ui.Status.ShouldBe(DuoStatus.Error);
        ui.Text.ShouldBe("No keys pressed");
    }

    [Fact]
    public async Task SubmitSmsCode_returns_true_when_authn_is_allowed()
    {
        // Arrange
        var ui = new TestDuoUi();
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.SendPasscodesBySms]), DuoFactor.SendPasscodesBySms, false);
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"authn_evaluation":{"is_allowed":true,"status_enum":5}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/sms_otp/auth")
            .ExpectContent("\"authkey\":\"auth\"", "\"pkey\":\"phone-key\"", "\"code\":\"1234567\"")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.SubmitSmsCode("auth", choice, "1234567", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeTrue();
        ui.Status.ShouldBe(DuoStatus.Success);
    }

    [Fact]
    public async Task SubmitSmsCode_returns_false_when_authn_is_denied()
    {
        // Arrange: real wire shape for a wrong code — Duo returns 200/OK with is_allowed=false and status_enum=11.
        var ui = new TestDuoUi();
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.SendPasscodesBySms]), DuoFactor.SendPasscodesBySms, false);
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"authn_evaluation":{"is_allowed":false,"status_enum":11}}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/sms_otp/auth")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.SubmitSmsCode("auth", choice, "0000000", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeFalse();
        ui.Status.ShouldBe(DuoStatus.Error);
        ui.Text.ShouldBe("Incorrect passcode");
    }

    [Fact]
    public async Task SubmitInteractiveFactorAndWaitForResult_returns_null_when_poll_fails()
    {
        // Arrange
        var ui = new TestDuoUi();
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Push]), DuoFactor.Push, false);
        var rest = new RestFlow()
            .Post("""{"stat":"OK","response":{"push_txid":"push-tx-id"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/auth")
            .Get(
                """{"stat":"OK","response":{"result":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":false,"status_enum":6}}}}}"""
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/status", "authkey=auth", "push_txid=push-tx-id")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var result = await DuoV4.SubmitInteractiveFactorAndWaitForResult("auth", choice, ui, rest, null, CancellationToken.None);

        // Assert
        result.ShouldBeNull();
        ui.Status.ShouldBe(DuoStatus.Error);
        ui.Text.ShouldBe("Login request denied");
    }

    [Fact]
    public async Task SubmitInteractiveFactorAndWaitForResult_fetches_result_after_success()
    {
        // Arrange
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Push]), DuoFactor.Push, false);
        var flow = new RestFlow()
            .Post("""{"stat":"OK","response":{"push_txid":"push-tx-id"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/auth")
            .Get(
                """{"stat":"OK","response":{"result":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":true,"status_enum":5}}}}}"""
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/status", "authkey=auth", "push_txid=push-tx-id")
            .Post("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/remember_me")
            .Get("""{"stat":"OK","response":{"url":"https://api.duo.test/frame/v4/oidc/external/exit?code=duo-code&state=duo-state"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/finalize_auth", "authkey=auth")
            .Get(
                "",
                status: HttpStatusCode.Redirect,
                headers: new Dictionary<string, string> { ["Location"] = "onepassword://mfa?code=app-code&state=app-state" }
            )
            .ExpectUrl("https://api.duo.test/frame/v4/oidc/external/exit", "code=duo-code", "state=duo-state");

        var rest = flow.ToRestClient("https://api.duo.test/prompt/sid/");
        var bareRest = new RestClient(flow);

        // Act
        var result = await DuoV4.SubmitInteractiveFactorAndWaitForResult("auth", choice, new TestDuoUi(), rest, bareRest, CancellationToken.None);

        // Assert
        result.ShouldNotBeNull();
        result.Value.Code.ShouldBe("app-code");
        result.Value.State.ShouldBe("app-state");
    }

    [Fact]
    public async Task PollForResultUrl_returns_true_on_success()
    {
        // Arrange
        var rest = new RestFlow()
            .Get(
                """{"stat":"OK","response":{"result":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":true,"status_enum":5}}}}}"""
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/status", "authkey=auth%20key", "push_txid=push%20tx-id")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Push]), DuoFactor.Push, false);
        var result = await DuoV4.PollForResultUrl("auth key", choice, "push tx-id", new TestDuoUi(), rest, CancellationToken.None);

        // Assert
        result.ShouldBeTrue();
    }

    [Fact]
    public async Task PollForResultUrl_returns_false_when_user_denies_push()
    {
        // Arrange: real wire shape captured on push denial — outer result is "SUCCESS" but is_allowed=false.
        var ui = new TestDuoUi();
        var rest = new RestFlow()
            .Get(
                """{"stat":"OK","response":{"result":{"result":"SUCCESS","auth_result":{"authn_evaluation":{"is_allowed":false,"status_enum":6}}}}}"""
            )
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/factors/push/status", "authkey=auth", "push_txid=tx-id")
            .ToRestClient("https://api.duo.test/prompt/sid/");

        // Act
        var choice = new DuoChoice(new DuoDevice("phone-key", "iPhone", [DuoFactor.Push]), DuoFactor.Push, false);
        var result = await DuoV4.PollForResultUrl("auth", choice, "tx-id", ui, rest, CancellationToken.None);

        // Assert
        result.ShouldBeFalse();
        ui.Status.ShouldBe(DuoStatus.Error);
        ui.Text.ShouldBe("Login request denied");
    }

    [Fact]
    public async Task FetchResult_finalizes_auth_and_extracts_redirect_location()
    {
        // Arrange
        var flow = new RestFlow()
            .Post("""{"stat":"OK","response":{}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/remember_me")
            .ExpectContent("\"authkey\":\"auth key\"")
            .Get("""{"stat":"OK","response":{"url":"https://api.duo.test/frame/v4/oidc/external/exit?code=duo-code&state=duo-state"}}""")
            .ExpectUrl("https://api.duo.test/prompt/sid/auth/finalize_auth", "authkey=auth%20key")
            .Get(
                "",
                status: HttpStatusCode.Redirect,
                headers: new Dictionary<string, string> { ["Location"] = "onepassword://mfa?code=app-code&state=app-state" }
            )
            .ExpectUrl("https://api.duo.test/frame/v4/oidc/external/exit", "code=duo-code", "state=duo-state");

        var rest = flow.ToRestClient("https://api.duo.test/prompt/sid/");
        var bareRest = new RestClient(flow);

        // Act
        var result = await DuoV4.FetchResult("auth key", rest, bareRest, CancellationToken.None);

        // Assert
        result.Code.ShouldBe("app-code");
        result.State.ShouldBe("app-state");
    }

    [Theory]
    [InlineData("push", DuoFactor.Push)]
    [InlineData("mobile_otp", DuoFactor.Passcode)]
    [InlineData("sms_otp", DuoFactor.SendPasscodesBySms)]
    [InlineData("phone_call", DuoFactor.Call)]
    public void MapFactor_maps_supported_prompt_factors(string factorType, DuoFactor expected)
    {
        // Arrange / Act
        var factor = DuoV4.MapFactor(factorType);

        // Assert
        factor.ShouldBe(expected);
    }

    [Fact]
    public void MapFactor_returns_null_for_unsupported_prompt_factors()
    {
        // Arrange / Act
        var factor = DuoV4.MapFactor("bypass_code");

        // Assert
        factor.ShouldBeNull();
    }

    [Theory]
    [InlineData("SUCCESS", null, DuoStatus.Success, "")]
    [InlineData("FAILURE", "Denied", DuoStatus.Error, "Denied")]
    [InlineData("STATUS", "Waiting", DuoStatus.Info, "Waiting")]
    public void GetResponseStatus_maps_factor_status(string outcome, string reason, DuoStatus expectedStatus, string expectedText)
    {
        // Arrange
        var status = new R.FactorStatus { Outcome = outcome, Reason = reason };

        // Act
        var result = DuoV4.GetResponseStatus(status);

        // Assert
        result.Status.ShouldBe(expectedStatus);
        result.Text.ShouldBe(expectedText);
    }

    [Theory]
    [InlineData(DuoFactor.Push, "push")]
    [InlineData(DuoFactor.Passcode, "mobile_otp")]
    [InlineData(DuoFactor.SendPasscodesBySms, "sms_otp")]
    [InlineData(DuoFactor.Call, "phone_call")]
    public void GetFactorEndpoint_maps_supported_factors(DuoFactor factor, string expected)
    {
        // Arrange / Act
        var endpoint = DuoV4.GetFactorEndpoint(factor);

        // Assert
        endpoint.ShouldBe(expected);
    }

    [Fact]
    public void ParseEvaluation_groups_supported_factors_by_device_key()
    {
        // Arrange
        var evaluation = new R.PromptEvaluation
        {
            AvailableFactors = new R.PromptAvailableFactors
            {
                Factors =
                [
                    new R.PromptFactor
                    {
                        Type = "push",
                        Device = new R.PromptDevice { PKey = "phone-key", Name = "iPhone" },
                    },
                    new R.PromptFactor { Type = "mobile_otp", PKeys = ["phone-key"] },
                    new R.PromptFactor
                    {
                        Type = "sms_otp",
                        Device = new R.PromptDevice { PKey = "phone-key", Name = "iPhone" },
                    },
                    new R.PromptFactor
                    {
                        Type = "phone_call",
                        Phone = new R.PromptDevice { PKey = "phone-key", Name = "iPhone" },
                    },
                    new R.PromptFactor { Type = "bypass_code" },
                ],
            },
        };

        // Act
        var devices = DuoV4.ParseEvaluation(evaluation);

        // Assert
        devices.Length.ShouldBe(1);
        devices[0].Id.ShouldBe("phone-key");
        devices[0].Name.ShouldBe("iPhone");
        devices[0].Factors.ShouldBe([DuoFactor.Push, DuoFactor.Passcode, DuoFactor.SendPasscodesBySms, DuoFactor.Call]);
    }

    [Fact]
    public void ParseEvaluation_fans_out_pkeys_factors_to_every_listed_device()
    {
        // Arrange
        var envelope = ParseFixture<PasswordManagerAccess.Duo.Response.Envelope<R.PromptEvaluation>>("pre-authn-evaluation");

        // Act
        var devices = DuoV4.ParseEvaluation(envelope.Payload);

        // Assert
        devices.Length.ShouldBe(4);

        devices[0].Id.ShouldBe("DP5PIJAZGP0JJ6LPCK79");
        devices[0].Name.ShouldBe("\"iPhone 16\" (••-••••-•••5559)");
        devices[0].Factors.ShouldBe([DuoFactor.Push, DuoFactor.Passcode, DuoFactor.SendPasscodesBySms, DuoFactor.Call]);

        devices[1].Id.ShouldBe("DPF3AYUQ6ID18PNVFVIE");
        devices[1].Name.ShouldBe("\"Fandroid\" (•••-•••-0123)");
        devices[1].Factors.ShouldBe([DuoFactor.Push, DuoFactor.Passcode, DuoFactor.SendPasscodesBySms, DuoFactor.Call]);

        devices[2].Id.ShouldBe("DPMFWUEU5X4CI3I6JASJ");
        devices[2].Name.ShouldBe("Android");
        devices[2].Factors.ShouldBe([DuoFactor.Push, DuoFactor.Passcode]);

        devices[3].Id.ShouldBe("hardtoken");
        devices[3].Name.ShouldBe("Hardware token");
        devices[3].Factors.ShouldBe([DuoFactor.Passcode]);
    }

    [Fact]
    public void ParseEvaluation_uses_named_factor_for_device_name_regardless_of_order()
    {
        // Arrange: mobile_otp (anonymous) listed before push (named) — name should still come from push.
        var evaluation = new R.PromptEvaluation
        {
            AvailableFactors = new R.PromptAvailableFactors
            {
                Factors =
                [
                    new R.PromptFactor { Type = "mobile_otp", PKeys = ["k1"] },
                    new R.PromptFactor
                    {
                        Type = "push",
                        Device = new R.PromptDevice { PKey = "k1", Name = "iPhone" },
                    },
                ],
            },
        };

        // Act
        var devices = DuoV4.ParseEvaluation(evaluation);

        // Assert
        devices.Length.ShouldBe(1);
        devices[0].Name.ShouldBe("iPhone");
    }

    [Fact]
    public void ParseEvaluation_skips_supported_factors_without_device_key()
    {
        // Arrange
        var evaluation = new R.PromptEvaluation
        {
            AvailableFactors = new R.PromptAvailableFactors
            {
                Factors =
                [
                    new R.PromptFactor { Type = "push" },
                    new R.PromptFactor
                    {
                        Type = "phone_call",
                        Phone = new R.PromptDevice { PKey = "" },
                    },
                ],
            },
        };

        // Act
        var devices = DuoV4.ParseEvaluation(evaluation);

        // Assert
        devices.ShouldBeEmpty();
    }

    [Fact]
    public void ParseDeviceData_returns_empty_when_methods_is_null()
    {
        // Arrange
        var data = new R.Data
        {
            Phones =
            [
                new R.Phone
                {
                    Id = "0",
                    Name = "phone",
                    Key = "key",
                },
            ],
            Methods = null,
        };

        // Act
        var devices = DuoV4.Legacy.ParseDeviceData(data);

        // Assert
        devices.ShouldBeEmpty();
    }

    [Fact]
    public void ParseDeviceData_returns_empty_when_phones_is_null()
    {
        // Arrange
        var data = new R.Data { Phones = null, Methods = [new R.Method { DeviceKey = "key", Factor = "Duo Push" }] };

        // Act
        var devices = DuoV4.Legacy.ParseDeviceData(data);

        // Assert
        devices.ShouldBeEmpty();
    }

    [Fact]
    public void ParseDeviceData_returns_empty_when_both_are_null()
    {
        // Arrange
        var data = new R.Data { Phones = null, Methods = null };

        // Act
        var devices = DuoV4.Legacy.ParseDeviceData(data);

        // Assert
        devices.ShouldBeEmpty();
    }

    [Fact]
    public void ParseDeviceData_returns_devices_with_matching_factors()
    {
        // Arrange
        var data = new R.Data
        {
            Phones =
            [
                new R.Phone
                {
                    Id = "0",
                    Name = "iPhone",
                    Key = "phone-key",
                },
            ],
            Methods =
            [
                new R.Method { DeviceKey = "phone-key", Factor = "Duo Push" },
                new R.Method { DeviceKey = "phone-key", Factor = "Phone Call" },
            ],
        };

        // Act
        var devices = DuoV4.Legacy.ParseDeviceData(data);

        // Assert
        devices.Length.ShouldBe(1);
        devices[0].Id.ShouldBe("0");
        devices[0].Name.ShouldBe("iPhone");
        devices[0].Factors.ShouldBe([DuoFactor.Push, DuoFactor.Call]);
    }

    private class TestDuoUi : IDuoAsyncUi
    {
        public DuoChoice Choice { get; init; }
        public string Passcode { get; init; }
        public DuoDevice[] Devices { get; private set; }
        public DuoStatus Status { get; private set; }
        public string Text { get; private set; }
        public bool Done { get; private set; }

        public Task<OneOf<DuoChoice, MfaMethod, DuoCancelled>> ChooseDuoFactor(
            DuoDevice[] devices,
            MfaMethod[] otherMethods,
            CancellationToken cancellationToken
        )
        {
            Devices = devices;
            return Task.FromResult(Choice == null ? IDuoAsyncUi.CancelChoice() : IDuoAsyncUi.Choice(Choice.Device, Choice.Factor, Choice.RememberMe));
        }

        public Task<OneOf<DuoPasscode, DuoCancelled>> ProvideDuoPasscode(DuoDevice device, CancellationToken cancellationToken) =>
            Task.FromResult(Passcode == null ? IDuoAsyncUi.CancelPasscode() : IDuoAsyncUi.Passcode(Passcode));

        public Task DuoDone(CancellationToken cancellationToken)
        {
            Done = true;
            return Task.CompletedTask;
        }

        public Task UpdateDuoStatus(DuoStatus status, string text, CancellationToken cancellationToken)
        {
            Status = status;
            Text = text;
            return Task.CompletedTask;
        }
    }

    [Fact]
    public void ParseDeviceData_skips_null_phones()
    {
        // Arrange
        var data = new R.Data
        {
            Phones =
            [
                null,
                new R.Phone
                {
                    Id = "0",
                    Name = "iPhone",
                    Key = "phone-key",
                },
                null,
            ],
            Methods = [new R.Method { DeviceKey = "phone-key", Factor = "Duo Push" }],
        };

        // Act
        var devices = DuoV4.Legacy.ParseDeviceData(data);

        // Assert
        devices.Length.ShouldBe(1);
        devices[0].Id.ShouldBe("0");
    }

    [Fact]
    public void ParseDeviceData_skips_null_methods()
    {
        // Arrange
        var data = new R.Data
        {
            Phones =
            [
                new R.Phone
                {
                    Id = "0",
                    Name = "iPhone",
                    Key = "phone-key",
                },
            ],
            Methods = [null, new R.Method { DeviceKey = "phone-key", Factor = "Duo Push" }, null],
        };

        // Act
        var devices = DuoV4.Legacy.ParseDeviceData(data);

        // Assert
        devices.Length.ShouldBe(1);
        devices[0].Factors.ShouldBe([DuoFactor.Push]);
    }

    //
    // Data
    //

    private static readonly string UserAgent = Browser.Headers["User-Agent"];
}
