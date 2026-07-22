// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Collections.Generic;
using System.Linq;
using System.Net;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.RoboForm;
using Xunit;

namespace PasswordManagerAccess.Test.RoboForm
{
    public class ClientTest : TestBase
    {
        [Fact]
        public void OpenVault_returns_accounts()
        {
            var rest = new RestFlow()
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers)
                .ExpectUrl("https://online.roboform.com/rf-api/?login2")
                .Post("", cookies: Step2Cookies)
                .ExpectUrl("https://online.roboform.com/rf-api/?login2")
                .Get(GetBinaryFixture("main-folder-blob", "bin"))
                .ExpectUrl($"https://online.roboform.com/rf-api/{TestData.Username}/user-data.rfo")
                .Get(GetFixture("two-and-one-unaccepted-shared-folders"))
                .ExpectUrl("https://online.roboform.com/rf-api/?received")
                .Get(GetBinaryFixture("shared-stuff-folder-blob", "bin"))
                .Get(GetBinaryFixture("more-shared-stuff-folder-blob", "bin"))
                .Post("")
                .ExpectUrl("https://online.roboform.com/rf-api/?logout");

            var accounts = Client.OpenVault(new ClientInfo(TestData.Username, "Password123", TestData.DeviceId), null, rest);

            Assert.NotEmpty(accounts);
        }

        [Fact]
        public void Login_returns_session()
        {
            var rest = new RestFlow().Post("", HttpStatusCode.Unauthorized, headers: Step1Headers).Post("", cookies: Step2Cookies);

            var session = Client.Login(TestData.Credentials, null, rest);

            Assert.Equal(SubAuth, session.Token);
            Assert.Equal(SubDeviceId, session.DeviceId);
        }

        [Fact]
        public void Login_returns_session_when_second_sequence_unexpectedly_succeeds()
        {
            // Arrange: sequence 1 asks for the OTP channel, then sequence 2 (which should also ask
            // for the OTP) unexpectedly returns a session. The session must be returned, not null.
            var rest = new RestFlow()
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers) // sequence 1, step 1
                .Post("", HttpStatusCode.Unauthorized, headers: OtpRequestHeaders) // sequence 1, step 2 -> channel
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers) // sequence 2, step 1
                .Post("", cookies: Step2Cookies); // sequence 2, step 2 -> session

            // Act
            var session = Client.Login(TestData.Credentials, null, rest);

            // Assert
            Assert.Equal(SubAuth, session.Token);
            Assert.Equal(SubDeviceId, session.DeviceId);
        }

        [Fact]
        public void Login_throws_canceled_when_user_cancels_second_factor()
        {
            // Arrange: the flow reaches the OTP prompt and the UI returns null (user canceled).
            var rest = new RestFlow()
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers)
                .Post("", HttpStatusCode.Unauthorized, headers: OtpRequestHeaders)
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers)
                .Post("", HttpStatusCode.Unauthorized, headers: OtpRequestHeaders);

            // Act/Assert
            Assert.Throws<CanceledMultiFactorException>(() => Client.Login(TestData.Credentials, new CancelingUi(), rest));
        }

        [Fact]
        public void Login_throws_canceled_when_second_factor_code_is_blank()
        {
            // Arrange: same flow, but the UI returns a blank code (e.g. a non-interactive UI).
            var rest = new RestFlow()
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers)
                .Post("", HttpStatusCode.Unauthorized, headers: OtpRequestHeaders)
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers)
                .Post("", HttpStatusCode.Unauthorized, headers: OtpRequestHeaders);

            // Act/Assert
            Assert.Throws<CanceledMultiFactorException>(() => Client.Login(TestData.Credentials, new BlankOtpUi(), rest));
        }

        [Fact]
        public void Logout_makes_POST_request_to_specific_url()
        {
            var rest = new RestFlow().Post("").ExpectUrl("https://online.roboform.com/rf-api/?logout");

            Client.Logout(Session, rest.ToRestClient(UnscopedBaseUrl));
        }

        [Fact]
        public void Logout_throws_on_not_HTTP_OK()
        {
            var rest = new RestFlow().Post("", HttpStatusCode.NotFound);

            Exceptions.AssertThrowsInternalError(() => Client.Logout(Session, rest), "404");
        }

        [Fact]
        public void OpenFolder_returns_accounts()
        {
            var rest = new RestFlow().Get(GetBinaryFixture("blob", "bin"));

            var (accounts, _) = Client.OpenFolder(Session, TestData.Password, "", rest);

            Assert.NotEmpty(accounts);
        }

        [Fact]
        public void GetBlob_returns_received_bytes()
        {
            var expected = "All your base are belong to us".ToBytes();
            var rest = new RestFlow().Get(expected);

            var blob = Client.GetBlob(Session, rest);

            Assert.Equal(expected, blob);
        }

        [Fact]
        public void GetBlob_makes_GET_request_to_specific_url()
        {
            var rest = new RestFlow().Get("".ToBytes()).ExpectUrl($"https://online.roboform.com/rf-api/{TestData.Username}/user-data.rfo");

            Client.GetBlob(Session, rest.ToRestClient(AccountBaseUrl));
        }

        [Fact]
        public void GetBlob_throws_on_not_HTTP_OK()
        {
            var rest = new RestFlow().Get("".ToBytes(), HttpStatusCode.NotFound);

            Exceptions.AssertThrowsInternalError(() => Client.GetBlob(Session, rest), "404");
        }

        [Theory]
        [InlineData("two-shared-folders", 2)]
        [InlineData("two-and-one-unaccepted-shared-folders", 3)]
        public void GetSharedFolderList_returns_shared_folder_list(string fixture, int folderCount)
        {
            var rest = new RestFlow().Get(GetFixture(fixture));

            var folders = Client.GetSharedFolderList(Session, rest);

            Assert.Equal(folderCount, folders.Length);
        }

        [Fact]
        public void GetSharedFolderList_parses_accepted_flag_list()
        {
            var rest = new RestFlow().Get(GetFixture("two-and-one-unaccepted-shared-folders"));

            var folders = Client.GetSharedFolderList(Session, rest);

            Assert.Equal(new[] { true, true, false }, folders.Select(x => x.Accepted));
        }

        [Fact]
        public void GetSharedFolderList_makes_GET_request_to_specific_url()
        {
            var rest = new RestFlow().Get(GetFixture("two-shared-folders")).ExpectUrl("https://online.roboform.com/rf-api/?received");

            Client.GetSharedFolderList(Session, rest.ToRestClient(UnscopedBaseUrl));
        }

        [Fact]
        public void GetSharedFolderList_throws_on_not_HTTP_OK()
        {
            var rest = new RestFlow().Get("", HttpStatusCode.NotFound);

            Exceptions.AssertThrowsInternalError(() => Client.GetSharedFolderList(Session, rest), "404");
        }

        [Theory]
        [InlineData("}{")] // Invalid JSON
        [InlineData("{}")] // Missing properties
        public void GetSharedFolderList_throws_on_invalid_json(string response)
        {
            var rest = new RestFlow().Get(response);

            Exceptions.AssertThrowsInternalError(() => Client.GetSharedFolderList(Session, rest), "JSON deserialization error");
        }

        [Fact]
        public void Step1_makes_POST_request_to_specific_url_with_headers()
        {
            var rest = new RestFlow()
                .Post("", HttpStatusCode.Unauthorized, headers: Step1Headers)
                .ExpectUrl("https://online.roboform.com/rf-api/?login2")
                .ExpectContent($"{{\"accountId\":\"{TestData.Username}\"}}")
                // TODO: Add support for partial header match
                .ExpectHeader(
                    "Authorization",
                    "SibAuth realm=\"RoboForm Online Server\",data=\"biwsbj1sYXN0cGFzc" + "y5ydWJ5QGdtYWlsLmNvbSxyPS1EZUhSclpqQzhEWl8wZThSR3Npc2c=\""
                );

            Client.Step1(TestData.Credentials, new Client.OtpOptions(), rest.ToRestClient(UnscopedBaseUrl));
        }

        [Fact]
        public void Step1_returns_WWW_Authenticate_header()
        {
            var rest = new RestFlow().Post("", HttpStatusCode.Unauthorized, headers: Step1Headers);

            var header = Client.Step1(TestData.Credentials, new Client.OtpOptions(), rest);

            Assert.Equal(TestData.EncodedAuthInfoHeader, header);
        }

        [Fact]
        public void Step1_throws_on_missing_WWW_Authenticate_header()
        {
            var rest = new RestFlow().Post("", HttpStatusCode.Unauthorized, headers: RestClient.NoHeaders);

            Exceptions.AssertThrowsInternalError(
                () => Client.Step1(TestData.Credentials, new Client.OtpOptions(), rest),
                "WWW-Authenticate header is not found in the response"
            );
        }

        [Fact]
        public void Step2_makes_POST_request_to_specific_url_and_headers_set()
        {
            var rest = new RestFlow()
                .Post("", cookies: Step2Cookies)
                .ExpectUrl("https://online.roboform.com/rf-api/?login2")
                .ExpectContent($"{{\"accountId\":\"{TestData.Username}\"}}")
                // TODO: Add support for partial header match
                .ExpectHeader(
                    "Authorization",
                    "SibAuth sid=\"6Ag93Y02vihucO9IQl1fbg\",data=\"Yz1iaXdzLHI9LURlSFJ"
                        + "yWmpDOERaXzBlOFJHc2lzZ00yLXRqZ2YtNjBtLS1GQmhMUTI2dGcscD1lWk5RUE9z"
                        + "OHFIRi9nSGVSWXEyekhmZ0gxNmdJS05xdGFPak5rUjlrRTRrPQ==\""
                );

            Client.Step2(TestData.Credentials, new Client.OtpOptions(), TestData.AuthInfo, rest.ToRestClient(UnscopedBaseUrl));
        }

        [Fact]
        public void Step2_makes_POST_request_with_channel_set_to_dash_when_no_MFA_present()
        {
            var rest = new RestFlow().Post("", cookies: Step2Cookies).ExpectHeader("x-sib-auth-alt-channel", "-");

            Client.Step2(TestData.Credentials, new Client.OtpOptions(), TestData.AuthInfo, rest);
        }

        [Fact]
        public void Step2_makes_POST_request_with_x_sib_headers_set_when_MFA_is_present()
        {
            var rest = new RestFlow()
                .Post("", cookies: Step2Cookies)
                .ExpectHeader("x-sib-auth-alt-channel", "channel")
                .ExpectHeader("x-sib-auth-alt-otp", "otp")
                .ExpectHeader("x-sib-auth-alt-memorize", "1");

            Client.Step2(TestData.Credentials, new Client.OtpOptions("channel", "otp", true), TestData.AuthInfo, rest);
        }

        [Fact]
        public void Step2_returns_cookies()
        {
            var rest = new RestFlow().Post("", cookies: Step2Cookies);

            var result = Client.Step2(TestData.Credentials, new Client.OtpOptions(), TestData.AuthInfo, rest);

            AsserSessionsAretEqual(result.Session, Session);
        }

        [Fact]
        public void Step2_ignores_extra_cookies()
        {
            var extraCookies = new Dictionary<string, string> { ["blah"] = "blah-blah" };
            var rest = new RestFlow().Post("", cookies: Step2Cookies.MergeCopy(extraCookies));

            var result = Client.Step2(TestData.Credentials, new Client.OtpOptions(), TestData.AuthInfo, rest);

            AsserSessionsAretEqual(result.Session, Session);
        }

        [Fact]
        public void Step2_throws_on_missing_cookies()
        {
            var rest = new RestFlow().Post("", cookies: new Dictionary<string, string>());

            Exceptions.AssertThrowsInternalError(
                () => Client.Step2(TestData.Credentials, new Client.OtpOptions(), TestData.AuthInfo, rest),
                "cookie wasn't found in the response"
            );
        }

        [Fact]
        public void Step2_throws_on_HTTP_unuthorized()
        {
            var rest = new RestFlow().Post("", HttpStatusCode.Unauthorized);

            Exceptions.AssertThrowsBadCredentials(
                () => Client.Step2(TestData.Credentials, new Client.OtpOptions(), TestData.AuthInfo, rest),
                "Invalid username or password"
            );
        }

        [Fact]
        public void Step2_throws_unsupported_on_human_verification_challenge()
        {
            // Arrange: a 401 with a verify-human error must not be reported as a bad OTP.
            var rest = new RestFlow().Post("", HttpStatusCode.Unauthorized, headers: HumanVerificationHeaders);

            // Act/Assert
            var e = Assert.Throws<UnsupportedFeatureException>(
                () => Client.Step2(TestData.Credentials, new Client.OtpOptions("email", "123456"), TestData.AuthInfo, rest)
            );
            Assert.Contains("human verification", e.Message);
        }

        [Theory]
        [InlineData("verify-human-code-image", "")] // signal in x-sib-err
        [InlineData("some-captcha-error", "")]
        [InlineData("", "please solve the verify-human challenge")] // signal in the body
        [InlineData("", "<div class='cloudflareTurnstile'></div>")]
        public void IsHumanVerificationChallenge_returns_true_on_captcha_signals(string error, string body)
        {
            var response = MakeResponse(new Dictionary<string, string> { ["x-sib-err"] = error }, body);

            Assert.True(Client.IsHumanVerificationChallenge(response));
        }

        [Theory]
        [InlineData("2", "")] // ordinary 2FA-required signal
        [InlineData("", "")]
        [InlineData("bad-credentials", "just a normal error page")]
        public void IsHumanVerificationChallenge_returns_false_without_captcha_signals(string error, string body)
        {
            var response = MakeResponse(new Dictionary<string, string> { ["x-sib-err"] = error }, body);

            Assert.False(Client.IsHumanVerificationChallenge(response));
        }

        [Fact]
        public void IsHumanVerificationChallenge_matches_the_header_name_case_insensitively()
        {
            var response = MakeResponse(new Dictionary<string, string> { ["X-Sib-Err"] = "VERIFY-HUMAN" }, "");

            Assert.True(Client.IsHumanVerificationChallenge(response));
        }

        [Fact]
        public void DescribeAuthFailure_returns_empty_when_nothing_to_report()
        {
            var response = MakeResponse(new Dictionary<string, string>(), "");

            Assert.Equal("", Client.DescribeAuthFailure(response));
        }

        [Fact]
        public void DescribeAuthFailure_reports_x_sib_err()
        {
            var response = MakeResponse(new Dictionary<string, string> { ["x-sib-err"] = "9" }, "");

            Assert.Contains("x-sib-err='9'", Client.DescribeAuthFailure(response));
        }

        [Fact]
        public void DescribeAuthFailure_reports_other_x_sib_headers_but_not_x_sib_err_or_non_sib_headers()
        {
            var headers = new Dictionary<string, string>
            {
                ["x-sib-err"] = "9",
                ["x-sib-auth-alt-otp"] = "email",
                ["Content-Type"] = "text/html",
            };

            var result = Client.DescribeAuthFailure(MakeResponse(headers, ""));

            Assert.Contains("headers: x-sib-auth-alt-otp=email", result);
            Assert.DoesNotContain("Content-Type", result); // non x-sib headers are excluded
            Assert.DoesNotContain("x-sib-err=9", result); // x-sib-err isn't repeated in the header list
        }

        [Fact]
        public void DescribeAuthFailure_reports_the_body()
        {
            var response = MakeResponse(new Dictionary<string, string>(), "Bad request content type");

            Assert.Contains("body: Bad request content type", Client.DescribeAuthFailure(response));
        }

        [Fact]
        public void DescribeAuthFailure_truncates_a_long_body()
        {
            var response = MakeResponse(new Dictionary<string, string>(), new string('x', 600));

            var result = Client.DescribeAuthFailure(response);

            Assert.Contains(new string('x', 500) + "...", result);
            Assert.DoesNotContain(new string('x', 501), result);
        }

        [Fact]
        public void DescribeAuthFailure_wraps_the_report_in_brackets()
        {
            var response = MakeResponse(new Dictionary<string, string> { ["x-sib-err"] = "9" }, "");

            var result = Client.DescribeAuthFailure(response);

            Assert.StartsWith(" [", result);
            Assert.EndsWith("]", result);
        }

        [Fact]
        public void GenerateNonce_returns_string_of_correct_length()
        {
            var nonce = Client.GenerateNonce();
            Assert.Equal(22, nonce.Length);
        }

        [Fact]
        public void Step1AuthorizationHeader_returns_header()
        {
            var expected =
                "SibAuth realm=\"RoboForm Online Server\",data=\"biwsbj1sYXN0cGFzcy" + "5ydWJ5QGdtYWlsLmNvbSxyPS1EZUhSclpqQzhEWl8wZThSR3Npc2c=\"";
            var header = Client.Step1AuthorizationHeader(TestData.Credentials);

            Assert.Equal(expected, header);
        }

        [Fact]
        public void Step2AuthorizationHeader_returns_header()
        {
            var expected =
                "SibAuth sid=\"6Ag93Y02vihucO9IQl1fbg\",data=\"Yz1iaXdzLHI9LURlSFJy"
                + "WmpDOERaXzBlOFJHc2lzZ00yLXRqZ2YtNjBtLS1GQmhMUTI2dGcscD1lWk5RUE9zOH"
                + "FIRi9nSGVSWXEyekhmZ0gxNmdJS05xdGFPak5rUjlrRTRrPQ==\"";
            var header = Client.Step2AuthorizationHeader(TestData.Credentials, TestData.AuthInfo);

            Assert.Equal(expected, header);
        }

        //
        // Helpers
        //

        private static void AsserSessionsAretEqual(Session a, Session b)
        {
            Assert.Equal(b.Token, a.Token);
            Assert.Equal(b.DeviceId, a.DeviceId);
            Assert.Equal(b.Cookies, a.Cookies);
        }

        private static RestResponse<string> MakeResponse(Dictionary<string, string> headers, string content)
        {
            return new RestResponse<string> { Headers = headers, Content = content };
        }

        private class CancelingUi : Ui
        {
            public override SecondFactorPassword ProvideSecondFactorPassword(string kind) => null;
        }

        private class BlankOtpUi : Ui
        {
            public override SecondFactorPassword ProvideSecondFactorPassword(string kind) => new SecondFactorPassword("", false);
        }

        //
        // Data
        //

        private const string AccountBaseUrl = "https://online.roboform.com/rf-api/" + TestData.Username;
        private const string UnscopedBaseUrl = "https://online.roboform.com/rf-api/";
        private const string SubAuth = "AQAUABAAdN_MjkCW";
        private const string SubDeviceId = "B972fc9818e7";

        private static readonly Session Session = new Session(SubAuth, SubDeviceId);

        private static readonly Dictionary<string, string> Step1Headers = new Dictionary<string, string>
        {
            ["WWW-Authenticate"] = TestData.EncodedAuthInfoHeader,
        };

        private static readonly Dictionary<string, string> OtpRequestHeaders = new Dictionary<string, string> { ["x-sib-auth-alt-otp"] = "email" };

        private static readonly Dictionary<string, string> HumanVerificationHeaders = new Dictionary<string, string>
        {
            ["x-sib-err"] = "verify-human-code-image",
        };

        private static readonly Dictionary<string, string> Step2Cookies = new Dictionary<string, string>
        {
            ["sib-auth"] = SubAuth,
            ["sib-deviceid"] = SubDeviceId,
        };
    }
}
