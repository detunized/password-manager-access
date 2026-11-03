// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using Newtonsoft.Json;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.ZohoVault;
using PasswordManagerAccess.ZohoVault.Ui;
using Shouldly;
using Xunit;
using R = PasswordManagerAccess.ZohoVault.Response;

namespace PasswordManagerAccess.Test.ZohoVault
{
    // TODO: Add more MFA tests
    public class ClientTest : TestBase
    {
        //
        // Client.Open
        //

        [Fact]
        public void Open_returns_accounts()
        {
            // Act
            var vault = Client.Open(
                new Credentials
                {
                    Username = Username,
                    Password = Password,
                    Passphrase = TestData.Passphrase,
                },
                new Settings { KeepSession = true },
                null,
                GetStorage(),
                MakeFullFlow()
            );

            // Assert
            var accounts = vault.Accounts;
            accounts.Length.ShouldBe(2);

            accounts[0].Id.ShouldBe("30024000000008008");
            accounts[0].Name.ShouldBe("facebook");
            accounts[0].Username.ShouldBe("mark");
            accounts[0].Password.ShouldBe("zuckerberg");
            accounts[0].Url.ShouldBe("http://facebook.com");
            accounts[0].Note.ShouldBe("");

            accounts[1].Id.ShouldBe("30024000000008013");
            accounts[1].Name.ShouldBe("microsoft");
            accounts[1].Username.ShouldBe("bill");
            accounts[1].Password.ShouldBe("gates");
            accounts[1].Url.ShouldBe("http://microsoft.com");
            accounts[1].Note.ShouldBe("");
        }

        [Fact]
        public void Open_saves_cookies_when_keep_session_is_enabled()
        {
            // Arrange
            var storage = GetStorage();

            // Act
            Client.Open(
                new Credentials
                {
                    Username = Username,
                    Password = Password,
                    Passphrase = TestData.Passphrase,
                },
                new Settings { KeepSession = true },
                null,
                storage,
                MakeFullFlow()
            );

            // Assert
            storage.Values["cookies"].ShouldNotBeEmpty();
        }

        [Fact]
        public void Open_does_not_save_cookies_when_keep_session_is_disabled()
        {
            // Arrange
            var storage = GetStorage();

            // Act
            Client.Open(
                new Credentials
                {
                    Username = Username,
                    Password = Password,
                    Passphrase = TestData.Passphrase,
                },
                new Settings { KeepSession = false },
                null,
                storage,
                MakeFullFlow()
            );

            // Assert
            storage.Values.ShouldNotContainKey("cookies");
        }

        [Fact]
        public void LogIn_with_cached_cookies_skips_lookup_and_full_login()
        {
            // Arrange -- pre-seeded cookies allow the client to skip the captcha-protected
            // lookup endpoint and validate the session directly with AuthInfo.
            var storage = new MemoryStorage(new Dictionary<string, string> { ["cookies"] = JsonConvert.SerializeObject(LoginCookies) });
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-response"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/json/login?OPERATION_NAME=GET_LOGIN");

            // Act
            using var session = Client.LogIn(
                new Credentials
                {
                    Username = Username,
                    Password = Password,
                    Passphrase = TestData.Passphrase,
                },
                ui: null!,
                storage,
                flow
            );

            // Assert
            session.Cookies.ShouldContainKeyAndValue(LoginCookieName, LoginCookieValue);
        }

        [Fact]
        public void LogIn_falls_back_to_full_login_when_cached_cookies_are_rejected()
        {
            // Arrange -- stale cookies in storage; AuthInfo returns INVALID_TICKET so the
            // client wipes them and runs a full login.
            var storage = new MemoryStorage(
                new Dictionary<string, string> { ["cookies"] = JsonConvert.SerializeObject(new Dictionary<string, string> { ["stale"] = "yes" }) }
            );
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-invalid-ticket-response"))
                .Get("", cookies: OAuthCookies)
                .Post(GetFixture("lookup-success-response"))
                .Post(GetFixture("login-success-response"), cookies: LoginCookies)
                .Get(GetFixture("auth-info-response"));

            // Act
            using var session = Client.LogIn(
                new Credentials
                {
                    Username = Username,
                    Password = Password,
                    Passphrase = TestData.Passphrase,
                },
                ui: null!,
                storage,
                flow
            );

            // Assert
            session.Cookies.ShouldContainKeyAndValue(LoginCookieName, LoginCookieValue);
        }

        [Fact]
        public void Open_returns_shared_accounts()
        {
            // Arrange
            var flow = new RestFlow()
                .Get("", cookies: OAuthCookies)
                .Post(GetFixture("lookup-success-response"))
                .Post(GetFixture("login-success-response"), cookies: LoginCookies)
                .Get(GetFixture("auth-info-with-shared-items-response"))
                .Get(GetFixture("vault-with-shared-items-response"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/json/login?OPERATION_NAME=OPEN_VAULT&limit=-1")
                .Get(""); // Logout

            // Act
            var vault = Client.Open(
                new Credentials
                {
                    Username = Username,
                    Password = Password,
                    Passphrase = TestData.Passphrase,
                },
                new Settings(),
                null,
                GetStorage(),
                flow
            );

            // Assert
            var accounts = vault.Accounts;
            accounts.ShouldHaveSingleItem();

            accounts[0].Id.ShouldBe("113381000000009016");
            accounts[0].Name.ShouldBe("Facebook");
            accounts[0].Username.ShouldBe("mark");
            accounts[0].Password.ShouldBe("zuckerberg");
            accounts[0].Url.ShouldBe("https://www.facebook.com");
            accounts[0].Note.ShouldBe("Yo, bitches!");
        }

        //
        // Client.GetItem
        //

        [Fact]
        public void GetItem_makes_GET_request_and_returns_non_shared_account()
        {
            // Arrange
            const string id = "30024000000018381";
            var flow = new RestFlow()
                .Get(GetFixture("get-single-not-shared-item"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/rest/json/v1/secrets/{id}");
            var session = new Session(LoginCookies, DefaultDomain, flow, null!, TestData.Key);

            // Act
            var maybeAccount = Client.GetItem(id, session);

            // Assert
            var account = maybeAccount.Value.ShouldBeOfType<Account>();
            account.Id.ShouldBe(id);
            account.Name.ShouldBe("Abbott, Hamill and Upton");
            account.Username.ShouldBe("Duncan.Reinger");
            account.Password.ShouldBe("vqnjBS5KKHesQsb");
            account.Url.ShouldBe("http://jerome.info");
            account.Note.ShouldBe("engineer enterprise functionalities");

            session.SharingKey.ShouldBeNull();
        }

        [Fact]
        public void GetItem_makes_GET_request_downloads_profile_and_returns_shared_account()
        {
            // Arrange
            const string id = "34896000000013019";
            var flow = new RestFlow()
                // Item #1
                .Get(GetFixture("get-single-shared-item"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/rest/json/v1/secrets/{id}")
                .ExpectCookie(LoginCookieName, LoginCookieValue)
                // Sharing key
                .Get(GetFixture("vault-with-sharing-key-response"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/json/login?OPERATION_NAME=OPEN_VAULT&limit=0");
            var session = new Session(LoginCookies, DefaultDomain, flow, null!, TestData.Key3);

            // Act
            var maybeAccount = Client.GetItem(id, session);

            // Assert
            var account = maybeAccount.Value.ShouldBeOfType<Account>();
            account.Id.ShouldBe(id);
            account.Name.ShouldBe("blah.com");
            account.Username.ShouldBe("blah");
            account.Password.ShouldBe("pass");
            account.Url.ShouldBe("");
            account.Note.ShouldBe("blahahaha");

            session.SharingKey.ShouldNotBeNull();
        }

        [Fact]
        public void GetItem_makes_fetches_sharing_key_only_once()
        {
            // Arrange
            const string id = "34896000000013019";
            var flow1 = new RestFlow()
                // Item #1
                .Get(GetFixture("get-single-shared-item"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/rest/json/v1/secrets/{id}")
                .ExpectCookie(LoginCookieName, LoginCookieValue)
                // Sharing key
                .Get(GetFixture("vault-with-sharing-key-response"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/json/login?OPERATION_NAME=OPEN_VAULT&limit=0")
                // Item #2
                .Get(GetFixture("get-single-shared-item"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/rest/json/v1/secrets/{id}")
                // Item #3
                .Get(GetFixture("get-single-shared-item"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/rest/json/v1/secrets/{id}");
            var session = new Session(LoginCookies, DefaultDomain, flow1, null!, TestData.Key3);

            // Act
            for (var i = 0; i < 3; i++)
                Client.GetItem(id, session);

            // Assert
            session.SharingKey.ShouldNotBeNull();
        }

        //
        // Client.LogOut
        //

        [Fact]
        public void LogOut_disposes_session()
        {
            // Arrange
            var flow = new RestFlow().Get("RESULT=TRUE");
            var session = new Session(LoginCookies, DefaultDomain, flow, flow, TestData.Key);
            var storage = GetStorage();

            // Act
            Client.LogOut(session, storage);

            // Assert
            session.Transport.ShouldBeOfType<RestFlow>().Disposed.ShouldBeTrue();
        }

        [Fact]
        public void LogOut_removes_cookies_from_storage()
        {
            // Arrange
            var flow = new RestFlow().Get("RESULT=TRUE");
            var session = new Session(LoginCookies, DefaultDomain, flow, flow, TestData.Key);
            var storage = GetStorage();
            storage.Values["cookies"] = "login-cookies";

            // Act
            Client.LogOut(session, storage);

            // Assert
            storage.Values.ShouldNotContainKey("cookies");
        }

        //
        // Internal methods
        //

        [Theory]
        [InlineData("https://accounts.zoho.com/singin", "zoho.com")]
        [InlineData("https://accounts.zohocloud.ca/singin", "zohocloud.ca")]
        [InlineData("https://accounts.zoho.eu/singin", "zoho.eu")]
        [InlineData("https://accounts.zoho.in/singin", "zoho.in")]
        [InlineData("https://accounts.zoho.jp/singin", "zoho.jp")]
        [InlineData("https://accounts.zoho.uk/singin", "zoho.uk")]
        [InlineData("https://accounts.zoho.com.au/singin", "zoho.com.au")]
        public void UrlToDomain_extracts_base_domain_from_url(string url, string expected)
        {
            // Act
            var domain = Client.UrlToDomain(url);

            // Assert
            domain.ShouldBe(expected);
        }

        [Theory]
        [InlineData("https://invalid.zoho.com/login")]
        [InlineData("https://zoho.com/login")]
        [InlineData("invalid")]
        [InlineData("http:/accounts.zoho.com/login")]
        public void UrlToDomain_throws_on_invalid_domain(string url)
        {
            // Act/Assert
            Exceptions.AssertThrowsInternalError(
                () => Client.UrlToDomain(url),
                $"Expected a valid URL with a domain starting with 'accounts.', got '{url}'"
            );
        }

        [Theory]
        [InlineData(Region.Us, "zoho.com")]
        [InlineData(Region.Eu, "zoho.eu")]
        [InlineData(Region.Au, "zoho.com.au")]
        [InlineData(Region.Sg, "zoho.sg")]
        [InlineData(Region.In, "zoho.in")]
        [InlineData(Region.InEc, "zohohq.in")]
        [InlineData(Region.Jp, "zoho.jp")]
        [InlineData(Region.Uk, "zoho.uk")]
        [InlineData(Region.Ca, "zohocloud.ca")]
        [InlineData(Region.Sa, "zoho.sa")]
        public void DomainOf_matches_serverinfo(Region region, string expected)
        {
            // Assert
            Client.DomainOf(region).ShouldBe(expected);
            Client.UrlToDomain($"https://accounts.{expected}/whatever").ShouldBe(expected);
        }

        [Fact]
        public void RequestToken_makes_GET_request_and_returns_token()
        {
            // Arrange
            var flow = new RestFlow().Get("", cookies: OAuthCookies).ExpectUrl("https://accounts.zoho.com/oauth/v2/auth?");

            // Act
            var (token, cookies) = Client.RequestToken(DefaultDomain, flow);

            // Assert
            token.ShouldBe(CsrCookieValue);
            cookies[CsrCookieName].ShouldBe(CsrCookieValue);
        }

        [Fact]
        public void RequestToken_throws_on_missing_cookie()
        {
            // Arrange
            var flow = new RestFlow().Get("");

            // Act/Assert
            Exceptions.AssertThrowsInternalError(() => Client.RequestToken(DefaultDomain, flow), "cookie is not set by the server");
        }

        [Fact]
        public void RequestUserInfo_makes_POST_request_and_returns_user_info()
        {
            // Arrange
            var flow = new RestFlow().Post(GetFixture("lookup-success-response")).ExpectUrl($"https://accounts.zoho.xyz/signin/v2/lookup/{Username}");

            // Act
            var user = Client.RequestUserInfo(Username, CsrCookieValue, "zoho.xyz", MakeCsrCookies(), null, flow);

            // Assert
            user.Id.ShouldBe("633590133");
            user.Digest.ShouldStartWith("5edfa5597c0acd2b");
            user.Domain.ShouldBe("zoho.com");
        }

        [Fact]
        public void RequestUserInfo_makes_POST_requests_and_returns_user_info_from_another_region()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("lookup-another-region-response"))
                .ExpectUrl($"https://accounts.zoho.eu/signin/v2/lookup/{Username}")
                .Post(GetFixture("lookup-success-response"))
                .ExpectUrl($"https://accounts.zoho.com/signin/v2/lookup/{Username}");

            // Act
            var user = Client.RequestUserInfo(Username, CsrCookieValue, "zoho.eu", MakeCsrCookies(), null, flow);

            // Assert
            user.Id.ShouldBe("633590133");
            user.Digest.ShouldStartWith("5edfa5597c0acd2b");
            user.Domain.ShouldBe("zoho.com");
        }

        [Fact]
        public void RequestUserInfo_throws_on_unknown_user()
        {
            // Arrange
            var flow = new RestFlow().Post(GetFixture("lookup-no-user-response"));

            // Act/Assert
            Exceptions.AssertThrowsBadCredentials(
                () => Client.RequestUserInfo("unknown", CsrCookieValue, DefaultDomain, MakeCsrCookies(), null, flow),
                "The username is invalid"
            );
        }

        [Fact]
        public void RequestUserInfo_throws_on_unknown_error()
        {
            // Arrange
            var flow = new RestFlow().Post(GetFixture("lookup-unknown-error-response"));

            // Act/Assert
            Exceptions.AssertThrowsInternalError(
                () => Client.RequestUserInfo(Username, CsrCookieValue, DefaultDomain, MakeCsrCookies(), null, flow),
                "Unexpected response: message: 'Unknown error', status code: '600/"
            );
        }

        [Fact]
        public void LogIn_makes_POST_request_and_returns_server_cookies()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("login-success-response"), cookies: LoginCookies)
                .ExpectUrl($"https://accounts.zoho.com/signin/v2/primary/{UserInfo.Id}/password")
                .ExpectContent($"{{\"passwordauth\":{{\"password\":\"{Password}\"}}}}")
                .ExpectCookie("iamcsr", CsrCookieValue);

            // Act
            var cookies = MakeCsrCookies();
            Client.LogIn(UserInfo, Password, CsrCookieValue, cookies, null, GetStorage(), flow);

            // Assert
            cookies[LoginCookieName].ShouldBe(LoginCookieValue);
        }

        [Fact]
        public void LogIn_makes_requests_to_specified_regional_domain()
        {
            // Arrange
            var flow = new RestFlow().Post(GetFixture("login-success-response"), cookies: LoginCookies).ExpectUrl("https://accounts.zoho.eu/signin/");

            // Act
            Client.LogIn(new Client.UserInfo("id", "digest", "zoho.eu"), Password, CsrCookieValue, MakeCsrCookies(), null, GetStorage(), flow);
        }

        [Fact]
        public void LogIn_throws_in_incorrect_password()
        {
            // Arrange
            var flow = new RestFlow().Post(GetFixture("login-incorrect-password-response"));

            // Act/Assert
            Exceptions.AssertThrowsBadCredentials(
                () => Client.LogIn(UserInfo, Password, CsrCookieValue, MakeCsrCookies(), null, GetStorage(), flow),
                "The password is incorrect"
            );
        }

        [Fact]
        public void LogIn_continues_to_MFA_step()
        {
            // Arrange
            var flow = new RestFlow().Post(GetFixture("login-mfa-required-response"));

            // Act/Assert
            Exceptions.AssertThrowsCanceledMultiFactor(
                () => Client.LogIn(UserInfo, Password, CsrCookieValue, MakeCsrCookies(), new CancellingUi(), GetStorage(), flow),
                "is canceled by the user"
            );
        }

        [Fact]
        public void LogIn_throws_on_unknown_error()
        {
            // Arrange
            var flow = new RestFlow().Post(GetFixture("login-unknown-error-response"));

            // Act/Assert
            Exceptions.AssertThrowsInternalError(
                () => Client.LogIn(UserInfo, Password, CsrCookieValue, MakeCsrCookies(), null, GetStorage(), flow),
                "Unexpected response: message: 'Unknown error', status code: '600/"
            );
        }

        [Fact]
        public void LogIn_sends_remember_me_token_in_cookies()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("login-success-response"), cookies: LoginCookies)
                .ExpectCookie(RememberMeCookieName, RememberMeCookieValue);

            // Act
            Client.LogIn(UserInfo, Password, CsrCookieValue, MakeCsrCookies(), null, GetStorage(), flow);
        }

        [Fact]
        public void LogIn_works_when_remember_me_token_is_not_available()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("login-mfa-required-response"))
                .Post(GetFixture("mfa-success-response"))
                .Post(GetFixture("trust-success-response"));

            // Act
            Client.LogIn(UserInfo, Password, CsrCookieValue, MakeCsrCookies(), new OtpProvidingUi(), GetEmptyStorage(), flow);
        }

        [Fact]
        public void LogIn_submits_otp_and_trust_and_returns_cookies()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("login-mfa-required-response"))
                .Post(GetFixture("mfa-success-response"))
                .ExpectContent("{\"code\":\"1337\"}")
                .Post(GetFixture("trust-success-response"), cookies: LoginCookies)
                .ExpectContent("{\"trust\":true}");

            // Act
            var cookies = MakeCsrCookies();
            Client.LogIn(UserInfo, Password, CsrCookieValue, cookies, new OtpProvidingUi(), GetStorage(), flow);

            // Assert
            cookies[LoginCookieName].ShouldBe(LoginCookieValue);
        }

        [Fact]
        public void LogOut_makes_request_with_token_to_specific_url()
        {
            // Arrange
            var flow = new RestFlow()
                .Get("RESULT=TRUE")
                .ExpectUrl("https://accounts.zoho.com/logout?")
                .ExpectCookie(LoginCookieName, LoginCookieValue);

            // Act
            Client.LogOut(LoginCookies, DefaultDomain, flow);
        }

        [Fact]
        public void LogOut_accepts_302_HTTP_status_code()
        {
            // Arrange
            var flow = new RestFlow().Get("", HttpStatusCode.Redirect);

            // Act
            Client.LogOut(LoginCookies, DefaultDomain, flow);
        }

        [Fact]
        public void RequestAuthInfo_makes_GET_request_to_specific_url_and_returns_auth_info()
        {
            // Arrange
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-response"))
                .ExpectUrl("https://vault.zoho.com/api/json/login?OPERATION_NAME=GET_LOGIN")
                .ExpectCookie(LoginCookieName, LoginCookieValue);

            // Act
            var info = Client.RequestAuthInfo(LoginCookies, accessToken: null, DefaultDomain, flow);

            // Assert
            info.IterationCount.ShouldBe(1000);
            info.Salt.ShouldBe("f78e6ffce8e57501a02c9be303db2c68".ToBytes());
            info.EncryptionCheck.ShouldBe("awNZM8agxVecKpRoC821Oq6NlvVwm6KpPGW+cLdzRoc2Mg5vqPQzoONwww==".Decode64());
        }

        [Fact]
        public void RequestAuthInfo_throws_on_unknown_kdf_method()
        {
            // Arrange
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-with-unknown-kdf-response"))
                .ExpectUrl("https://vault.zoho.com/api/json/login?OPERATION_NAME=GET_LOGIN")
                .ExpectCookie(LoginCookieName, LoginCookieValue);

            // Act/Assert
            Exceptions.AssertThrowsUnsupportedFeature(
                () => Client.RequestAuthInfo(LoginCookies, accessToken: null, DefaultDomain, flow),
                "KDF method 'UNKNOWN_KDF' is not supported"
            );
        }

        [Fact]
        public void FetchVault_makes_GET_request_to_specific_url_and_returns_vault_records()
        {
            // Arrange
            var flow = new RestFlow()
                .Get(GetFixture("vault-response"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/json/login?OPERATION_NAME=OPEN_VAULT&limit=-1");

            // Act
            var vault = Client.FetchVault(new Session(LoginCookies, DefaultDomain, flow, null!, TestData.Key));

            // Assert
            vault.Secrets.ShouldNotBeEmpty();
        }

        [Fact]
        public void FetchSecret_makes_GET_request_to_specific_url_and_returns_secret()
        {
            // Arrange
            const string id = "34896000000013019";
            var flow = new RestFlow()
                .Get(GetFixture("get-single-shared-item"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/rest/json/v1/secrets/{id}");

            // Act
            var maybeSecret = Client.FetchSecret(new Session(LoginCookies, DefaultDomain, flow, null!, TestData.Key), id);

            // Assert
            var secret = maybeSecret.Value.ShouldBeOfType<R.SingleSecret>();
            secret.Id.ShouldBe(id);
            secret.Name.ShouldBe("blah.com");
            secret.IsShared.ShouldBe("YES");
        }

        [Fact]
        public void DeriveAndVerifyVaultKey_returns_key()
        {
            // Act
            var key = Client.DeriveAndVerifyVaultKey(TestData.Passphrase, TestData.AuthInfo);

            // Assert
            key.ShouldBe(TestData.Key);
        }

        [Fact]
        public void Authenticate_throws_on_incorrect_passphrase()
        {
            Exceptions.AssertThrowsBadCredentials(
                () => Client.DeriveAndVerifyVaultKey("Not really a passphrase", TestData.AuthInfo),
                "Passphrase is incorrect"
            );
        }

        [Fact]
        public void DecryptSharingKey_returns_null_when_no_key_is_present()
        {
            var vault = ParseFixture<R.ResponseEnvelope<R.Vault>>("vault-response").Payload;

            Client.DecryptSharingKey(vault, TestData.Key).ShouldBeNull();
        }

        [Fact]
        public void DecryptSharingKey_returns_key()
        {
            var vault = ParseFixture<R.ResponseEnvelope<R.Vault>>("vault-with-shared-items-response").Payload;

            var sharingKey = Client.DecryptSharingKey(vault, TestData.Key2).ToUtf8();

            sharingKey.ShouldBe("ItaDMKNE|x4gu1gEom9f@'GWsjH!}$OS");
        }

        [Theory]
        [InlineData("""{"SECRETID": "id"}""")]
        [InlineData("""{"SECRETID": "id", "SECRETDATA": "{}"}""")]
        [InlineData("""{"SECRETID": "id", "SECRETDATA": "{\"username\":null,\"password\":null}"}""")]
        [InlineData("""{"SECRETID": "id", "SECRETDATA": "{\"username\":\"\",\"password\":\"\"}"}""")]
        [InlineData("""{"SECRETID": "id", "SECRETNAME": null, "SECRETURL": null, "SECURENOTE": null, "SECRETDATA": null, "ISSHARED": null}""")]
        [InlineData("""{"SECRETID": "id", "SECRETNAME": "", "SECRETURL": "", "SECURENOTE": "","ISSHARED": ""}""")]
        public void ParseAccount_handles_missing_nulls_and_blanks_in_R_Secret(string json)
        {
            // Arrange
            var secret = JsonConvert.DeserializeObject<R.Secret>(json);

            // Act
            var maybeAccount = Client.ParseAccount(Client.ConvertToSecret(secret), new byte[32]);

            // Assert
            var account = maybeAccount.Value.ShouldBeOfType<Account>();
            account.Id.ShouldBe("id");
            account.Name.ShouldBe("");
            account.Username.ShouldBe("");
            account.Password.ShouldBe("");
            account.Url.ShouldBe("");
            account.Note.ShouldBe("");
        }

        [Theory]
        [InlineData("""{"secretid": "id", "secretData": "{}"}""")]
        [InlineData("""{"secretid": "id", "secretData": "{\"username\":null,\"password\":null}"}""")]
        [InlineData("""{"secretid": "id", "secretData": "{\"username\":\"\",\"password\":\"\"}"}""")]
        [InlineData("""{"secretid": "id", "secretname": null, "secreturl": null, "notes": null, "secretData": "{}", "isshared": null}""")]
        [InlineData("""{"secretid": "id", "secretname": "", "secreturl": "", "notes": "", "secretData": "{}", "isshared": ""}""")]
        public void ParseAccount_handles_missing_nulls_and_blanks_in_R_SingleSecret(string json)
        {
            // Arrange
            var singleSecret = JsonConvert.DeserializeObject<R.SingleSecret>(json);

            // Act
            var maybeAccount = Client.ParseAccount(Client.ConvertToSecret(singleSecret), new byte[32]);

            // Assert
            var account = maybeAccount.Value.ShouldBeOfType<Account>();
            account.Id.ShouldBe("id");
            account.Name.ShouldBe("");
            account.Username.ShouldBe("");
            account.Password.ShouldBe("");
            account.Url.ShouldBe("");
            account.Note.ShouldBe("");
        }

        [Theory]
        [InlineData("blah", "blah-blah-blah", false)]
        [InlineData("TFATICKET_63359013", "blah-blah-blah", false)]
        [InlineData("IAMTFATICKET_633590133", "blah-blah-blah", true)]
        [InlineData("IAMEU1TFATICKET_20085519105", "blah-blah-blah", true)]
        public void FindAndSaveRememberMeToken_stores_token(string name, string value, bool isValid)
        {
            var storage = GetEmptyStorage();
            Client.FindAndSaveRememberMeToken(
                new Dictionary<string, string>
                {
                    ["pff"] = "grr",
                    [name] = value,
                    ["grr"] = "pff",
                },
                storage
            );

            if (isValid)
            {
                storage.Values.ShouldContainKey("remember-me-token-key");
                storage.Values["remember-me-token-key"].ShouldBe(name);

                storage.Values.ShouldContainKey("remember-me-token-value");
                storage.Values["remember-me-token-value"].ShouldBe(value);
            }
            else
            {
                storage.Values.ShouldBeEmpty();
            }
        }

        //
        // OAuth 2.0 device flow
        //

        [Fact]
        public void RequestDeviceCode_parses_challenge_response()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("oauth-device-code-response"))
                .ExpectUrl("https://accounts.zoho.com/oauth/v3/device/code")
                .ExpectContent("grant_type=device_request");

            // Act
            var dc = Client.RequestDeviceCode("zoho.com", flow);

            // Assert
            dc.UserCode.ShouldBe("TEST-1234");
            dc.Code.ShouldStartWith("1004.");
            dc.VerificationUrl.ShouldStartWith("https://accounts.zoho.com/oauth/v3/device/setCode?");
        }

        [Fact]
        public void PollForDeviceToken_returns_tokens_on_success()
        {
            // Arrange -- one pending then success
            var dc = JsonConvert.DeserializeObject<R.DeviceCode>(GetFixture("oauth-device-code-response"))!;
            var flow = new RestFlow()
                .Post(GetFixture("oauth-token-pending-response"))
                .Post(GetFixture("oauth-token-success-response"))
                .ExpectContent("grant_type=device_token");

            // Act
            var tokens = Client.PollForDeviceToken(dc, "zoho.com", flow, CancellationToken.None);

            // Assert
            tokens.AccessToken.ShouldBe("1004.access_token_abc.123");
            tokens.RefreshToken.ShouldBe("1004.refresh_token_xyz.456");
            tokens.ExpiresInSec.ShouldBe(3600);
        }

        [Fact]
        public void RefreshAccessToken_returns_new_access_token()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("oauth-refresh-success-response"))
                .ExpectUrl("https://accounts.zoho.eu/oauth/v2/token")
                .ExpectContent("grant_type=refresh_token")
                .ExpectContent("refresh_token=some-refresh");

            // Act
            var tokens = Client.RefreshAccessToken("some-refresh", "zoho.eu", flow);

            // Assert
            tokens.AccessToken.ShouldBe("1004.refreshed_access.789");
        }

        [Fact]
        public void TryGetCachedAccessToken_returns_token_when_fresh()
        {
            // Arrange -- cached access token not yet expired
            var stored = new Model.OAuthTokens
            {
                AccessToken = "cached-token",
                AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                RefreshToken = "unused",
            };

            // Act
            var token = Client.TryGetCachedAccessToken(stored);

            // Assert
            token.ShouldBe("cached-token");
        }

        [Fact]
        public void TryGetCachedAccessToken_returns_null_when_expired()
        {
            // Arrange -- cached token already past its expiry
            var stored = new Model.OAuthTokens
            {
                AccessToken = "stale-token",
                AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeMilliseconds(),
                RefreshToken = "refresh",
            };

            // Act
            var token = Client.TryGetCachedAccessToken(stored);

            // Assert
            token.ShouldBeNull();
        }

        [Fact]
        public void TryRefreshAccessToken_returns_fresh_access_token()
        {
            // Arrange -- refresh token present; server responds with a new access token
            var storage = new MemoryStorage();
            var stored = new Model.OAuthTokens
            {
                AccessToken = "stale-token",
                AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeMilliseconds(),
                RefreshToken = "refresh",
            };
            var flow = new RestFlow().Post(GetFixture("oauth-refresh-success-response"));

            // Act
            var token = Client.TryRefreshAccessToken(stored, "zoho.com", storage, flow);

            // Assert
            token.ShouldBe("1004.refreshed_access.789");
            Client.LoadOAuthTokens(storage).AccessToken.ShouldBe("1004.refreshed_access.789");
        }

        [NotInBrowserFact("OAuth login is not supported in the browser")]
        public void RunDeviceFlowAndStore_returns_fresh_tokens_and_persists_them()
        {
            // Arrange -- empty storage triggers a first-time device flow
            var storage = new MemoryStorage();
            var flow = new RestFlow().Post(GetFixture("oauth-device-code-response")).Post(GetFixture("oauth-token-success-response"));
            var ui = new RecordingOAuthUi();

            // Act
            var token = Client.RunDeviceFlowAndStore("zoho.com", ui, flow, storage);

            // Assert
            token.ShouldBe("1004.access_token_abc.123");
            ui.PresentedUrl.ShouldStartWith("https://accounts.zoho.com/oauth/v3/device/setCode?");
            var saved = Client.LoadOAuthTokens(storage);
            saved.RefreshToken.ShouldBe("1004.refresh_token_xyz.456");
        }

        [NotInBrowserFact("OAuth login is not supported in the browser")]
        public void RunDeviceFlowAndStore_throws_when_user_cancels_before_approval()
        {
            // Arrange -- device code issued, then the UI returns without waiting. No poll is expected.
            var storage = new MemoryStorage();
            var flow = new RestFlow().Post(GetFixture("oauth-device-code-response"));
            var ui = new CancellingOAuthUi();

            // Act/Assert
            Should.Throw<CanceledMultiFactorException>(() => Client.RunDeviceFlowAndStore("zoho.com", ui, flow, storage));
        }

        [Fact]
        public void Open_via_oauth_returns_accounts()
        {
            // Arrange -- cached access token skips the device flow; GET_LOGIN + OPEN_VAULT follow.
            var storage = new MemoryStorage();
            Client.SaveOAuthTokens(
                storage,
                new Model.OAuthTokens
                {
                    AccessToken = "cached-token",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                    RefreshToken = "refresh",
                }
            );
            var flow = new RestFlow().Get(GetFixture("auth-info-response")).Get(GetFixture("vault-response"));

            // Act
            var vault = Client.Open(
                new OAuthCredentials { Region = Region.Us, Passphrase = TestData.Passphrase },
                new Settings { KeepSession = true },
                ui: null!,
                storage,
                flow
            );

            // Assert
            vault.Accounts.Length.ShouldBe(2);
            vault.Accounts[0].Name.ShouldBe("facebook");
        }

        [Fact]
        public void LogIn_via_oauth_recovers_when_cached_token_rejected_by_refreshing_silently()
        {
            // Arrange -- server rejects the cached access token; refresh must succeed without UI.
            var storage = new MemoryStorage();
            Client.SaveOAuthTokens(
                storage,
                new Model.OAuthTokens
                {
                    AccessToken = "cached-but-rejected",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                    RefreshToken = "good-refresh",
                }
            );
            var ui = new RecordingOAuthUi();
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-invalid-ticket-response"))
                .Post(GetFixture("oauth-refresh-success-response"))
                .Get(GetFixture("auth-info-response"));

            // Act
            using var session = Client.LogIn(new OAuthCredentials { Region = Region.Us, Passphrase = TestData.Passphrase }, ui, storage, flow);

            // Assert
            session.AccessToken.ShouldBe("1004.refreshed_access.789");
            ui.PresentedUrl.ShouldBeNull();
        }

        [NotInBrowserFact("OAuth login is not supported in the browser")]
        public void LogIn_via_oauth_falls_to_device_flow_when_both_cached_and_refreshed_are_rejected()
        {
            // Arrange -- cached rejected, refresh produces a token the server also rejects.
            var storage = new MemoryStorage();
            Client.SaveOAuthTokens(
                storage,
                new Model.OAuthTokens
                {
                    AccessToken = "cached-but-rejected",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                    RefreshToken = "stale-refresh",
                }
            );
            var ui = new RecordingOAuthUi();
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-invalid-ticket-response"))
                .Post(GetFixture("oauth-refresh-success-response"))
                .Get(GetFixture("auth-info-invalid-ticket-response"))
                .Post(GetFixture("oauth-device-code-response"))
                .Post(GetFixture("oauth-token-success-response"))
                .Get(GetFixture("auth-info-response"));

            // Act
            using var session = Client.LogIn(new OAuthCredentials { Region = Region.Us, Passphrase = TestData.Passphrase }, ui, storage, flow);

            // Assert
            session.AccessToken.ShouldBe("1004.access_token_abc.123");
            ui.PresentedUrl.ShouldStartWith("https://accounts.zoho.com/oauth/v3/device/setCode");
        }

        [NotInBrowserFact("OAuth login is not supported in the browser")]
        public void LogIn_via_oauth_throws_without_prompting_twice_when_device_flow_token_is_rejected()
        {
            // Arrange -- storage is empty, device flow runs, but the fresh token is rejected too.
            // The user must not be prompted a second time.
            var storage = new MemoryStorage();
            var ui = new RecordingOAuthUi();
            var flow = new RestFlow()
                .Post(GetFixture("oauth-device-code-response"))
                .Post(GetFixture("oauth-token-success-response"))
                .Get(GetFixture("auth-info-invalid-ticket-response"));

            // Act/Assert
            Should.Throw<InternalErrorException>(
                () => Client.LogIn(new OAuthCredentials { Region = Region.Us, Passphrase = TestData.Passphrase }, ui, storage, flow)
            );
            ui.PresentedUrl.ShouldStartWith("https://accounts.zoho.com/oauth/v3/device/setCode");
        }

        //
        // OAuth 2.0 Self Client (Client-Credentials grant)
        //

        [Fact]
        public void ExchangeSelfClientCredentials_posts_client_credentials_grant()
        {
            // Arrange
            var flow = new RestFlow()
                .Post(GetFixture("self-client-token-success-response"))
                .ExpectUrl("https://accounts.zoho.eu/oauth/v2/token")
                .ExpectContent("grant_type=client_credentials")
                .ExpectContent("client_id=sc-id")
                .ExpectContent("client_secret=sc-secret");
            var creds = SelfClient("sc-id", "sc-secret", Region.Eu);

            // Act
            var tokens = Client.ExchangeSelfClientCredentials(creds, "zoho.eu", flow);

            // Assert
            tokens.AccessToken.ShouldBe("1000.self_client_access.abc");
            tokens.ExpiresInSec.ShouldBe(3600);
        }

        [Fact]
        public void GetOrRefreshSelfClientAccessToken_returns_cached_token_when_fresh()
        {
            // Arrange -- cached access token still valid for this ClientId and domain
            var storage = new MemoryStorage();
            Client.SaveSelfClientTokens(
                storage,
                new Model.SelfClientTokens
                {
                    ClientId = "sc-id",
                    AccessToken = "cached-token",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                }
            );
            var creds = SelfClient("sc-id", "sc-secret", Region.Us);
            var flow = new RestFlow();

            // Act
            var token = Client.GetOrRefreshSelfClientAccessToken(creds, "zoho.com", storage, flow);

            // Assert
            token.ShouldBe("cached-token");
        }

        [Fact]
        public void GetOrRefreshSelfClientAccessToken_exchanges_fresh_token_when_cache_expired()
        {
            // Arrange -- cached access token already past its expiry
            var storage = new MemoryStorage();
            Client.SaveSelfClientTokens(
                storage,
                new Model.SelfClientTokens
                {
                    ClientId = "sc-id",
                    AccessToken = "stale-token",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeMilliseconds(),
                }
            );
            var creds = SelfClient("sc-id", "sc-secret", Region.Us);
            var flow = new RestFlow().Post(GetFixture("self-client-token-success-response"));

            // Act
            var token = Client.GetOrRefreshSelfClientAccessToken(creds, "zoho.com", storage, flow);

            // Assert
            token.ShouldBe("1000.self_client_access.abc");
            Client.LoadSelfClientTokens(storage).AccessToken.ShouldBe("1000.self_client_access.abc");
        }

        [Fact]
        public void GetOrRefreshSelfClientAccessToken_invalidates_cache_on_client_id_change()
        {
            // Arrange -- stored cache belongs to a different Self Client
            var storage = new MemoryStorage();
            Client.SaveSelfClientTokens(
                storage,
                new Model.SelfClientTokens
                {
                    ClientId = "old-sc-id",
                    AccessToken = "old-cached",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                }
            );
            var creds = SelfClient("new-sc-id", "sc-secret", Region.Us);
            var flow = new RestFlow().Post(GetFixture("self-client-token-success-response"));

            // Act
            var token = Client.GetOrRefreshSelfClientAccessToken(creds, "zoho.com", storage, flow);

            // Assert
            token.ShouldBe("1000.self_client_access.abc");
            Client.LoadSelfClientTokens(storage).ClientId.ShouldBe("new-sc-id");
        }

        [Fact]
        public void LogIn_via_self_client_returns_session_with_access_token()
        {
            // Arrange -- empty storage; full exchange followed by GET_LOGIN.
            var storage = new MemoryStorage();
            var flow = new RestFlow().Post(GetFixture("self-client-token-success-response")).Get(GetFixture("auth-info-response"));
            var creds = SelfClient("sc-id", "sc-secret", Region.Us);

            // Act
            using var session = Client.LogIn(creds, storage, flow);

            // Assert
            session.AccessToken.ShouldBe("1000.self_client_access.abc");
            Client.LoadSelfClientTokens(storage).ClientId.ShouldBe("sc-id");
        }

        [Fact]
        public void LogIn_via_self_client_recovers_when_cached_token_rejected()
        {
            // Arrange -- cached access token rejected by the server; fresh exchange then succeeds.
            var storage = new MemoryStorage();
            Client.SaveSelfClientTokens(
                storage,
                new Model.SelfClientTokens
                {
                    ClientId = "sc-id",
                    AccessToken = "cached-but-rejected",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                }
            );
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-invalid-ticket-response"))
                .Post(GetFixture("self-client-token-success-response"))
                .Get(GetFixture("auth-info-response"));
            var creds = SelfClient("sc-id", "sc-secret", Region.Us);

            // Act
            using var session = Client.LogIn(creds, storage, flow);

            // Assert
            session.AccessToken.ShouldBe("1000.self_client_access.abc");
        }

        [Fact]
        public void LogIn_via_self_client_recovers_when_cached_token_rejected_with_invalid_oauth_token()
        {
            // Arrange -- server rejects the cached access token with the OAuth-specific error
            // code (INVALID_OAUTHTOKEN, not INVALID_TICKET). Fresh exchange then succeeds.
            var storage = new MemoryStorage();
            Client.SaveSelfClientTokens(
                storage,
                new Model.SelfClientTokens
                {
                    ClientId = "sc-id",
                    AccessToken = "cached-but-rejected",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                }
            );
            var flow = new RestFlow()
                .Get(GetFixture("auth-info-invalid-oauth-token-response"))
                .Post(GetFixture("self-client-token-success-response"))
                .Get(GetFixture("auth-info-response"));
            var creds = SelfClient("sc-id", "sc-secret", Region.Us);

            // Act
            using var session = Client.LogIn(creds, storage, flow);

            // Assert
            session.AccessToken.ShouldBe("1000.self_client_access.abc");
        }

        [Fact]
        public void LogIn_via_self_client_throws_when_fresh_token_also_rejected()
        {
            // Arrange -- server rejects both the cached and freshly exchanged tokens.
            var storage = new MemoryStorage();
            var flow = new RestFlow()
                .Post(GetFixture("self-client-token-success-response"))
                .Get(GetFixture("auth-info-invalid-ticket-response"))
                .Post(GetFixture("self-client-token-success-response"))
                .Get(GetFixture("auth-info-invalid-ticket-response"));
            var creds = SelfClient("sc-id", "sc-secret", Region.Us);

            // Act/Assert
            Should.Throw<InternalErrorException>(() => Client.LogIn(creds, storage, flow));
        }

        [Fact]
        public void Open_via_self_client_returns_accounts()
        {
            // Arrange -- cached access token skips the token exchange; GET_LOGIN + OPEN_VAULT follow.
            var storage = new MemoryStorage();
            Client.SaveSelfClientTokens(
                storage,
                new Model.SelfClientTokens
                {
                    ClientId = "sc-id",
                    AccessToken = "cached-token",
                    AccessTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeMilliseconds(),
                }
            );
            var flow = new RestFlow().Get(GetFixture("auth-info-response")).Get(GetFixture("vault-response"));
            var creds = SelfClient("sc-id", "sc-secret", Region.Us);

            // Act
            var vault = Client.Open(creds, new Settings { KeepSession = true }, storage, flow);

            // Assert
            vault.Accounts.Length.ShouldBe(2);
            vault.Accounts[0].Name.ShouldBe("facebook");
        }

        //
        // Helpers
        //

        private static SelfClientCredentials SelfClient(string clientId, string clientSecret, Region region) =>
            new()
            {
                ClientId = clientId,
                ClientSecret = clientSecret,
                Region = region,
                Passphrase = TestData.Passphrase,
            };

        private class RecordingOAuthUi : IUi
        {
            public string PresentedUrl { get; private set; }

            public void AuthorizeOAuth(string verificationUrl, CancellationToken libraryDone)
            {
                PresentedUrl = verificationUrl;
                libraryDone.WaitHandle.WaitOne();
            }

            public Passcode ProvideGoogleAuthPasscode() => Passcode.Cancel;
        }

        // Returns immediately without waiting on `libraryDone` -- simulates the user closing the
        // browser before approval, which the library interprets as a cancel.
        private class CancellingOAuthUi : IUi
        {
            public void AuthorizeOAuth(string verificationUrl, CancellationToken libraryDone) { }

            public Passcode ProvideGoogleAuthPasscode() => Passcode.Cancel;
        }

        // The cookies bag the auth-flow methods now expect on entry. The real LogIn populates
        // it from the login page; tests bypass that and seed the iamcsr cookie directly.
        private static Dictionary<string, string> MakeCsrCookies() => new() { [CsrCookieName] = CsrCookieValue };

        private static MemoryStorage GetStorage()
        {
            return new MemoryStorage(
                new Dictionary<string, string>
                {
                    ["remember-me-token-key"] = RememberMeCookieName,
                    ["remember-me-token-value"] = RememberMeCookieValue,
                }
            );
        }

        private static MemoryStorage GetEmptyStorage()
        {
            return new MemoryStorage();
        }

        private class CancellingUi : IUi
        {
            public Passcode ProvideGoogleAuthPasscode()
            {
                return Passcode.Cancel;
            }
        }

        private class OtpProvidingUi : IUi
        {
            public Passcode ProvideGoogleAuthPasscode()
            {
                return new Passcode("1337", true);
            }
        }

        private RestFlow MakeFullFlow()
        {
            return new RestFlow()
                .Get("", cookies: OAuthCookies)
                .Post(GetFixture("lookup-success-response"))
                .Post(GetFixture("login-success-response"), cookies: LoginCookies)
                .Get(GetFixture("auth-info-response"))
                .Get(GetFixture("vault-response"))
                .ExpectUrl($"https://vault.{DefaultDomain}/api/json/login?OPERATION_NAME=OPEN_VAULT&limit=-1")
                .Get(""); // Logout
        }

        //
        // Data
        //

        private const string Username = "dude@lebowski.com";
        private const string Password = "logjammin";

        private const string CsrCookieName = "iamcsr";
        private const string CsrCookieValue = "iamcsr-blah";

        private const string LoginCookieName = "login-cookie";
        private const string LoginCookieValue = "login-keks";

        private const string RememberMeCookieName = "remember-me-cookie-name";
        private const string RememberMeCookieValue = "remember-me-cookie-value";

        private const string DefaultDomain = "zoho.com";

        private static Client.UserInfo UserInfo => new("id", "digest", DefaultDomain);

        private static readonly Dictionary<string, string> OAuthCookies = new() { [CsrCookieName] = CsrCookieValue };
        private static readonly Dictionary<string, string> LoginCookies = new() { [LoginCookieName] = LoginCookieValue };
    }
}
