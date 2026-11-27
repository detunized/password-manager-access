// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.ProtonPass;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.ProtonPass;

public partial class ClientTest : TestBase
{
    [Fact]
    public async Task LogIn_explicitly_carries_API_cookies_between_authentication_and_vault_requests()
    {
        // Arrange
        var transport = new RestFlow()
            .Post(GetFixture("sessions"), cookies: new() { ["Session-Id"] = "initial-session", ["Tag"] = "initial-tag" })
            .ExpectUrl("/auth/v4/sessions")
            .Post(GetFixture("auth-info"), cookies: new() { ["Tag"] = "updated-tag" })
            .ExpectUrl("/auth/v4/info")
            .ExpectCookie("Session-Id", "initial-session")
            .ExpectCookie("Tag", "initial-tag")
            .Post(AuthResponse(["full", "pass"]), cookies: new() { ["Session-Id"] = "authenticated-session" })
            .ExpectUrl("/auth/v4")
            .ExpectCookie("Session-Id", "initial-session")
            .ExpectCookie("Tag", "updated-tag");
        Keys(transport, "access");
        transport
            .Get("""{"Code":1000,"Shares":[]}""")
            .ExpectUrl("/pass/v1/share")
            .ExpectCookie("Session-Id", "authenticated-session")
            .ExpectCookie("Tag", "updated-tag");

        // Act
        using var session = await Client.LogIn(
            "username",
            "password",
            ClientProfile.Android,
            new Ui(),
            new MemoryStorage(),
            transport,
            CancellationToken.None
        );
        var vaults = await Client.ListAllVaults(session, CancellationToken.None);

        // Assert
        vaults.ShouldBeEmpty();
    }

    [Fact]
    public async Task RequestAuthInfo_carries_cookies_returned_with_an_error_to_the_next_request()
    {
        // Arrange
        RestClient rest = new RestFlow { UseSystemJson = true }
            .Post("""{"Code":1001,"Error":"Temporary error"}""", HttpStatusCode.BadRequest, cookies: new() { ["Tag"] = "updated-tag" })
            .Post(GetFixture("auth-info"))
            .ExpectCookie("Tag", "updated-tag");

        // Act
        var failedRequest = () => Client.RequestAuthInfo("username", rest, CancellationToken.None);
        await failedRequest.ShouldThrowAsync<InternalErrorException>();
        var info = await Client.RequestAuthInfo("username", rest, CancellationToken.None);

        // Assert
        info.SrpSession.ShouldBe("b9383fa145662386c91b7c440c2a4720");
    }

    [Fact]
    public void DecryptAesGcm_decrypts_nonce_prefixed_data()
    {
        // Arrange
        var key = new byte[32];
        var nonce = new byte[12];
        var encrypted = nonce.Concat(Crypto.EncryptAes256Gcm("secret".ToBytes(), nonce, key, "itemkey".ToBytes())).ToArray();

        // Act
        var decrypted = Client.DecryptAesGcm(encrypted, key, "itemkey");

        // Assert
        decrypted.ShouldBe("secret".ToBytes());
    }

    [Fact]
    public void DecryptAesGcm_throws_on_corrupted_data()
    {
        // Arrange
        var key = new byte[32];
        var nonce = new byte[12];
        var encrypted = nonce.Concat(Crypto.EncryptAes256Gcm("secret".ToBytes(), nonce, key, "itemkey".ToBytes())).ToArray();
        encrypted[12]++;

        // Act
        var act = () => Client.DecryptAesGcm(encrypted, key, "itemkey");

        // Assert
        act.ShouldThrow<InternalErrorException>().Message.ShouldContain("Tag doesn't match");
    }

    [Fact]
    public void UpdateCookies_only_updates_known_API_cookies_and_preserves_missing_values()
    {
        // Arrange
        var rest = new RestClient(null);
        rest.AddOrUpdateCookie("Session-Id", "session");
        rest.AddOrUpdateCookie("Tag", "old-tag");
        var response = new RestResponse
        {
            Cookies = new() { ["Tag"] = "new-tag", ["Unrelated"] = "ignored" },
        };

        // Act
        Client.UpdateCookies(response, rest);
        Client.UpdateCookies(new RestResponse(), rest);

        // Assert
        rest.DefaultCookies.ShouldBeEquivalentTo(new Dictionary<string, string> { ["Session-Id"] = "session", ["Tag"] = "new-tag" });
    }

    [Fact]
    public void UpdateCookies_removes_an_explicitly_empty_API_cookie()
    {
        // Arrange
        var rest = new RestClient(null);
        rest.AddOrUpdateCookie("Tag", "old-tag");
        var response = new RestResponse { Cookies = new() { ["Tag"] = "" } };

        // Act
        Client.UpdateCookies(response, rest);

        // Assert
        rest.DefaultCookies.ShouldBeEmpty();
    }

    [Fact]
    public async Task LogIn_sends_current_Android_client_headers_in_Android_order()
    {
        // Arrange
        var headers = new List<(string Name, string Value)>();
        using var transport = new RestTransport(
            (request, _) =>
            {
                headers.AddRange(request.Headers.NonValidated.Select(x => (x.Key, x.Value.ToString())));
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.UnprocessableEntity)
                    {
                        Content = new StringContent("""{"Code":2028,"Error":"Login temporarily restricted"}"""),
                    }
                );
            }
        );

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, null!, new NullStorage(), transport, CancellationToken.None);

        // Assert
        await act.ShouldThrowAsync<InternalErrorException>();
        headers.ShouldBe(
            [
                ("X-Pm-Appversion", "android-pass@1.40.3"),
                ("X-Pm-Locale", "en"),
                ("User-Agent", "ProtonPass/1.40.3 (Android 16; google Pixel 9)"),
                ("Accept", "application/vnd.protonmail.v1+json"),
            ]
        );
    }

    [Fact]
    public async Task LogIn_sends_CLI_client_headers_in_muon_order()
    {
        // Arrange
        var headers = new List<(string Name, string Value)>();
        using var transport = new RestTransport(
            (request, _) =>
            {
                headers.AddRange(request.Headers.NonValidated.Select(x => (x.Key, x.Value.ToString())));
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.UnprocessableEntity)
                    {
                        Content = new StringContent("""{"Code":2028,"Error":"Login temporarily restricted"}"""),
                    }
                );
            }
        );

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Cli, null!, new NullStorage(), transport, CancellationToken.None);

        // Assert
        await act.ShouldThrowAsync<InternalErrorException>();
        headers.ShouldBe(
            [
                ("X-Pm-Appversion", "cli-pass@2.4.1"),
                ("X-Pm-Sdk-Versions", "muon@3.0.0"),
                ("User-Agent", ClientProfile.MakeCliUserAgent()),
                ("Accept-Language", "en-US,en;q=0.9"),
                ("Priority", "u=4"),
                ("X-Pm-Origin-Sdk", "pass-cli@2.4.1"),
            ]
        );
    }

    [Fact]
    public void MakeCliUserAgent_describes_the_host_OS_like_the_CLI()
    {
        // Act
        var userAgent = ClientProfile.MakeCliUserAgent();

        // Assert
        userAgent.ShouldMatch(@"^ProtonCli-pass/2\.4\.1 \((Windows \d+|Mac OS X \d+\.\d+\.\d+|Linux|Unknown)\)$");
    }

    [Fact]
    public async Task LogIn_in_CLI_mode_sends_no_challenge_and_saves_the_mode()
    {
        // Arrange
        var storage = new MemoryStorage();
        var transport = new RestFlow()
            .Post(GetFixture("sessions"))
            .ExpectUrl("/auth/v4/sessions")
            .ExpectContent(content => content.ShouldBe("{}"))
            .Post(GetFixture("auth-info"))
            .ExpectUrl("/auth/v4/info")
            .Post(AuthResponse(["full", "pass"]))
            .ExpectUrl("/auth/v4")
            .ExpectContent(content => JsonNode.Parse(content)!.AsObject().ContainsKey("Payload").ShouldBeFalse());
        Keys(transport, "access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Cli, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        SavedSession(storage).Mode.ShouldBe(LoginMode.Cli);
    }

    [Fact]
    public async Task LogIn_resumes_a_session_saved_by_the_same_mode()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"], mode: LoginMode.Cli);
        var transport = Keys(new RestFlow(), "access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Cli, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        SavedSession(storage).AccessToken.ShouldBe("access");
    }

    [Fact]
    public async Task LogIn_saves_the_access_token_expiration_time()
    {
        // Arrange
        var storage = new MemoryStorage();
        var transport = Keys(FullLogin(new RestFlow(), ["full", "pass"]), "access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        SavedSession(storage).ExpiresAt.ShouldBeInRange(Os.UnixSeconds() + ExpiresIn - 60, Os.UnixSeconds() + ExpiresIn);
    }

    [Fact]
    public async Task LogIn_refreshes_a_saved_session_that_is_about_to_expire()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"], expiresAt: Os.UnixSeconds() + 60);
        var transport = Keys(Refresh(new RestFlow(), ["full", "pass"]), "new-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        SavedSession(storage).AccessToken.ShouldBe("new-access");
        SavedSession(storage).ExpiresAt.ShouldBeInRange(Os.UnixSeconds() + ExpiresIn - 60, Os.UnixSeconds() + ExpiresIn);
    }

    [Fact]
    public async Task ListAllVaults_refreshes_the_token_that_is_about_to_expire()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var transport = Keys(new RestFlow(), "access");
        Refresh(transport, ["full", "pass"]);
        transport.Get(NoShares).ExpectUrl("/pass/v1/share").ExpectHeader("Authorization", "Bearer new-access");
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);
        session.AuthSession = session.AuthSession with { ExpiresAt = Os.UnixSeconds() + 60 };

        // Act
        var vaults = await Client.ListAllVaults(session, CancellationToken.None);

        // Assert
        vaults.ShouldBeEmpty();
        SavedSession(storage).AccessToken.ShouldBe("new-access");
        SavedSession(storage).RefreshToken.ShouldBe("new-refresh");
        SavedSession(storage).ExpiresAt.ShouldBeInRange(Os.UnixSeconds() + ExpiresIn - 60, Os.UnixSeconds() + ExpiresIn);
    }

    [Fact]
    public async Task ListAllVaults_refreshes_the_token_and_retries_when_the_server_rejects_it()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var transport = Keys(new RestFlow(), "access").Get(InvalidAccessToken, HttpStatusCode.Unauthorized).ExpectUrl("/pass/v1/share");
        Refresh(transport, ["full", "pass"]);
        transport.Get(NoShares).ExpectUrl("/pass/v1/share").ExpectHeader("Authorization", "Bearer new-access");
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Act
        var vaults = await Client.ListAllVaults(session, CancellationToken.None);

        // Assert
        vaults.ShouldBeEmpty();
        session.AuthSession.AccessToken.ShouldBe("new-access");
        SavedSession(storage).AccessToken.ShouldBe("new-access");
    }

    [Fact]
    public async Task ListAllVaults_erases_the_saved_session_when_the_refresh_token_expires()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var transport = Keys(new RestFlow(), "access")
            .Get(InvalidAccessToken, HttpStatusCode.Unauthorized)
            .ExpectUrl("/pass/v1/share")
            .Post(InvalidRefreshToken, HttpStatusCode.BadRequest)
            .ExpectUrl("/auth/v4/refresh");
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Act
        var act = () => Client.ListAllVaults(session, CancellationToken.None);

        // Assert
        await act.ShouldThrowAsync<BadCredentialsException>();
        storage.Values.ShouldBeEmpty();
        transport.RequestCount.ShouldBe(4);
        transport.Delays.ShouldBeEmpty();
    }

    [Fact]
    public async Task GetItem_refreshes_the_token_and_retries_when_the_server_rejects_it()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var transport = Keys(new RestFlow(), "access").Get(InvalidAccessToken, HttpStatusCode.Unauthorized).ExpectUrl("/pass/v1/share/vault-id");
        Refresh(transport, ["full", "pass"]);
        transport.Get(InvalidId, HttpStatusCode.BadRequest).ExpectUrl("/pass/v1/share/vault-id").ExpectHeader("Authorization", "Bearer new-access");
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Act
        var item = await Client.GetItem("vault-id", "item-id", session, CancellationToken.None);

        // Assert
        item.AsT2.ShouldBe(NoVault.NotFound);
        SavedSession(storage).AccessToken.ShouldBe("new-access");
    }

    [Fact]
    public async Task GetBasicSessionAndUpdate_drops_stale_authentication_before_requesting_a_session()
    {
        // Arrange
        using var transport = new RestTransport(
            (request, _) =>
            {
                request.Headers.Contains("Authorization").ShouldBeFalse();
                request.Headers.Contains("X-Pm-Uid").ShouldBeFalse();
                request.Headers.Contains("X-Pm-Human-Verification-Token").ShouldBeFalse();
                request.Headers.Contains("X-Pm-Human-Verification-Token-Type").ShouldBeFalse();
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(GetFixture("sessions")) });
            }
        );
        var rest = new RestClient(transport, Client.BaseUrl, useSystemJson: true);
        Client.SetAuthHeaders("expired-id", "expired-token", rest);
        rest.AddOrUpdateHeader("X-Pm-Human-Verification-Token", "previous-verification");
        rest.AddOrUpdateHeader("X-Pm-Human-Verification-Token-Type", "captcha");

        // Act
        await Client.GetBasicSessionAndUpdate(ClientProfile.Android, new NullStorage(), rest, CancellationToken.None);

        // Assert
        rest.DefaultHeaders["Authorization"].ShouldBe("Bearer gx6unefgftd3dem4uaf2ajimi4l4cgjq");
        rest.DefaultHeaders["X-Pm-Uid"].ShouldBe("mbv6z4cpi4mseqh2wbljnrynlbr7lcqm");
    }

    [Fact]
    public async Task RequestNewAuthSession_makes_POST_request_and_returns_a_session()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }
            .Post(GetFixture("sessions"))
            .ExpectUrl("/auth/v4/sessions")
            .ExpectContent(content =>
            {
                var frame = JsonNode.Parse(content)!["Payload"]!["pass-android-v4-challenge-0"]!.AsObject();
                frame["v"]!.GetValue<string>().ShouldBe("2.0.7");
                frame.ContainsKey("type").ShouldBeFalse();
                frame.ContainsKey("keydownUsername").ShouldBeFalse();
            });

        // Act
        var session = await Client.RequestNewAuthSession(ClientProfile.Android, rest, CancellationToken.None);

        // Assert
        session.Code.ShouldBe(1000);
        session.TokenType.ShouldBe("Bearer");
        session.AccessToken.ShouldBe("gx6unefgftd3dem4uaf2ajimi4l4cgjq");
        session.Id.ShouldBe("mbv6z4cpi4mseqh2wbljnrynlbr7lcqm");
    }

    [Fact]
    public async Task SubmitSrpProof_sends_a_device_frame_without_username_interaction_history()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }
            .Post(AuthResponse(["full", "pass"]))
            .ExpectUrl("/auth/v4")
            .ExpectContent(content =>
            {
                var body = JsonNode.Parse(content)!;
                body["Username"]!.GetValue<string>().ShouldBe("username");
                body["ClientEphemeral"]!.GetValue<string>().ShouldBe("AQ==");
                body["ClientProof"]!.GetValue<string>().ShouldBe("Ag==");
                body["SRPSession"]!.GetValue<string>().ShouldBe("srp-session");
                var frame = body["Payload"]!["pass-android-v4-challenge-0"]!.AsObject();
                frame["type"]!.GetValue<string>().ShouldBe("me.proton.core.challenge.data.frame.ChallengeFrame.Device");
                frame["deviceName"]!.GetValue<long>().ShouldBe(75831501258);
                frame.ContainsKey("frame").ShouldBeFalse();
                frame.ContainsKey("keydownUsername").ShouldBeFalse();
            });

        // Act
        var auth = await Client.SubmitSrpProof(
            "username",
            "srp-session",
            new Srp.Proofs([1], [2], [3]),
            ClientProfile.Android,
            rest,
            CancellationToken.None
        );

        // Assert
        auth.Scopes.ShouldBe(["full", "pass"]);
    }

    [Fact]
    public async Task RequestNewAuthSession_fails_on_error()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Post("""{"Code": 1001, "Error": "Invalid credentials"}""", HttpStatusCode.BadRequest);

        // Act later
        var act = () => Client.RequestNewAuthSession(ClientProfile.Android, rest, CancellationToken.None);

        // Act/Assert
        var ex = await act.ShouldThrowAsync<InternalErrorException>();
        ex.Message.ShouldMatch("Request to '.*' failed with HTTP status BadRequest and error 1001: 'Invalid credentials'");
    }

    [Fact]
    public async Task RequestAuthInfo_makes_POST_request_and_returns_auth_info()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }
            .Post(GetFixture("auth-info"))
            .ExpectUrl("/auth/v4/info")
            .ExpectContent("""{"Username":"username","Intent":"Proton"}""");

        // Act
        var authInfo = await Client.RequestAuthInfo("username", rest, CancellationToken.None);

        // Assert
        authInfo.Code.ShouldBe(1000);
        authInfo.Modulus.ShouldStartWith("-----BEGIN PGP SIGNED MESSAGE-----");
        authInfo.ServerEphemeral.ShouldStartWith("VEzZpI2z");
        authInfo.Version.ShouldBe(4);
        authInfo.Salt.ShouldBe("sNvZT3Qzr/0y5w==");
        authInfo.SrpSession.ShouldBe("b9383fa145662386c91b7c440c2a4720");
    }

    [Fact]
    public async Task RequestExtraAuthInfo_makes_GET_request_and_returns_SRP_data()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("extra-auth-info"))
            .ExpectUrl("/pass/v1/user/srp/info?Username=username&Intent=Proton");

        // Act
        var srpData = await Client.RequestExtraAuthInfo("username", rest, CancellationToken.None);

        // Assert
        srpData.Modulus.ShouldStartWith("-----BEGIN PGP SIGNED MESSAGE-----");
        srpData.ServerEphemeral.ShouldStartWith("cpOjTyrS");
        srpData.Version.ShouldBe(4);
        srpData.Salt.ShouldBe("Rbr+rLgHibg/aA==");
        srpData.SessionId.ShouldBe("0621fe3601bdf366283bf99837e891d2");
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task LogIn_checks_scopes_for_fresh_and_stored_sessions(bool cached, bool hasPassScope)
    {
        // Arrange
        string[] scopes = hasPassScope ? ["full", "pass"] : ["full"];
        var storage = cached ? StoredSession(scopes) : new MemoryStorage();
        var ui = new Ui();
        var transport = cached ? new RestFlow() : FullLogin(new RestFlow(), scopes);
        Keys(transport, "access");
        var expectedToken = "access";
        if (!hasPassScope)
        {
            ExtraPassword(transport);
            Refresh(transport, ["full", "pass"]);
            Keys(transport, "new-access");
            expectedToken = "new-access";
        }

        transport.Get("""{"Code":1000,"Shares":[]}""").ExpectUrl("/pass/v1/share").ExpectHeader("Authorization", $"Bearer {expectedToken}");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);
        var vaults = await Client.ListAllVaults(session, CancellationToken.None);
        var saved = await Client.LoadSession(LoginMode.Android, storage, CancellationToken.None);
        using var resumed = await Client.LogIn(
            "username",
            "password",
            ClientProfile.Android,
            ui,
            storage,
            Keys(new RestFlow(), expectedToken),
            CancellationToken.None
        );

        // Assert
        vaults.ShouldBeEmpty();
        ui.ExtraPasswordAttempts.ShouldBe(hasPassScope ? [] : [0]);
        saved.ShouldNotBeNull();
        saved.AccessToken.ShouldBe(expectedToken);
        saved.RefreshToken.ShouldBe(hasPassScope ? "refresh" : "new-refresh");
        saved.Scopes.ShouldBe(["full", "pass"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_rejects_two_password_mode_before_2fa_or_key_loading(bool requiresTotp)
    {
        // Arrange
        var auth = JsonNode.Parse(AuthResponse(requiresTotp ? ["twofactor"] : ["full", "pass"], mfa: requiresTotp ? 1 : 0))!.AsObject();
        auth["PasswordMode"] = 2;
        var storage = new MemoryStorage();
        var ui = new Ui();
        var transport = new RestFlow().Post(GetFixture("sessions")).Post(GetFixture("auth-info")).Post(auth.ToJsonString());

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<UnsupportedFeatureException>();
        error.Message.ShouldContain("two-password mode");
        ui.TotpAttempts.ShouldBeEmpty();
        storage.Values.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_uses_scopes_returned_by_2fa(bool hasPassScope)
    {
        // Arrange
        string[] scopes = hasPassScope ? ["full", "pass"] : ["full"];
        var storage = new MemoryStorage();
        var ui = new Ui();
        var transport = FullLogin(new RestFlow(), ["twofactor"], mfa: 1)
            .Post(JsonSerializer.Serialize(new { Code = 1000, Scopes = scopes }, JsonOptions.Default))
            .ExpectUrl("/auth/v4/2fa")
            .ExpectContent("\"TwoFactorCode\":\"123456\"");
        Keys(transport, "access");
        if (!hasPassScope)
        {
            ExtraPassword(transport);
            Refresh(transport, ["full", "pass"]);
            Keys(transport, "new-access");
        }

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);
        var saved = await Client.LoadSession(LoginMode.Android, storage, CancellationToken.None);

        // Assert
        ui.TotpAttempts.ShouldBe([0]);
        ui.ExtraPasswordAttempts.ShouldBe(hasPassScope ? [] : [0]);
        saved.ShouldNotBeNull();
        saved.Scopes.ShouldBe(["full", "pass"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_rejects_null_scopes_in_authentication_response(bool duringTotp)
    {
        // Arrange
        var auth = JsonNode.Parse(AuthResponse(duringTotp ? ["twofactor"] : ["full", "pass"], mfa: duringTotp ? 1 : 0))!.AsObject();
        if (!duringTotp)
            auth["Scopes"] = null;

        var transport = new RestFlow().Post(GetFixture("sessions")).Post(GetFixture("auth-info")).Post(auth.ToJsonString());
        if (duringTotp)
            transport.Post("""{"Code":1000,"Scopes":null}""").ExpectUrl("/auth/v4/2fa");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, new Ui(), new MemoryStorage(), transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain(
            duringTotp ? "TOTP verification response did not include scopes" : "Account login response did not include scopes"
        );
    }

    [Fact]
    public async Task LogIn_accepts_missing_scopes_in_basic_session()
    {
        // Arrange
        var storage = new MemoryStorage();
        var transport = Login(new RestFlow().Post(AuthResponse([], includeScopes: false)).ExpectUrl("/auth/v4/sessions"), ["twofactor"], mfa: 1)
            .Post("""{"Code":1000,"Scopes":["full","pass"]}""")
            .ExpectUrl("/auth/v4/2fa");
        Keys(transport, "access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);
        var saved = await Client.LoadSession(LoginMode.Android, storage, CancellationToken.None);

        // Assert
        saved.ShouldNotBeNull();
        saved.Scopes.ShouldBe(["full", "pass"]);
    }

    [Fact]
    public async Task LogIn_reports_missing_scopes_after_refresh()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var transport = new RestFlow()
            .Get(ExpiredToken, HttpStatusCode.Unauthorized)
            .ExpectUrl("/core/v4/keys/salts")
            .Post(AuthResponse(["full", "pass"], includeScopes: false))
            .ExpectUrl("/auth/v4/refresh");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("Auth refresh response did not include scopes");
    }

    [Fact]
    public async Task LogIn_uses_rotated_tokens_when_refresh_requires_extra_password()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var ui = new Ui();
        var transport = new RestFlow().Get(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/core/v4/keys/salts");
        Refresh(transport, ["full"]);
        Keys(transport, "new-access");
        ExtraPassword(transport).ExpectHeader("Authorization", "Bearer new-access");
        transport
            .Post(AuthResponse(["full", "pass"], "final-"))
            .ExpectUrl("/auth/v4/refresh")
            .ExpectContent("\"UID\":\"new-session\"", "\"RefreshToken\":\"new-refresh\"")
            .ExpectHeader("Authorization", "Bearer new-access");
        Keys(transport, "final-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);
        var saved = await Client.LoadSession(LoginMode.Android, storage, CancellationToken.None);

        // Assert
        ui.ExtraPasswordAttempts.ShouldBe([0]);
        saved.ShouldNotBeNull();
        saved.Id.ShouldBe("final-session");
        saved.AccessToken.ShouldBe("final-access");
        saved.RefreshToken.ShouldBe("final-refresh");
        saved.Scopes.ShouldBe(["full", "pass"]);
    }

    [Fact]
    public async Task LogIn_uses_current_tokens_after_reauthentication()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"], "old-");
        var ui = new Ui();
        var transport = new RestFlow().Get(ExpiredToken, HttpStatusCode.Unauthorized);
        transport.Post(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/auth/v4/refresh").ExpectContent("\"RefreshToken\":\"old-refresh\"");
        FullLogin(transport, ["full"]);

        Keys(transport, "access");
        ExtraPassword(transport);
        Refresh(transport, ["full", "pass"]);
        Keys(transport, "new-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        ui.ExtraPasswordAttempts.ShouldBe([0]);
    }

    [Fact]
    public async Task LogIn_unlocks_a_saved_session_without_password_login()
    {
        // Arrange
        var storage = StoredSession(["full", "locked", "pass"], "old-");
        var transport = new RestFlow().Get(LockedSession, HttpStatusCode.Forbidden).ExpectUrl("/core/v4/keys/salts");
        AccountUnlock(transport, "old-access");
        Keys(transport, "old-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        SavedSession(storage).Id.ShouldBe("old-session");
        SavedSession(storage).AccessToken.ShouldBe("old-access");
        SavedSession(storage).RefreshToken.ShouldBe("old-refresh");
    }

    [Fact]
    public async Task LogIn_rejects_an_invalid_account_unlock_proof()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var transport = new RestFlow()
            .Get(LockedSession, HttpStatusCode.Forbidden)
            .Post(GetFixture("auth-info"))
            .ExpectUrl("/auth/v4/info")
            .Put("""{"Code":1000,"ServerProof":"AA=="}""")
            .ExpectUrl("/core/v4/users/unlock");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("Unexpected server proof");
        SavedSession(storage).AccessToken.ShouldBe("access");
    }

    [Fact]
    public async Task LogIn_refreshes_if_the_token_expires_before_account_unlock()
    {
        // Arrange
        var storage = StoredSession(["full", "locked", "pass"]);
        var transport = new RestFlow()
            .Get(LockedSession, HttpStatusCode.Forbidden)
            .Post(ExpiredToken, HttpStatusCode.Unauthorized)
            .ExpectUrl("/auth/v4/info");
        Refresh(transport, ["full", "pass"]);
        transport.Get(LockedSession, HttpStatusCode.Forbidden).ExpectUrl("/core/v4/keys/salts");
        AccountUnlock(transport, "new-access");
        Keys(transport, "new-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        SavedSession(storage).AccessToken.ShouldBe("new-access");
        SavedSession(storage).RefreshToken.ShouldBe("new-refresh");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_handles_missing_pass_scope_errors(bool duringRefresh)
    {
        // Arrange
        const string missingPass = """{"Code":9108,"Error":"Missing pass scope","Details":{"MissingScopes":["pass"]}}""";
        var storage = StoredSession(["full", "pass"]);
        var ui = new Ui();
        var transport = new RestFlow();
        if (duringRefresh)
            transport
                .Get(ExpiredToken, HttpStatusCode.Unauthorized)
                .ExpectUrl("/core/v4/keys/salts")
                .Post(missingPass, HttpStatusCode.Forbidden)
                .ExpectUrl("/auth/v4/refresh");
        else
            transport.Get(missingPass, HttpStatusCode.Forbidden).ExpectUrl("/core/v4/keys/salts");
        ExtraPassword(transport);
        Refresh(transport, ["full", "pass"]);
        Keys(transport, "new-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        ui.ExtraPasswordAttempts.ShouldBe([0]);
    }

    [Fact]
    public async Task LogIn_fails_if_refresh_still_lacks_pass_scope()
    {
        // Arrange
        var storage = StoredSession(["full"]);
        var ui = new Ui();
        var transport = Keys(new RestFlow(), "access");
        ExtraPassword(transport);
        Refresh(transport, ["full"]);
        Keys(transport, "new-access");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("pass scope is still missing after the extra password");
        ui.ExtraPasswordAttempts.ShouldBe([0]);
    }

    [Fact]
    public async Task LogIn_reauthenticates_when_refresh_expires_after_extra_password()
    {
        // Arrange
        var storage = StoredSession(["full"], "old-");
        var ui = new Ui();
        var transport = Keys(new RestFlow(), "old-access");
        ExtraPassword(transport).Post(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/auth/v4/refresh");
        FullLogin(transport, ["full"], prefix: "fresh-");
        Keys(transport, "fresh-access");
        ExtraPassword(transport).ExpectHeader("Authorization", "Bearer fresh-access");
        Refresh(transport, ["full", "pass"], "fresh-", "final-");
        Keys(transport, "final-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        ui.ExtraPasswordAttempts.ShouldBe([0, 0]);
        SavedSession(storage).AccessToken.ShouldBe("final-access");
        SavedSession(storage).RefreshToken.ShouldBe("final-refresh");
        SavedSession(storage).Scopes.ShouldBe(["full", "pass"]);
    }

    [Fact]
    public async Task LogIn_honors_extra_password_cancellation()
    {
        // Arrange
        var storage = StoredSession(["full"]);
        var ui = new Ui { ExtraPassword = IAsyncUi.PasscodeResult.Cancel };
        var transport = Keys(new RestFlow(), "access");
        transport.Get(GetFixture("extra-auth-info")).ExpectUrl("/pass/v1/user/srp/info");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        await act.ShouldThrowAsync<CanceledMultiFactorException>();
        ui.ExtraPasswordAttempts.ShouldBe([0]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"mode":"Android","id":"session","accessToken":"access","refreshToken":"refresh"}""")]
    [InlineData("""{"mode":"Android","id":"","accessToken":"access","refreshToken":"refresh","scopes":["full","pass"]}""")]
    [InlineData("""{"mode":"Android","id":"session","accessToken":null,"refreshToken":"refresh","scopes":["full","pass"]}""")]
    [InlineData("""{"mode":"Android","id":"session","accessToken":"access","refreshToken":"refresh","scopes":null}""")]
    [InlineData("""{"mode":"Android","id":"session","accessToken":"access","refreshToken":"refresh","scopes":[]}""")]
    [InlineData("""{"mode":"Desktop","id":"session","accessToken":"access","refreshToken":"refresh","scopes":["full","pass"]}""")]
    [InlineData("""{"mode":"Cli","id":"session","accessToken":"access","refreshToken":"refresh","scopes":["full","pass"]}""")]
    public async Task LogIn_starts_over_when_the_saved_session_is_unusable(string? stored)
    {
        // Arrange
        var storage = new MemoryStorage();
        if (stored != null)
            storage.Values[Client.SessionStorageKey] = stored;
        var transport = FullLogin(new RestFlow(), ["full", "pass"], prefix: "new-");
        Keys(transport, "new-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        var saved = SavedSession(storage);
        saved.Mode.ShouldBe(LoginMode.Android);
        saved.AccessToken.ShouldBe("new-access");
        saved.Scopes.ShouldBe(["full", "pass"]);
    }

    [Fact]
    public async Task StoreSession_saves_one_JSON_object_that_LoadSession_reads_back()
    {
        // Arrange
        var storage = new MemoryStorage();
        var session = new Model.AuthSession
        {
            Mode = LoginMode.Cli,
            Id = "session",
            AccessToken = "access",
            RefreshToken = "refresh",
            ExpiresAt = 1790683200,
            Scopes = ["full", "pass"],
        };

        // Act
        await Client.StoreSession(session, storage, CancellationToken.None);
        var loaded = await Client.LoadSession(LoginMode.Cli, storage, CancellationToken.None);

        // Assert
        storage.Values.Keys.ShouldBe([Client.SessionStorageKey]);
        storage
            .Values[Client.SessionStorageKey]
            .ShouldBe(
                """{"mode":"Cli","id":"session","accessToken":"access","refreshToken":"refresh","expiresAt":1790683200,"scopes":["full","pass"]}"""
            );
        loaded.ShouldBeEquivalentTo(session);
    }

    [Fact]
    public async Task StoreSession_erases_the_saved_session()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);

        // Act
        await Client.StoreSession(null, storage, CancellationToken.None);

        // Assert
        storage.Values.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_recovers_when_token_expires_during_pass_unlock(bool refreshGrantsPass)
    {
        // Arrange
        var storage = StoredSession(["full"]);
        var ui = new Ui();
        var transport = Keys(new RestFlow(), "access").Get(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/pass/v1/user/srp/info");
        Refresh(transport, refreshGrantsPass ? ["full", "pass"] : ["full"]);
        Keys(transport, "new-access");
        if (!refreshGrantsPass)
        {
            ExtraPassword(transport).ExpectHeader("Authorization", "Bearer new-access");
            Refresh(transport, ["full", "pass"], "new-", "final-");
            Keys(transport, "final-access");
        }

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        ui.ExtraPasswordAttempts.ShouldBe(refreshGrantsPass ? [] : [0]);
        SavedSession(storage).AccessToken.ShouldBe(refreshGrantsPass ? "new-access" : "final-access");
        SavedSession(storage).Scopes.ShouldBe(["full", "pass"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_unlocks_the_existing_session_during_recovery(bool duringRefresh)
    {
        // Arrange
        var storage = StoredSession(duringRefresh ? ["full", "pass"] : ["full"]);
        var ui = new Ui();
        var transport = new RestFlow();
        if (duringRefresh)
            transport
                .Get(ExpiredToken, HttpStatusCode.Unauthorized)
                .ExpectUrl("/core/v4/keys/salts")
                .Post(LockedSession, HttpStatusCode.Forbidden)
                .ExpectUrl("/auth/v4/refresh");
        else
            Keys(transport, "access").Get(LockedSession, HttpStatusCode.Forbidden).ExpectUrl("/pass/v1/user/srp/info");

        AccountUnlock(transport, "access");
        if (duringRefresh)
            Refresh(transport, ["full", "pass"]);
        else
        {
            ExtraPassword(transport);
            Refresh(transport, ["full", "pass"]);
        }
        Keys(transport, "new-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        ui.ExtraPasswordAttempts.ShouldBe(duringRefresh ? [] : [0]);
        SavedSession(storage).Id.ShouldBe("new-session");
        SavedSession(storage).AccessToken.ShouldBe("new-access");
        SavedSession(storage).RefreshToken.ShouldBe("new-refresh");
    }

    [Fact]
    public async Task LogIn_can_start_over_if_token_expires_after_successful_pass_refresh()
    {
        // Arrange
        var storage = StoredSession(["full"]);
        var ui = new Ui();
        var transport = Keys(new RestFlow(), "access");
        ExtraPassword(transport);
        Refresh(transport, ["full", "pass"])
            .Get(ExpiredToken, HttpStatusCode.Unauthorized)
            .ExpectUrl("/core/v4/keys/salts")
            .Post(ExpiredToken, HttpStatusCode.Unauthorized)
            .ExpectUrl("/auth/v4/refresh")
            .ExpectContent("\"RefreshToken\":\"new-refresh\"");
        FullLogin(transport, ["full"], prefix: "fresh-");
        Keys(transport, "fresh-access");
        ExtraPassword(transport).ExpectHeader("Authorization", "Bearer fresh-access");
        Refresh(transport, ["full", "pass"], "fresh-", "final-");
        Keys(transport, "final-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        ui.ExtraPasswordAttempts.ShouldBe([0, 0]);
        SavedSession(storage).AccessToken.ShouldBe("final-access");
        SavedSession(storage).Scopes.ShouldBe(["full", "pass"]);
    }

    [Fact]
    public async Task LogIn_can_unlock_a_new_session_after_refresh_token_expires()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"], "old-");
        var transport = new RestFlow().Get(LockedSession, HttpStatusCode.Forbidden).ExpectUrl("/core/v4/keys/salts");
        AccountUnlock(transport, "old-access");
        transport.Get(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/core/v4/keys/salts");
        transport.Post(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/auth/v4/refresh");
        FullLogin(transport, ["full", "pass"], prefix: "fresh-");
        transport.Get(LockedSession, HttpStatusCode.Forbidden).ExpectHeader("Authorization", "Bearer fresh-access");
        AccountUnlock(transport, "fresh-access");
        Keys(transport, "fresh-access");

        // Act
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        SavedSession(storage).AccessToken.ShouldBe("fresh-access");
        SavedSession(storage).RefreshToken.ShouldBe("fresh-refresh");
    }

    [Fact]
    public async Task LogIn_stops_after_two_full_login_attempts()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"], "old-");
        var transport = new RestFlow().Get(ExpiredToken, HttpStatusCode.Unauthorized);
        transport.Post(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/auth/v4/refresh");
        FullLogin(transport, ["full", "pass"], prefix: "first-");
        transport.Get(ExpiredToken, HttpStatusCode.Unauthorized).ExpectHeader("Authorization", "Bearer first-access");
        transport.Post(ExpiredToken, HttpStatusCode.Unauthorized).ExpectContent("\"RefreshToken\":\"first-refresh\"");
        FullLogin(transport, ["full", "pass"], prefix: "second-");
        transport.Get(ExpiredToken, HttpStatusCode.Unauthorized).ExpectHeader("Authorization", "Bearer second-access");
        transport.Post(ExpiredToken, HttpStatusCode.Unauthorized).ExpectContent("\"RefreshToken\":\"second-refresh\"");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("new session expired again");
        storage.Values.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_stops_if_refreshed_token_expires_again(bool duringUnlock)
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var ui = new Ui();
        var transport = new RestFlow().Get(ExpiredToken, HttpStatusCode.Unauthorized);
        Refresh(transport, duringUnlock ? ["full"] : ["full", "pass"]);
        if (duringUnlock)
            Keys(transport, "new-access");
        transport.Get(ExpiredToken, HttpStatusCode.Unauthorized);

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("access token expired again");
        ui.ExtraPasswordAttempts.ShouldBeEmpty();
    }

    [Fact]
    public async Task LogIn_stops_if_session_is_still_locked_after_account_unlock()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var ui = new Ui();
        var transport = new RestFlow().Get(LockedSession, HttpStatusCode.Forbidden);
        AccountUnlock(transport, "access").Get(LockedSession, HttpStatusCode.Forbidden);

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("locked scope is still missing after account unlock");
        ui.ExtraPasswordAttempts.ShouldBeEmpty();
    }

    [Fact]
    public async Task LogIn_stops_if_server_still_reports_missing_pass_scope_after_unlock()
    {
        // Arrange
        const string missingPass = """{"Code":9108,"Error":"Missing pass scope","Details":{"MissingScopes":["pass"]}}""";
        var storage = StoredSession(["full", "pass"]);
        var ui = new Ui();
        var transport = new RestFlow().Get(missingPass, HttpStatusCode.Forbidden);
        ExtraPassword(transport);
        Refresh(transport, ["full", "pass"]).Get(missingPass, HttpStatusCode.Forbidden);

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("pass scope is still missing after the extra password");
        ui.ExtraPasswordAttempts.ShouldBe([0]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LogIn_keeps_extra_password_attempts_bounded(bool succeeds)
    {
        // Arrange
        var storage = StoredSession(["full"]);
        var ui = new Ui();
        var transport = Keys(new RestFlow(), "access");
        for (var attempt = 0; attempt < 3; attempt++)
        {
            transport.Get(GetFixture("extra-auth-info")).ExpectUrl("/pass/v1/user/srp/info");
            if (succeeds && attempt == 2)
                transport.Post("""{"Code":1000}""");
            else
                transport.Post("""{"Code":2011,"Error":"Incorrect extra password"}""", HttpStatusCode.BadRequest);
            transport.ExpectUrl("/pass/v1/user/srp/auth");
        }

        if (succeeds)
        {
            Refresh(transport, ["full", "pass"]);
            Keys(transport, "new-access");
        }

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        if (succeeds)
        {
            using var session = await act();
            SavedSession(storage).Scopes.ShouldBe(["full", "pass"]);
        }
        else
        {
            await act.ShouldThrowAsync<BadMultiFactorException>();
        }

        ui.ExtraPasswordAttempts.ShouldBe([0, 1, 2]);
    }

    [Fact]
    public async Task LogIn_does_not_refresh_basic_credentials_when_2fa_fails()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"], "old-");
        var ui = new Ui();
        var transport = new RestFlow().Get(ExpiredToken, HttpStatusCode.Unauthorized);
        transport.Post(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/auth/v4/refresh");
        FullLogin(transport, ["twofactor"], mfa: 1)
            .Post(ExpiredToken, HttpStatusCode.Unauthorized)
            .ExpectUrl("/auth/v4/2fa")
            .ExpectHeader("Authorization", "Bearer access");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("access token expired during Authenticate");
        error.InnerException.ShouldBeOfType<Client.TokenExpiredException>();
        ui.TotpAttempts.ShouldBe([0]);
        storage.Values.ShouldBeEmpty();
    }

    [Fact]
    public async Task LogIn_reports_a_locked_scope_error_during_account_unlock()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var transport = new RestFlow()
            .Get(LockedSession, HttpStatusCode.Forbidden)
            .Post(LockedSession, HttpStatusCode.Forbidden)
            .ExpectUrl("/auth/v4/info");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("locked scope is missing during UnlockAccount");
        error.InnerException.ShouldBeOfType<Client.MissingLockedScopeException>();
    }

    [Fact]
    public async Task LogIn_reports_a_pass_scope_error_during_pass_unlock()
    {
        // Arrange
        const string missingPass = """{"Code":9108,"Error":"Missing pass scope","Details":{"MissingScopes":["pass"]}}""";
        var storage = StoredSession(["full"]);
        var ui = new Ui();
        var transport = Keys(new RestFlow(), "access").Get(missingPass, HttpStatusCode.Forbidden).ExpectUrl("/pass/v1/user/srp/info");

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<InternalErrorException>();
        error.Message.ShouldContain("pass scope is missing during UnlockPass");
        error.InnerException.ShouldBeOfType<Client.MissingPassScopeException>();
        ui.ExtraPasswordAttempts.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("authenticate")]
    [InlineData("refresh")]
    [InlineData("unlock")]
    [InlineData("keys")]
    public async Task LogIn_propagates_network_failures_without_reauthentication(string operation)
    {
        // Arrange
        var storage = StoredSession(["full"]);
        var ui = new Ui();
        var transport = new RestFlow();
        var failure = new HttpRequestException("Network unavailable");
        switch (operation)
        {
            case "authenticate":
                storage.Values.Clear();
                transport.Post(failure).Post(failure).Post(failure).Post(failure).ExpectUrl("/auth/v4/sessions");
                break;
            case "refresh":
                transport.Get(ExpiredToken, HttpStatusCode.Unauthorized).ExpectUrl("/core/v4/keys/salts");
                transport.Post(failure).Post(failure).Post(failure).Post(failure).ExpectUrl("/auth/v4/refresh");
                break;
            case "unlock":
                Keys(transport, "access").Get(failure).Get(failure).Get(failure).Get(failure).ExpectUrl("/pass/v1/user/srp/info");
                break;
            case "keys":
                transport.Get(failure).Get(failure).Get(failure).Get(failure).ExpectUrl("/core/v4/keys/salts");
                break;
            default:
                throw new InvalidOperationException($"Unknown operation: {operation}");
        }

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, ui, storage, transport, CancellationToken.None);

        // Assert
        var error = await act.ShouldThrowAsync<NetworkErrorException>();
        error.InnerException.ShouldBeSameAs(failure);
        transport.Delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)]);
        if (operation != "authenticate")
            SavedSession(storage).RefreshToken.ShouldBe("refresh");
    }

    [Fact]
    public async Task LogIn_honors_cancellation_before_starting_authentication()
    {
        // Arrange
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        // Act
        var act = () =>
            Client.LogIn("username", "password", ClientProfile.Android, new Ui(), new MemoryStorage(), new RestFlow(), cancellation.Token);

        // Assert
        await act.ShouldThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task LogIn_honors_cancellation_between_unlock_and_refresh()
    {
        // Arrange
        using var cancellation = new CancellationTokenSource();
        var storage = StoredSession(["full"]);
        var transport = Keys(new RestFlow(), "access");
        ExtraPassword(transport).ExpectContent(_ => cancellation.Cancel());

        // Act
        var act = () => Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, transport, cancellation.Token);

        // Assert
        await act.ShouldThrowAsync<OperationCanceledException>();
        SavedSession(storage).RefreshToken.ShouldBe("refresh");
        SavedSession(storage).Scopes.ShouldBe(["full"]);
    }

    //
    // Helpers
    //

    internal sealed class Ui : IAsyncUi
    {
        public List<int> ExtraPasswordAttempts { get; } = [];
        public List<int> TotpAttempts { get; } = [];
        public IAsyncUi.PasscodeResult ExtraPassword { get; init; } = new("extra-password");

        public Task<IAsyncUi.PasscodeResult> ProvideExtraPassword(int attempt, CancellationToken cancellationToken)
        {
            ExtraPasswordAttempts.Add(attempt);
            return Task.FromResult(ExtraPassword);
        }

        public Task<IAsyncUi.PasscodeResult> ProvideGoogleAuthPasscode(int attempt, CancellationToken cancellationToken)
        {
            TotpAttempts.Add(attempt);
            return Task.FromResult(new IAsyncUi.PasscodeResult("123456"));
        }

        public Task<IAsyncUi.CaptchaResult> SolveCaptcha(string url, string humanVerificationToken, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Unexpected CAPTCHA");
    }

    internal RestFlow FullLogin(RestFlow transport, string[] scopes, int mfa = 0, string prefix = "") =>
        Login(transport.Post(GetFixture("sessions")).ExpectUrl("/auth/v4/sessions"), scopes, mfa, prefix);

    internal RestFlow Login(RestFlow transport, string[] scopes, int mfa = 0, string prefix = "") =>
        transport.Post(GetFixture("auth-info")).ExpectUrl("/auth/v4/info").Post(AuthResponse(scopes, prefix, mfa)).ExpectUrl("/auth/v4");

    internal RestFlow AccountUnlock(RestFlow transport, string accessToken)
    {
        var authInfo = JsonNode.Parse(GetFixture("auth-info"))!.AsObject();
        var modulusBytes = Srp.ParseModulus(authInfo["Modulus"]!.GetValue<string>());
        var modulus = Srp.ToBigInteger(modulusBytes);
        var hashedPassword = Srp.ToBigInteger(
            Srp.HashPassword(4, "password", "username", Convert.FromBase64String(authInfo["Salt"]!.GetValue<string>()), modulusBytes)
        );
        var verifier = BigInteger.ModPow(2, hashedPassword, modulus);
        var multiplier = Srp.ToBigInteger(Srp.ExpandHash(Srp.Concat(Srp.ToBytes(2, Srp.BitLength), modulusBytes))) % modulus;
        var serverSecret = new BigInteger(7);
        var serverEphemeral = (multiplier * verifier + BigInteger.ModPow(2, serverSecret, modulus)) % modulus;
        var serverEphemeralBytes = Srp.ToBytes(serverEphemeral, Srp.BitLength);
        authInfo["ServerEphemeral"] = Convert.ToBase64String(serverEphemeralBytes);

        return transport
            .Post(authInfo.ToJsonString())
            .ExpectUrl("/auth/v4/info")
            .ExpectHeader("Authorization", $"Bearer {accessToken}")
            .Put(
                (Func<string, string>)(
                    request =>
                    {
                        var body = JsonNode.Parse(request)!;
                        var clientEphemeralBytes = Convert.FromBase64String(body["ClientEphemeral"]!.GetValue<string>());
                        var clientEphemeral = Srp.ToBigInteger(clientEphemeralBytes);
                        var scrambling = Srp.ToBigInteger(Srp.ExpandHash(Srp.Concat(clientEphemeralBytes, serverEphemeralBytes)));
                        var sharedSecret = BigInteger.ModPow(
                            clientEphemeral * BigInteger.ModPow(verifier, scrambling, modulus) % modulus,
                            serverSecret,
                            modulus
                        );
                        var sharedSecretBytes = Srp.ToBytes(sharedSecret, Srp.BitLength);
                        var clientProof = Srp.ExpandHash(Srp.Concat(clientEphemeralBytes, serverEphemeralBytes, sharedSecretBytes));
                        body["ClientProof"]!.GetValue<string>().ShouldBe(Convert.ToBase64String(clientProof));
                        var serverProof = Srp.ExpandHash(Srp.Concat(clientEphemeralBytes, clientProof, sharedSecretBytes));
                        return JsonSerializer.Serialize(new { Code = 1000, ServerProof = Convert.ToBase64String(serverProof) }, JsonOptions.Default);
                    }
                )
            )
            .ExpectUrl("/core/v4/users/unlock")
            .ExpectHeader("Authorization", $"Bearer {accessToken}")
            .ExpectContent("\"ClientEphemeral\":", "\"ClientProof\":", "\"SRPSession\":");
    }

    internal RestFlow ExtraPassword(RestFlow transport) =>
        transport
            .Get(GetFixture("extra-auth-info"))
            .ExpectUrl("/pass/v1/user/srp/info")
            .Post("""{"Code":1000}""")
            .ExpectUrl("/pass/v1/user/srp/auth");

    internal static RestFlow Refresh(RestFlow transport, string[] scopes, string currentPrefix = "", string nextPrefix = "new-") =>
        transport
            .Post(AuthResponse(scopes, nextPrefix))
            .ExpectUrl("/auth/v4/refresh")
            .ExpectContent($"\"UID\":\"{currentPrefix}session\"", $"\"RefreshToken\":\"{currentPrefix}refresh\"")
            .ExpectHeader("Authorization", $"Bearer {currentPrefix}access");

    internal static RestFlow Keys(RestFlow transport, string accessToken) =>
        transport
            .Get("""{"Code":1000,"KeySalts":[]}""")
            .ExpectUrl("/core/v4/keys/salts")
            .ExpectHeader("Authorization", $"Bearer {accessToken}")
            .Get("""{"Code":1000,"User":{"ID":"user","Keys":[{"ID":"key","Primary":1}]}}""")
            .ExpectUrl("/core/v4/users")
            .ExpectHeader("Authorization", $"Bearer {accessToken}");

    internal static MemoryStorage StoredSession(string[] scopes, string prefix = "", LoginMode mode = LoginMode.Android, long? expiresAt = null) =>
        new(
            new Dictionary<string, string>
            {
                [Client.SessionStorageKey] = JsonSerializer.Serialize(
                    new Model.AuthSession
                    {
                        Mode = mode,
                        Id = prefix + "session",
                        AccessToken = prefix + "access",
                        RefreshToken = prefix + "refresh",
                        ExpiresAt = expiresAt ?? Os.UnixSeconds() + ExpiresIn,
                        Scopes = scopes,
                    },
                    JsonOptions.Default
                ),
            }
        );

    internal static Model.AuthSession SavedSession(MemoryStorage storage) =>
        JsonSerializer.Deserialize<Model.AuthSession>(storage.Values[Client.SessionStorageKey], JsonOptions.Default)!;

    internal static string AuthResponse(string[] scopes, string prefix = "", int mfa = 0, bool includeScopes = true)
    {
        var response = new Dictionary<string, object>
        {
            ["Code"] = 1000,
            ["TokenType"] = "Bearer",
            ["UID"] = prefix + "session",
            ["AccessToken"] = prefix + "access",
            ["RefreshToken"] = prefix + "refresh",
            ["ExpiresIn"] = ExpiresIn,
            ["ServerProof"] = "proof",
            ["2FA"] = new { Enabled = mfa },
        };
        if (includeScopes)
            response["Scopes"] = scopes;

        return JsonSerializer.Serialize(response, JsonOptions.Default);
    }

    internal const int ExpiresIn = 86400;
    internal const string NoShares = """{"Code":1000,"Shares":[]}""";
    internal const string InvalidAccessToken = """{"Code":401,"Error":"Invalid access token","Details":{}}""";
    internal const string InvalidRefreshToken = """{"Code":10013,"Error":"Invalid refresh token","Details":{}}""";
    internal const string InvalidId = """{"Code":2061,"Error":"Invalid ID","Details":{}}""";
    internal const string ExpiredToken = """{"Code":10013,"Error":"Token expired"}""";
    internal const string LockedSession = """{"Code":9101,"Error":"Locked","Details":{"MissingScopes":["locked"]}}""";
}
