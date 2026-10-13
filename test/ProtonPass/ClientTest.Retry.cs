// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.ProtonPass;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.ProtonPass;

public partial class ClientTest
{
    [Theory]
    [InlineData(LoginMode.Android)]
    [InlineData(LoginMode.Cli)]
    public async Task LogIn_retries_session_creation_and_auth_info(LoginMode mode)
    {
        // Arrange
        var profile = ClientProfile.For(mode);
        string? body = null;
        var flow = new RestFlow()
            .Post("unavailable", HttpStatusCode.ServiceUnavailable)
            .ExpectUrl("/auth/v4/sessions")
            .ExpectHeader("X-Pm-Appversion", profile.DefaultHeaders["X-Pm-Appversion"])
            .ExpectContent(content => body = content)
            .Post(GetFixture("sessions"), cookies: new() { ["Session-Id"] = "api-session" })
            .ExpectUrl("/auth/v4/sessions")
            .ExpectHeader("X-Pm-Appversion", profile.DefaultHeaders["X-Pm-Appversion"])
            .ExpectContent(content => content.ShouldBe(body))
            .Post("unavailable", HttpStatusCode.BadGateway)
            .ExpectUrl("/auth/v4/info")
            .ExpectCookie("Session-Id", "api-session")
            .Post(GetFixture("auth-info"))
            .ExpectUrl("/auth/v4/info")
            .ExpectCookie("Session-Id", "api-session")
            .Post(AuthResponse(["full", "pass"]))
            .ExpectUrl("/auth/v4");
        Keys(flow, "access");
        var storage = new MemoryStorage();

        // Act
        using var session = await Client.LogIn("username", "password", profile, new Ui(), storage, flow, CancellationToken.None);

        // Assert
        session.AuthSession.Mode.ShouldBe(mode);
        SavedSession(storage).AccessToken.ShouldBe("access");
        flow.RequestCount.ShouldBe(7);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task ListAllVaults_retries_download_without_refreshing_auth()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var original = storage.Values[Client.SessionStorageKey];
        var flow = Keys(new RestFlow(), "access")
            .Get("unavailable", HttpStatusCode.GatewayTimeout)
            .ExpectUrl("/pass/v1/share")
            .ExpectHeader("Authorization", "Bearer access")
            .Get(NoShares)
            .ExpectUrl("/pass/v1/share")
            .ExpectHeader("Authorization", "Bearer access");
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, flow, CancellationToken.None);

        // Act
        var vaults = await Client.ListAllVaults(session, CancellationToken.None);

        // Assert
        vaults.ShouldBeEmpty();
        storage.Values[Client.SessionStorageKey].ShouldBe(original);
        flow.RequestCount.ShouldBe(4);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task ListAllVaults_retries_refresh_and_uses_new_tokens()
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        string? body = null;
        var flow = Keys(new RestFlow(), "access")
            .Post(new HttpRequestException("Connection reset"))
            .ExpectUrl("/auth/v4/refresh")
            .ExpectHeader("Authorization", "Bearer access")
            .ExpectContent(content => body = content);
        Refresh(flow, ["full", "pass"]).ExpectContent(content => content.ShouldBe(body));
        flow.Get(NoShares).ExpectUrl("/pass/v1/share").ExpectHeader("Authorization", "Bearer new-access");
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, flow, CancellationToken.None);
        session.AuthSession = session.AuthSession with { ExpiresAt = Os.UnixSeconds() + 60 };

        // Act
        var vaults = await Client.ListAllVaults(session, CancellationToken.None);

        // Assert
        vaults.ShouldBeEmpty();
        session.AuthSession.AccessToken.ShouldBe("new-access");
        SavedSession(storage).RefreshToken.ShouldBe("new-refresh");
        flow.RequestCount.ShouldBe(5);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ListAllVaults_keeps_auth_after_exhausted_refresh_retries(bool networkError)
    {
        // Arrange
        var storage = StoredSession(["full", "pass"]);
        var original = storage.Values[Client.SessionStorageKey];
        var failure = new HttpRequestException("Connection reset");
        var flow = Keys(new RestFlow(), "access");
        for (var i = 0; i < 4; i++)
        {
            if (networkError)
                flow.Post(failure).ExpectUrl("/auth/v4/refresh");
            else
                // A transient HTTP status must take precedence over a misleading token error body.
                flow.Post(InvalidRefreshToken, HttpStatusCode.ServiceUnavailable).ExpectUrl("/auth/v4/refresh");
        }
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, flow, CancellationToken.None);
        session.AuthSession = session.AuthSession with { ExpiresAt = Os.UnixSeconds() + 60 };
        var originalAuth = session.AuthSession;

        // Act
        var exception = await Should.ThrowAsync<BaseException>(() => Client.ListAllVaults(session, CancellationToken.None));

        // Assert
        if (networkError)
            exception.ShouldBeOfType<NetworkErrorException>().InnerException.ShouldBeSameAs(failure);
        else
            exception.ShouldBeOfType<TemporaryServerErrorException>().StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        storage.Values[Client.SessionStorageKey].ShouldBe(original);
        session.AuthSession.ShouldBeSameAs(originalAuth);
        flow.RequestCount.ShouldBe(6);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)]);
    }

    [Fact]
    public async Task ListAllVaults_stops_when_refresh_retry_wait_is_canceled()
    {
        // Arrange
        using var cts = new CancellationTokenSource();
        var storage = StoredSession(["full", "pass"]);
        var original = storage.Values[Client.SessionStorageKey];
        var flow = new CancelingRetryFlow(cts);
        Keys(flow, "access").Post("unavailable", HttpStatusCode.ServiceUnavailable).ExpectUrl("/auth/v4/refresh");
        using var session = await Client.LogIn("username", "password", ClientProfile.Android, new Ui(), storage, flow, cts.Token);
        session.AuthSession = session.AuthSession with { ExpiresAt = Os.UnixSeconds() + 60 };
        var originalAuth = session.AuthSession;

        // Act
        var exception = await Should.ThrowAsync<OperationCanceledException>(() => Client.ListAllVaults(session, cts.Token));

        // Assert
        exception.CancellationToken.ShouldBe(cts.Token);
        storage.Values[Client.SessionStorageKey].ShouldBe(original);
        session.AuthSession.ShouldBeSameAs(originalAuth);
        flow.RequestCount.ShouldBe(3);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    //
    // Helpers
    //

    private sealed class CancelingRetryFlow(CancellationTokenSource cts) : RestFlow, IRestTransport
    {
        Task IRestTransport.DelayAsync(TimeSpan delay, CancellationToken cancellationToken)
        {
            Delays.Add(delay);
            cts.Cancel();
            return Task.FromCanceled(cancellationToken);
        }
    }
}
