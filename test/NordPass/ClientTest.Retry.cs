// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.NordPass;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.NordPass;

public partial class ClientTest
{
    [Fact]
    public async Task OpenVault_retries_discovery_and_paginated_download()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: true, refreshTokenValid: true);
        var originalAuth = storage.Values["auth"];
        var flow = new RestFlow { UseSystemJson = true }
            .Get("unavailable", HttpStatusCode.ServiceUnavailable)
            .Get(GetFixture("providers"))
            .Get(GetFixture("identities"))
            .Get("unavailable", HttpStatusCode.BadGateway)
            .ExpectUrl("page=1")
            .Get(GetFixture("vault-items-page-1"))
            .ExpectUrl("page=1")
            .Get("unavailable", HttpStatusCode.GatewayTimeout)
            .ExpectUrl("page=2")
            .Get(GetFixture("vault-items-page-2"))
            .ExpectUrl("page=2")
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new CancelUi(), storage, flow, TestContext.Current.CancellationToken);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
        storage.Values["auth"].ShouldBe(originalAuth);
        flow.RequestCount.ShouldBe(8);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task OpenVault_retries_refresh_and_uses_new_token()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: false, refreshTokenValid: true);
        string? body = null;
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post(new HttpRequestException("Connection reset"))
            .ExpectUrl("v1/users/tokens/renew")
            .ExpectContent(content => body = content)
            .Post(GetFixture("renew-token"))
            .ExpectUrl("v1/users/tokens/renew")
            .ExpectContent(content => content.ShouldBe(body))
            .Get(GetFixture("identities"))
            .ExpectHeader("Authorization", "Bearer " + RenewedAccessToken)
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new CancelUi(), storage, flow, TestContext.Current.CancellationToken);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
        var auth = JsonSerializer.Deserialize<JsonElement>(storage.Values["auth"], JsonOptions.Default);
        auth.GetProperty("accessToken").GetString().ShouldBe(RenewedAccessToken);
        auth.GetProperty("refreshToken").GetString().ShouldBe(RenewedRefreshToken);
        flow.RequestCount.ShouldBe(7);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task OpenVault_keeps_auth_after_exhausted_refresh_retries(bool networkError, bool accessTokenRejected)
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: accessTokenRejected, refreshTokenValid: true);
        var originalAuth = storage.Values["auth"];
        var error = new HttpRequestException("Connection reset");
        var flow = new RestFlow { UseSystemJson = true }.Get(GetFixture("providers"));
        if (accessTokenRejected)
            flow.Get("", HttpStatusCode.Unauthorized);
        for (var i = 0; i < 4; i++)
        {
            if (networkError)
                flow.Post(error);
            else
                flow.Post("<html>unavailable</html>", HttpStatusCode.ServiceUnavailable);
        }

        // Act
        var exception = await Should.ThrowAsync<BaseException>(
            () => Client.OpenVault(Email, MasterPassword, new CancelUi(), storage, flow, TestContext.Current.CancellationToken)
        );

        // Assert
        if (networkError)
            exception.ShouldBeOfType<NetworkErrorException>().InnerException.ShouldBeSameAs(error);
        else
            exception.ShouldBeOfType<TemporaryServerErrorException>().StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        storage.Values["auth"].ShouldBe(originalAuth);
        flow.RequestCount.ShouldBe(accessTokenRejected ? 6 : 5);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)]);
    }

    [Fact]
    public async Task OpenVault_clears_rejected_auth_without_retries()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: false, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post("", HttpStatusCode.Unauthorized)
            .Post(GetFixture("oauth-login"));

        // Act
        await Should.ThrowAsync<CanceledMultiFactorException>(
            () => Client.OpenVault(Email, MasterPassword, new CancelUi(), storage, flow, TestContext.Current.CancellationToken)
        );

        // Assert
        storage.Values.ShouldNotContainKey("auth");
        flow.RequestCount.ShouldBe(3);
        flow.Delays.ShouldBeEmpty();
    }

    [Fact]
    public async Task OpenVault_stops_when_retry_wait_is_canceled()
    {
        // Arrange
        using var cts = new CancellationTokenSource();
        var storage = await MakeStorageWithAuth(accessTokenValid: false, refreshTokenValid: true);
        var originalAuth = storage.Values["auth"];
        var flow = new CancelingRetryFlow(cts);
        flow.Get(GetFixture("providers")).Post("unavailable", HttpStatusCode.ServiceUnavailable);

        // Act
        var exception = await Should.ThrowAsync<OperationCanceledException>(
            () => Client.OpenVault(Email, MasterPassword, new CancelUi(), storage, flow, cts.Token)
        );

        // Assert
        exception.CancellationToken.ShouldBe(cts.Token);
        storage.Values["auth"].ShouldBe(originalAuth);
        flow.RequestCount.ShouldBe(2);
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
