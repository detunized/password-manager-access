// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using PasswordManagerAccess.Bitwarden;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public partial class ClientTest
{
    [Fact]
    public async Task LogInApi_keeps_auth_on_temporary_profile_failure()
    {
        // Arrange
        var storage = MakeStorage();
        var originalState = storage.Values["state"];
        var flow = new RestFlow { UseSystemJson = true }.Get(
            "unavailable",
            HttpStatusCode.ServiceUnavailable,
            headers: new() { ["Retry-After"] = "120" }
        );
        var clientInfo = new ClientInfoApi
        {
            ClientId = "client-id",
            ClientSecret = "client-secret",
            Password = Password,
        };

        // Act
        var exception = await Should.ThrowAsync<TemporaryServerErrorException>(() => Client.LogInApi(clientInfo, storage, flow, DefaultCt));

        // Assert
        exception.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        exception.RetryAfter.ShouldBe(TimeSpan.FromSeconds(120));
        storage.Values["state"].ShouldBe(originalState);
        flow.RequestCount.ShouldBe(1);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DownloadVault_keeps_auth_on_refresh_network_error(bool timeout)
    {
        // Arrange
        var storage = MakeStorage();
        var originalState = storage.Values["state"];
        Exception error = timeout ? new TaskCanceledException("Timed out", new TimeoutException()) : new HttpRequestException("Network unavailable");
        var flow = new RestFlow { UseSystemJson = true }.Get("{}", HttpStatusCode.Unauthorized);
        for (var i = 0; i < 4; i++)
            flow.Post(error);
        var session = MakeRetrySession(Client.MakeRestClient(BaseUrl, flow), storage);

        // Act
        var exception = await Should.ThrowAsync<NetworkErrorException>(() => Client.DownloadVault(session, DefaultCt));

        // Assert
        exception.InnerException.ShouldBeSameAs(error);
        storage.Values["state"].ShouldBe(originalState);
        session.RefreshToken.ShouldBe("refresh-token");
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, """{"error":"invalid_request"}""")]
    [InlineData(HttpStatusCode.Forbidden, "{}")]
    [InlineData(HttpStatusCode.InternalServerError, "unavailable")]
    [InlineData(HttpStatusCode.OK, "not JSON")]
    public async Task DownloadVault_keeps_auth_on_unexpected_refresh_response(HttpStatusCode status, string body)
    {
        // Arrange
        var storage = MakeStorage();
        var originalState = storage.Values["state"];
        var session = MakeRetrySession(
            Client.MakeRestClient(
                BaseUrl,
                new RestFlow { UseSystemJson = true }
                    .Get("{}", HttpStatusCode.Unauthorized)
                    .Post(body, status)
            ),
            storage
        );

        // Act
        await Should.ThrowAsync<InternalErrorException>(() => Client.DownloadVault(session, DefaultCt));

        // Assert
        storage.Values["state"].ShouldBe(originalState);
        session.RefreshToken.ShouldBe("refresh-token");
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "{}")]
    [InlineData(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""")]
    [InlineData(HttpStatusCode.BadRequest, """{"error":"invalid_client"}""")]
    public async Task DownloadVault_clears_auth_when_refresh_is_rejected(HttpStatusCode status, string body)
    {
        // Arrange
        var storage = MakeStorage();
        var session = MakeRetrySession(
            Client.MakeRestClient(
                BaseUrl,
                new RestFlow { UseSystemJson = true }
                    .Get("{}", HttpStatusCode.Unauthorized)
                    .Post(body, status)
            ),
            storage
        );

        // Act
        await Should.ThrowAsync<BadCredentialsException>(() => Client.DownloadVault(session, DefaultCt));

        // Assert
        ReadAuth(storage).ShouldBeNull();
        session.RefreshToken.ShouldBeNull();
        session.Rest.DefaultHeaders.ContainsKey("Authorization").ShouldBeFalse();
    }

    [Fact]
    public async Task DownloadVault_recovers_on_next_call_after_temporary_refresh_failure()
    {
        // Arrange
        var storage = MakeStorage();
        var originalState = storage.Values["state"];
        var flow = new RestFlow { UseSystemJson = true }.Get("{}", HttpStatusCode.Unauthorized);
        AddUnavailablePosts(flow);
        flow.Get("{}", HttpStatusCode.Unauthorized)
            .Post("unavailable", HttpStatusCode.ServiceUnavailable)
            .ExpectContent("grant_type=refresh_token", "refresh_token=refresh-token")
            .Post(TokenJson)
            .ExpectContent("grant_type=refresh_token", "refresh_token=refresh-token")
            .Get(MakeVaultJson())
            .ExpectHeader("Authorization", "Bearer access-token");
        var session = MakeRetrySession(Client.MakeRestClient(BaseUrl, flow), storage);

        // Act
        await Should.ThrowAsync<TemporaryServerErrorException>(() => Client.DownloadVault(session, DefaultCt));
        var authAfterOutage = storage.Values["state"];
        var vault = await Client.DownloadVault(session, DefaultCt);

        // Assert
        authAfterOutage.ShouldBe(originalState);
        vault.Accounts.ShouldBeEmpty();
        ReadAuth(storage)!.AuthToken.ShouldBe("Bearer access-token");
        flow.RequestCount.ShouldBe(9);
    }

    [Fact]
    public async Task LogInGeneric_keeps_tokens_when_profile_retries_are_exhausted()
    {
        // Arrange
        var storage = new MemoryStorage();
        var flow = new RestFlow { UseSystemJson = true }.Post(TokenJson);
        AddUnavailableGets(flow);
        var rest = Client.MakeRestClient(BaseUrl, flow);

        // Act
        var exception = await Should.ThrowAsync<TemporaryServerErrorException>(
            () => Client.LogInGeneric("cli", "device", Password, new() { ["grant_type"] = "client_credentials" }, storage, rest, rest, DefaultCt)
        );

        // Assert
        exception.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        ReadAuth(storage)!.RefreshToken.ShouldBe("refresh-token");
        flow.RequestCount.ShouldBe(5);
    }

    //
    // Helpers
    //

    private static MemoryStorage MakeStorage(bool expired = false) =>
        new(
            new()
            {
                ["state"] = JsonSerializer.Serialize(
                    new Model.State
                    {
                        DeviceId = "device",
                        Auth = new Model.Auth
                        {
                            AuthToken = "Bearer old-access-token",
                            RefreshToken = "refresh-token",
                            ExpiresAt = expired ? DateTime.UtcNow.AddHours(-1) : DateTime.UtcNow.AddHours(1),
                        },
                    },
                    JsonOptions.Default
                ),
            }
        );

    private static Model.Auth? ReadAuth(MemoryStorage storage) =>
        JsonSerializer.Deserialize<Model.State>(storage.Values["state"], JsonOptions.Default)!.Auth;

    private static Session MakeRetrySession(RestClient rest, MemoryStorage storage)
    {
        rest.AddOrUpdateHeader("Authorization", "Bearer old-access-token");
        return new Session([], new Profile([], [], []), storage, rest, rest.Transport) { RefreshToken = "refresh-token" };
    }

    private static void AddUnavailablePosts(RestFlow flow)
    {
        for (var i = 0; i < 4; i++)
            flow.Post("<html>unavailable</html>", HttpStatusCode.ServiceUnavailable);
    }

    private static void AddUnavailableGets(RestFlow flow)
    {
        for (var i = 0; i < 4; i++)
            flow.Get("<html>unavailable</html>", HttpStatusCode.ServiceUnavailable);
    }

    private static string MakeVaultJson() =>
        JsonSerializer.Serialize(
            new Model.Vault
            {
                Profile = new Model.Profile { Email = Email },
                Ciphers = [],
                Folders = [],
                Collections = [],
            },
            JsonOptions.Default
        );

    //
    // Data
    //

    private const string Email = "test@example.com";
    private const string Password = "test-master-password";
    private const string TokenJson =
        """{"token_type":"Bearer","access_token":"access-token","expires_in":3600,"refresh_token":"refresh-token","Kdf":0,"KdfIterations":1}""";
    private static readonly byte[] RetryVaultKey = Enumerable.Range(0, 64).Select(x => (byte)x).ToArray();
}
