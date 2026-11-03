// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Bitwarden;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public partial class ClientTest
{
    [Fact]
    public async Task LogIn_sends_requests_through_handler()
    {
        // Arrange
        using var handler = new RecordingHandler();
        var act = async () => await Client.LogIn(ApiClientInfo, new Settings { Handler = handler }, new MemoryStorage(), DefaultCt);

        // Act
        await act.ShouldThrowAsync<BadCredentialsException>();

        // Assert
        handler.Requests.ShouldBe([$"POST {BaseUrl}/identity/connect/token"]);
    }

    [Fact]
    public async Task Open_sends_requests_through_handler()
    {
        // Arrange
        using var handler = new RecordingHandler();
        var act = async () => await Client.Open(ApiClientInfo, new Settings { Handler = handler }, new MemoryStorage(), DefaultCt);

        // Act
        await act.ShouldThrowAsync<BadCredentialsException>();

        // Assert
        handler.Requests.ShouldBe([$"POST {BaseUrl}/identity/connect/token"]);
    }

    [Fact]
    public async Task LogIn_does_not_dispose_handler()
    {
        // Arrange
        using var handler = new RecordingHandler();
        var act = async () => await Client.LogIn(ApiClientInfo, new Settings { Handler = handler }, new MemoryStorage(), DefaultCt);

        // Act
        await act.ShouldThrowAsync<BadCredentialsException>();

        // Assert
        handler.Disposed.ShouldBeFalse();
    }

    [Fact]
    public async Task LogIn_generates_device_id_and_stores_it()
    {
        // Arrange
        using var handler = new RecordingHandler();
        var storage = new MemoryStorage();
        var act = async () => await Client.LogIn(ApiClientInfo, new Settings { Handler = handler }, storage, DefaultCt);

        // Act
        await act.ShouldThrowAsync<BadCredentialsException>();

        // Assert
        var state = JsonSerializer.Deserialize<Model.State>(storage.Values["state"], JsonOptions.Default)!;
        handler.Body.ShouldContain($"deviceIdentifier={state.DeviceId}");
    }

    [Fact]
    public async Task LogIn_uses_device_id_from_state()
    {
        // Arrange
        using var handler = new RecordingHandler();
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = $$"""{"deviceId":"{{DeviceId}}"}""" });
        var act = async () => await Client.LogIn(ApiClientInfo, new Settings { Handler = handler }, storage, DefaultCt);

        // Act
        await act.ShouldThrowAsync<BadCredentialsException>();

        // Assert
        handler.Body.ShouldContain($"deviceIdentifier={DeviceId}");
    }

    //
    // Helpers
    //

    // Records the requests and rejects the client credentials
    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public string Body { get; private set; } = "";
        public bool Disposed { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add($"{request.Method} {request.RequestUri}");
            Body = await request.Content!.ReadAsStringAsync(cancellationToken);
            var content = new StringContent("""{"error":"invalid_client"}""", Encoding.UTF8, "application/json");
            return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = content };
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    //
    // Data
    //

    private static readonly ClientInfoApi ApiClientInfo =
        new()
        {
            ClientId = ClientId,
            ClientSecret = ClientSecret,
            Password = "password",
        };
}
