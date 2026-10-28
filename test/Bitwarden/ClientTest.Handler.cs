// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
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
        var act = async () => await Client.LogIn(ApiClientInfo, null, handler, DefaultCt);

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
        var act = async () => await Client.Open(ApiClientInfo, null, handler, DefaultCt);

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
        var act = async () => await Client.LogIn(ApiClientInfo, null, handler, DefaultCt);

        // Act
        await act.ShouldThrowAsync<BadCredentialsException>();

        // Assert
        handler.Disposed.ShouldBeFalse();
    }

    //
    // Helpers
    //

    // Records the requests and rejects the client credentials
    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public bool Disposed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add($"{request.Method} {request.RequestUri}");
            var content = new StringContent("""{"error":"invalid_client"}""", Encoding.UTF8, "application/json");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = content });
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
            DeviceId = DeviceId,
        };
}
