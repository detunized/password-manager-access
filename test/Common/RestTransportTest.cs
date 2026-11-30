// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

public class RestTransportTest
{

    [NotInBrowserFact("SocketsHttpHandler is not supported in the browser")]
    public void MakeDefaultHandler_uses_large_HTTP2_stream_window()
    {
        // Arrange

        // Act
        using var handler = RestTransport.MakeDefaultHandler(new CommonSettings());

        // Assert
        var sockets = handler.ShouldBeOfType<SocketsHttpHandler>();
        sockets.InitialHttp2StreamWindowSize.ShouldBe(4 * 1024 * 1024);
        sockets.UseCookies.ShouldBeFalse();
        sockets.AllowAutoRedirect.ShouldBeFalse();
        sockets.AutomaticDecompression.ShouldBe(DecompressionMethods.All);
    }

    [Fact]
    public async Task Async_requests_return_before_HTTP_send_completes()
    {
        // Arrange
        var completion = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var returned = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var transport = new RestTransport((_, _) => completion.Task);
        var rest = new RestClient(transport);
        try
        {
            // Act
            var request = Task.Run(
                () =>
                {
                    var task = rest.GetAsync(Url, DefaultCt);
                    returned.SetResult();
                    return task;
                },
                DefaultCt
            );
            await returned.Task.WaitAsync(TimeSpan.FromSeconds(10), DefaultCt);
            completion.SetResult(Response(HttpStatusCode.OK, "ok"));
            var response = await request.WaitAsync(TimeSpan.FromSeconds(10), DefaultCt);

            // Assert
            response.Content.ShouldBe("ok");
        }
        finally
        {
            // Release a blocked sender even if the return-before-completion assertion fails.
            completion.TrySetCanceled(DefaultCt);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Cancellation_reaches_HTTP_send_including_redirects(bool redirect)
    {
        // Arrange
        using var cts = new CancellationTokenSource();
        var sending = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        using var transport = new RestTransport(
            async (_, token) =>
            {
                if (++calls == 1 && redirect)
                {
                    var response = Response(HttpStatusCode.Found, "");
                    response.Headers.Location = new Uri("/redirect", UriKind.Relative);
                    return response;
                }

                sending.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return Response(HttpStatusCode.OK, "ok");
            }
        );
        var rest = new RestClient(transport);
        var task = rest.GetAsync(Url, cts.Token);
        await sending.Task.WaitAsync(TimeSpan.FromSeconds(10), DefaultCt);

        // Act
        cts.Cancel();
        await Should.ThrowAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(10), DefaultCt));

        // Assert
        calls.ShouldBe(redirect ? 2 : 1);
    }

    [Fact]
    public async Task HTTP_timeout_applies_to_response_body_reads()
    {
        // Arrange
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var content = new BlockingContent();
        var handler = new RestMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content }));
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(100) };
        using var transport = new RestTransport(http);
        var rest = new RestClient(transport);

        // Act
        var response = await rest.GetAsync(Url, cts.Token);

        // Assert
        response.IsNetworkError.ShouldBeTrue();
        cts.IsCancellationRequested.ShouldBeFalse();
        content.Disposed.ShouldBeTrue();
    }

    [Fact]
    public async Task Transport_disposes_response_and_preserves_caller_owned_request_body()
    {
        // Arrange
        using var requestBody = new StringContent("request");
        var responseBody = new TrackingContent("response");
        using var transport = new RestTransport((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = responseBody }));
        var response = new RestResponse<string>();

        // Act
        await transport.MakeRequestAsync(
            new Uri(Url),
            HttpMethod.Post,
            requestBody,
            RestClient.NoHeaders,
            RestClient.NoCookies,
            0,
            response,
            DefaultCt
        );

        // Assert
        response.Content.ShouldBe("response");
        responseBody.Disposed.ShouldBeTrue();
        (await requestBody.ReadAsStringAsync(DefaultCt)).ShouldBe("request");
    }

    [Theory]
    [InlineData("sid=root; Path=/", "sid=api; Path=/api")]
    [InlineData("sid=api; Path=/api", "sid=root; Path=/")]
    public async Task Response_cookies_keep_most_specific_path_for_duplicate_names(string first, string second)
    {
        // Arrange
        using var transport = new RestTransport(
            (_, _) =>
            {
                var response = Response(HttpStatusCode.OK, "ok");
                response.Headers.Add("Set-Cookie", [first, second]);
                return Task.FromResult(response);
            }
        );
        var rest = new RestClient(transport);

        // Act
        var response = await rest.GetAsync("https://example.com/api/test", DefaultCt);

        // Assert
        response.Error.ShouldBeNull();
        response.Cookies.ShouldBe(new Dictionary<string, string> { ["sid"] = "api" });
    }

    //
    // Helpers
    //

    private static CancellationToken DefaultCt => TestContext.Current.CancellationToken;

    private static HttpResponseMessage Response(HttpStatusCode status, string content) => new(status) { Content = new StringContent(content) };

    private sealed class TrackingContent(string content) : StringContent(content)
    {
        public bool Disposed { get; private set; }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class BlockingContent : HttpContent
    {
        public bool Disposed { get; private set; }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
            Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    // Answers the first request like an HTTP proxy would and returns its request line
    private static async Task<string> ServeOneRequest(TcpListener listener)
    {
        using var client = await listener.AcceptTcpClientAsync();
        await using var stream = client.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);

        var requestLine = await reader.ReadLineAsync() ?? "";

        // Skip the headers
        while (!string.IsNullOrEmpty(await reader.ReadLineAsync())) { }

        await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"u8.ToArray());
        return requestLine;
    }

    //
    // Data
    //

    private const string Url = "https://example.com/test";
}
