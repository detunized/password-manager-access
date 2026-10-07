// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

public partial class RestClientTest
{
    [Theory]
    [InlineData(HttpStatusCode.BadGateway)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.GatewayTimeout)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    public async Task Retries_transient_HTTP_status_before_deserializing_error_body(HttpStatusCode status)
    {
        // Arrange
        var calls = 0;
        var delays = new List<TimeSpan>();
        using var transport = new RestTransport(
            (_, _) => Task.FromResult(++calls == 1 ? Response(status, "<html>Temporarily unavailable</html>") : Response(HttpStatusCode.OK, "{}"))
        );
        var rest = new RestClient(transport, retryPolicy: MakePolicy(delays));

        // Act
        var response = await rest.GetAsync<object>(RetryUrl, DefaultCt);

        // Assert
        response.IsSuccessful.ShouldBeTrue();
        response.Error.ShouldBeNull();
        calls.ShouldBe(2);
        delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task Retries_network_errors_without_carrying_error_into_successful_response()
    {
        // Arrange
        var calls = 0;
        using var transport = new RestTransport(
            (_, _) =>
                ++calls == 1
                    ? Task.FromException<HttpResponseMessage>(new HttpRequestException("Connection reset"))
                    : Task.FromResult(Response(HttpStatusCode.OK, "{}"))
        );
        var rest = new RestClient(transport, retryPolicy: MakePolicy([]));

        // Act
        var response = await rest.GetAsync<object>(RetryUrl, DefaultCt);

        // Assert
        response.IsSuccessful.ShouldBeTrue();
        response.Error.ShouldBeNull();
        calls.ShouldBe(2);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Stops_after_three_retries_with_exponential_backoff(bool networkError)
    {
        // Arrange
        var calls = 0;
        var delays = new List<TimeSpan>();
        using var transport = new RestTransport(
            (_, _) =>
            {
                calls++;
                return networkError
                    ? Task.FromException<HttpResponseMessage>(new HttpRequestException("Connection reset"))
                    : Task.FromResult(Response(HttpStatusCode.ServiceUnavailable, "unavailable"));
            }
        );
        var rest = new RestClient(transport, retryPolicy: MakePolicy(delays));

        // Act
        var response = await rest.GetAsync(RetryUrl, DefaultCt);

        // Assert
        if (networkError)
            response.IsNetworkError.ShouldBeTrue();
        else
            response.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        calls.ShouldBe(4);
        delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Retries_are_disabled_unless_policy_is_supplied(bool networkError)
    {
        // Arrange
        var calls = 0;
        using var transport = new RestTransport(
            (_, _) =>
            {
                calls++;
                return networkError
                    ? Task.FromException<HttpResponseMessage>(new HttpRequestException("Connection reset"))
                    : Task.FromResult(Response(HttpStatusCode.ServiceUnavailable, "unavailable"));
            }
        );
        var rest = new RestClient(transport);

        // Act
        var response = await rest.GetAsync(RetryUrl, DefaultCt);

        // Assert
        if (networkError)
            response.IsNetworkError.ShouldBeTrue();
        else
            response.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        calls.ShouldBe(1);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task Does_not_retry_other_HTTP_errors(HttpStatusCode status)
    {
        // Arrange
        var calls = 0;
        using var transport = new RestTransport(
            (_, _) =>
            {
                calls++;
                return Task.FromResult(Response(status, "{}"));
            }
        );
        var rest = new RestClient(transport, retryPolicy: MakePolicy([]));

        // Act
        var response = await rest.GetAsync<object>(RetryUrl, DefaultCt);

        // Assert
        response.StatusCode.ShouldBe(status);
        calls.ShouldBe(1);
    }

    [Fact]
    public async Task Does_not_retry_malformed_successful_JSON()
    {
        // Arrange
        var calls = 0;
        using var transport = new RestTransport(
            (_, _) =>
            {
                calls++;
                return Task.FromResult(Response(HttpStatusCode.OK, "not JSON"));
            }
        );
        var rest = new RestClient(transport, retryPolicy: MakePolicy([]));

        // Act
        var response = await rest.GetAsync<object>(RetryUrl, DefaultCt);

        // Assert
        response.IsSuccessful.ShouldBeFalse();
        response.Error.ShouldNotBeNull();
        calls.ShouldBe(1);
    }

    [Fact]
    public async Task Honors_case_insensitive_Retry_After()
    {
        // Arrange
        var delays = new List<TimeSpan>();
        var transport = new RestFlow().Get("{}", HttpStatusCode.TooManyRequests, headers: new() { ["rEtRy-AfTeR"] = "5" }).Get("{}");
        var rest = new RestClient(transport, retryPolicy: MakePolicy(delays));

        // Act
        var response = await rest.GetAsync(RetryUrl, DefaultCt);

        // Assert
        response.IsSuccessful.ShouldBeTrue();
        delays.ShouldBe([TimeSpan.FromSeconds(5)]);
    }

    [Fact]
    public async Task Returns_response_instead_of_retrying_before_long_Retry_After()
    {
        // Arrange
        var calls = 0;
        var delays = new List<TimeSpan>();
        using var transport = new RestTransport(
            (_, _) =>
            {
                calls++;
                var response = Response(HttpStatusCode.ServiceUnavailable, "unavailable");
                response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromHours(1));
                return Task.FromResult(response);
            }
        );
        var rest = new RestClient(transport, retryPolicy: MakePolicy(delays));

        // Act
        var response = await rest.GetAsync(RetryUrl, DefaultCt);

        // Assert
        response.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        calls.ShouldBe(1);
        delays.ShouldBeEmpty();
    }

    [Fact]
    public async Task Replays_explicitly_safe_POST_body()
    {
        // Arrange
        var bodies = new List<string>();
        var contentTypes = new List<string?>();
        using var transport = new RestTransport(
            async (request, _) =>
            {
                using var stream = await request.Content!.ReadAsStreamAsync(DefaultCt);
                using var reader = new StreamReader(stream);
                bodies.Add(await reader.ReadToEndAsync(DefaultCt));
                contentTypes.Add(request.Content.Headers.ContentType?.ToString());
                return Response(bodies.Count == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK, "{}");
            }
        );
        var policy = new RestRetryPolicy((method, _) => method == HttpMethod.Post) { Delay = (_, _) => Task.CompletedTask };
        var rest = new RestClient(transport, retryPolicy: policy);

        // Act
        var response = await rest.PostJsonAsync(RetryUrl, new() { ["email"] = "test@example.com" }, DefaultCt);

        // Assert
        response.IsSuccessful.ShouldBeTrue();
        bodies.Count.ShouldBe(2);
        bodies[0].ShouldBe(bodies[1]);
        bodies[0].ShouldContain("test@example.com");
        contentTypes.ShouldBe(["application/json; charset=utf-8", "application/json; charset=utf-8"]);
    }

    [Fact]
    public async Task Does_not_retry_POST_when_policy_only_allows_GET()
    {
        // Arrange
        var calls = 0;
        using var transport = new RestTransport(
            (_, _) =>
            {
                calls++;
                return Task.FromResult(Response(HttpStatusCode.ServiceUnavailable, "unavailable"));
            }
        );
        var rest = new RestClient(transport, retryPolicy: MakePolicy([]));

        // Act
        var response = await rest.PostJsonAsync(RetryUrl, DefaultCt);

        // Assert
        response.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        calls.ShouldBe(1);
    }

    [Fact]
    public async Task Cancellation_during_backoff_stops_before_next_request()
    {
        // Arrange
        using var cts = new CancellationTokenSource();
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        using var transport = new RestTransport(
            (_, _) =>
            {
                calls++;
                return Task.FromResult(Response(HttpStatusCode.ServiceUnavailable, "unavailable"));
            }
        );
        var policy = new RestRetryPolicy((_, _) => true)
        {
            Delay = async (_, token) =>
            {
                waiting.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
            },
        };
        var rest = new RestClient(transport, retryPolicy: policy);
        var task = rest.GetAsync(RetryUrl, cts.Token);
        await waiting.Task.WaitAsync(TimeSpan.FromSeconds(10), DefaultCt);

        // Act
        await cts.CancelAsync();
        var exception = await Should.ThrowAsync<OperationCanceledException>(async () => await task);

        // Assert
        exception.CancellationToken.ShouldBe(cts.Token);
        calls.ShouldBe(1);
    }

    //
    // Helpers
    //

    private static CancellationToken DefaultCt => TestContext.Current.CancellationToken;

    private static HttpResponseMessage Response(HttpStatusCode status, string content) => new(status) { Content = new StringContent(content) };

    private static RestRetryPolicy MakePolicy(List<TimeSpan> delays) =>
        new((method, _) => method == HttpMethod.Get)
        {
            Delay = (delay, _) =>
            {
                delays.Add(delay);
                return Task.CompletedTask;
            },
        };

    //
    // Data
    //

    private const string RetryUrl = "https://example.com/test";
}
