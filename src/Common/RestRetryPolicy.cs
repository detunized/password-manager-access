// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

namespace PasswordManagerAccess.Common;

// Requests must explicitly opt in to replay; an HTTP method alone is not enough for POSTs.
internal sealed class RestRetryPolicy(Func<HttpMethod, Uri, bool> canRetryRequest)
{
    public Func<TimeSpan, CancellationToken, Task> Delay { get; internal init; } = Task.Delay;

    public bool CanRetryRequest(HttpMethod method, Uri uri) => canRetryRequest(method, uri);

    public static TimeSpan? GetRetryDelay(RestResponse response, int retries, TimeSpan elapsed)
    {
        if (retries >= MaxRetries || (!response.IsNetworkError && !IsTransientStatus(response.StatusCode)))
            return null;

        // Double the delay before each retry:
        // Retry 1: 500 ms
        // Retry 2: 1 second
        // Retry 3: 2 seconds
        var delay = TimeSpan.FromMilliseconds(500 * (1 << retries));
        var retryAfter = GetRetryAfter(response, DateTimeOffset.UtcNow);
        if (retryAfter > delay)
            delay = retryAfter.Value;

        // A long Retry-After must not cause an early retry or an unbounded login wait.
        return delay <= RetryBudget - elapsed ? delay : null;
    }

    public static bool IsTransientStatus(HttpStatusCode status) =>
        status is HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout or HttpStatusCode.TooManyRequests;

    public static TimeSpan? GetRetryAfter(RestResponse response, DateTimeOffset now)
    {
        if (response.Headers == null)
            return null;

        foreach (var (name, value) in response.Headers)
        {
            if (!name.Equals("Retry-After", StringComparison.OrdinalIgnoreCase))
                continue;

            if (!RetryConditionHeaderValue.TryParse(value, out var retryAfter))
                return null;

            if (retryAfter.Delta is { } delta)
                return delta;

            var delay = retryAfter.Date!.Value - now;
            return delay > TimeSpan.Zero ? delay : TimeSpan.Zero;
        }

        return null;
    }

    internal const int MaxRetries = 3;
    internal static readonly TimeSpan RetryBudget = TimeSpan.FromSeconds(30);
}
