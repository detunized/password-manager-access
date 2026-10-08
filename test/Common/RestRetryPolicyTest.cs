// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Net;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

public class RestRetryPolicyTest
{
    [Theory]
    [InlineData(0, 500)]
    [InlineData(1, 1000)]
    [InlineData(2, 2000)]
    [InlineData(3, null)]
    public void Calculates_backoff_until_retry_limit(int retries, int? milliseconds)
    {
        // Arrange
        var response = new RestResponse { StatusCode = HttpStatusCode.ServiceUnavailable };

        // Act
        var delay = RestRetryPolicy.GetRetryDelay(response, retries, TimeSpan.Zero);

        // Assert
        delay.ShouldBe(milliseconds.HasValue ? TimeSpan.FromMilliseconds(milliseconds.Value) : null);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Only_retries_cancellation_errors_caused_by_timeout(bool timeout)
    {
        // Arrange
        var response = new RestResponse { Error = new OperationCanceledException("Canceled", timeout ? new TimeoutException() : null) };

        // Act
        var delay = RestRetryPolicy.GetRetryDelay(response, 0, TimeSpan.Zero);

        // Assert
        delay.ShouldBe(timeout ? TimeSpan.FromMilliseconds(500) : null);
    }

    [Theory]
    [InlineData("0", 0, 500)]
    [InlineData("5", 0, 5000)]
    [InlineData("30", 0, 30000)]
    [InlineData("31", 0, null)]
    [InlineData("5", 26000, null)]
    public void Uses_longer_Retry_After_if_it_fits_time_budget(string retryAfter, int totalDelayMilliseconds, int? milliseconds)
    {
        // Arrange
        var response = new RestResponse
        {
            StatusCode = HttpStatusCode.ServiceUnavailable,
            Headers = new() { ["Retry-After"] = retryAfter },
        };

        // Act
        var delay = RestRetryPolicy.GetRetryDelay(response, 0, TimeSpan.FromMilliseconds(totalDelayMilliseconds));

        // Assert
        delay.ShouldBe(milliseconds.HasValue ? TimeSpan.FromMilliseconds(milliseconds.Value) : null);
    }

    [Theory]
    [InlineData(29500, 500)]
    [InlineData(29501, null)]
    [InlineData(30000, null)]
    public void Only_retries_if_delay_fits_remaining_time_budget(int totalDelayMilliseconds, int? delayMilliseconds)
    {
        // Arrange
        var response = new RestResponse { StatusCode = HttpStatusCode.ServiceUnavailable };

        // Act
        var delay = RestRetryPolicy.GetRetryDelay(response, 0, TimeSpan.FromMilliseconds(totalDelayMilliseconds));

        // Assert
        delay.ShouldBe(delayMilliseconds.HasValue ? TimeSpan.FromMilliseconds(delayMilliseconds.Value) : null);
    }

    [Theory]
    [InlineData("120", 120)]
    [InlineData("Mon, 05 Oct 2026 12:00:05 GMT", 5)]
    [InlineData("Mon, 05 Oct 2026 11:00:00 GMT", 0)]
    [InlineData("invalid", null)]
    [InlineData("-1", null)]
    [InlineData("999999999999999999999999999999999", null)]
    public void Parses_Retry_After_seconds_dates_and_invalid_values(string value, int? seconds)
    {
        // Arrange
        var response = new RestResponse { Headers = new() { ["retry-after"] = value } };
        var now = new DateTimeOffset(2026, 10, 5, 12, 0, 0, TimeSpan.Zero);

        // Act
        var delay = RestRetryPolicy.GetRetryAfter(response, now);

        // Assert
        delay.ShouldBe(seconds.HasValue ? TimeSpan.FromSeconds(seconds.Value) : null);
    }
}
