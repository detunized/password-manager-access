// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.OnePassword;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.OnePassword;

public partial class ClientTest
{
    [Fact]
    public async Task StartNewSession_retries_transient_failure()
    {
        // Arrange
        var flow = new RestFlow { UseSystemJson = true }
            .Post("<html>unavailable</html>", HttpStatusCode.ServiceUnavailable)
            .Post(GetFixture("start-new-session-response"));
        var rest = Client.MakeRestClient(flow, ApiUrl, TestData.ClientInfo);

        // Act
        var (sessionId, _) = await Client.StartNewSession(TestData.Credentials, TestData.ClientInfo, rest, TestContext.Current.CancellationToken);

        // Assert
        sessionId.ShouldBe(TestData.SessionId);
        flow.RequestCount.ShouldBe(2);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task GetAccountInfo_retries_with_fresh_mac_after_client_clone()
    {
        // Arrange
        var flow = new RestFlow { UseSystemJson = true }
            .Get("unavailable", HttpStatusCode.BadGateway)
            .ExpectHeader("X-AgileBits-MAC", "v1|7|")
            .Get(EncryptFixture("get-account-info-response"))
            .ExpectHeader("X-AgileBits-MAC", "v1|8|")
            .ExpectHeader("X-AgileBits-Session-ID", TestData.SessionId);
        var initialRest = Client.MakeRestClient(flow, ApiUrl, TestData.ClientInfo, new MacRequestSigner(TestData.SessionKey, 7));
        var rest = Client.MakeRestClient(initialRest, sessionId: TestData.SessionId);

        // Act
        var account = await Client.GetAccountInfo(TestData.SessionKey, rest, TestContext.Current.CancellationToken);

        // Assert
        account.Vaults.ShouldNotBeEmpty();
        flow.RequestCount.ShouldBe(2);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task VerifySessionKey_retries_same_encrypted_body_with_fresh_mac()
    {
        // Arrange
        string? body = null;
        var flow = new RestFlow { UseSystemJson = true }
            .Post(new HttpRequestException("Connection reset"))
            .ExpectContent(content => body = content)
            .ExpectHeader("X-AgileBits-MAC", "v1|11|")
            .Post(EncryptFixture("verify-key-response"))
            .ExpectContent(content => content.ShouldBe(body))
            .ExpectHeader("X-AgileBits-MAC", "v1|12|");
        var rest = Client.MakeRestClient(flow, ApiUrl, TestData.ClientInfo, new MacRequestSigner(TestData.SessionKey, 11));

        // Act
        var result = await Client.VerifySessionKey(
            TestData.Credentials,
            TestData.ClientInfo,
            TestData.SessionKey,
            rest,
            TestContext.Current.CancellationToken
        );

        // Assert
        result.Status.ShouldBe(Client.VerifyStatus.Success);
        flow.RequestCount.ShouldBe(2);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GetAccountInfo_stops_after_three_retries(bool networkError)
    {
        // Arrange
        var error = new HttpRequestException("Connection reset");
        var flow = new RestFlow { UseSystemJson = true };
        for (var i = 0; i < 4; i++)
        {
            if (networkError)
                flow.Get(error);
            else
                flow.Get("<html>unavailable</html>", HttpStatusCode.ServiceUnavailable);
        }
        var rest = Client.MakeRestClient(flow, ApiUrl, TestData.ClientInfo);

        // Act
        var exception = await Should.ThrowAsync<BaseException>(
            () => Client.GetAccountInfo(TestData.SessionKey, rest, TestContext.Current.CancellationToken)
        );

        // Assert
        if (networkError)
            exception.ShouldBeOfType<NetworkErrorException>().InnerException.ShouldBeSameAs(error);
        else
            exception.ShouldBeOfType<TemporaryServerErrorException>().StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        flow.RequestCount.ShouldBe(4);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)]);
    }

    [Fact]
    public async Task GetLoginInfo_does_not_retry_bad_credentials()
    {
        // Arrange
        var flow = new RestFlow { UseSystemJson = true }.Post("""{"errorCode":102,"errorMessage":"Invalid credentials"}""", HttpStatusCode.Forbidden);
        var rest = Client.MakeRestClient(flow, ApiUrl, TestData.ClientInfo);

        // Act
        await Should.ThrowAsync<BadCredentialsException>(() => Client.GetLoginInfo(TestData.Username, rest, TestContext.Current.CancellationToken));

        // Assert
        flow.RequestCount.ShouldBe(1);
        flow.Delays.ShouldBeEmpty();
    }

    [Fact]
    public async Task StartNewSession_stops_when_retry_wait_is_canceled()
    {
        // Arrange
        using var cts = new CancellationTokenSource();
        var flow = new CancelingRetryFlow(cts);
        flow.Post("unavailable", HttpStatusCode.ServiceUnavailable);
        var rest = Client.MakeRestClient(flow, ApiUrl, TestData.ClientInfo);

        // Act
        var exception = await Should.ThrowAsync<OperationCanceledException>(
            () => Client.StartNewSession(TestData.Credentials, TestData.ClientInfo, rest, cts.Token)
        );

        // Assert
        exception.CancellationToken.ShouldBe(cts.Token);
        flow.RequestCount.ShouldBe(1);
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
