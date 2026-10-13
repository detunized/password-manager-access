// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.LastPass;
using PasswordManagerAccess.LastPass.Ui;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.LastPass;

public partial class ClientTest
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OpenVault_retries_login_download_and_logout(bool networkError)
    {
        // Arrange
        string? loginBody = null;
        var flow = new RestFlow().Get(RegularLoginResponse);
        if (networkError)
            flow.Post(new HttpRequestException("Connection reset"));
        else
            flow.Post("unavailable", HttpStatusCode.ServiceUnavailable);
        flow.ExpectUrl("/login.php").ExpectContent(body => loginBody = body);
        flow.Post(IterationResponse).ExpectUrl("/login.php").ExpectContent(body => body.ShouldBe(loginBody));
        flow.Post(OkResponseValidPrivateKey);
        if (networkError)
            flow.Get(new HttpRequestException("Connection reset"));
        else
            flow.Get("unavailable", HttpStatusCode.BadGateway);
        flow.ExpectUrl("/getaccts.php?").ExpectCookie("PHPSESSID", "session-id");
        flow.Get(BlobBase64).ExpectUrl("/getaccts.php?").ExpectCookie("PHPSESSID", "session-id");
        flow.Post("unavailable", HttpStatusCode.GatewayTimeout).ExpectUrl("/logout.php");
        flow.Post("").ExpectUrl("/logout.php");

        // Act
        var accounts = await OpenRetryVault(flow, TestContext.Current.CancellationToken);

        // Assert
        accounts.ShouldNotBeEmpty();
        flow.RequestCount.ShouldBe(8);
        flow.Delays.ShouldBe(Enumerable.Repeat(TimeSpan.FromMilliseconds(500), 3));
    }

    [Fact]
    public async Task Login_retries_after_region_change()
    {
        // Arrange
        var flow = new RestFlow()
            .Get(RegularLoginResponse)
            .Post(ServerResponse)
            .ExpectUrl(BaseUrl)
            .Post("unavailable", HttpStatusCode.ServiceUnavailable)
            .ExpectUrl(AlternativeBaseUrl)
            .Post(IterationResponse)
            .ExpectUrl(AlternativeBaseUrl)
            .Post(OkResponse)
            .ExpectUrl(AlternativeBaseUrl);

        // Act
        var (state, _) = await Client.Login(Username, Password, ClientInfo, null, flow, null, TestContext.Current.CancellationToken);

        // Assert
        AssertLoginStateWithPrivateKey(state);
        flow.RequestCount.ShouldBe(5);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task IsSsoAccount_retries_rate_limit()
    {
        // Arrange
        var flow = new RestFlow().Get("unavailable", HttpStatusCode.TooManyRequests).Get(RegularLoginResponse);

        // Act
        var isSso = await Client.IsSsoAccount(Username, flow, TestContext.Current.CancellationToken);

        // Assert
        isSso.ShouldBeFalse();
        flow.RequestCount.ShouldBe(2);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OpenVault_stops_after_three_retries(bool networkError)
    {
        // Arrange
        var error = new HttpRequestException("Connection reset");
        var keyHash = PasswordManagerAccess.LastPass.Util.DeriveKeyHash(Username, Password, Client.DefaultIterationCount).ToHex();
        var flow = new RestFlow().Get(RegularLoginResponse);
        for (var i = 0; i < 4; i++)
        {
            if (networkError)
                flow.Post(error);
            else
                flow.Post("unavailable", HttpStatusCode.ServiceUnavailable);
        }

        // Act
        var exception = await Should.ThrowAsync<BaseException>(() => OpenRetryVault(flow, TestContext.Current.CancellationToken, logging: true));

        // Assert
        if (networkError)
            exception.ShouldBeOfType<NetworkErrorException>().InnerException.ShouldBeSameAs(error);
        else
            exception.ShouldBeOfType<TemporaryServerErrorException>().StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        flow.RequestCount.ShouldBe(5);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)]);
        exception.Log.Count(x => x.Message.Contains("POST https://lastpass.com/login.php")).ShouldBe(4);
        exception.Log.ShouldAllBe(x => !x.Message.Contains(keyHash));
    }

    [Fact]
    public async Task OpenVault_does_not_retry_bad_credentials()
    {
        // Arrange
        var flow = new RestFlow().Get(RegularLoginResponse).Post("<response><error cause='password_invalid' /></response>");

        // Act
        await Should.ThrowAsync<BadCredentialsException>(() => OpenRetryVault(flow, TestContext.Current.CancellationToken));

        // Assert
        flow.RequestCount.ShouldBe(2);
        flow.Delays.ShouldBeEmpty();
    }

    [Fact]
    public async Task IsSsoAccount_does_not_retry_nontransient_failure()
    {
        // Arrange
        var flow = new RestFlow().Get("unavailable", HttpStatusCode.InternalServerError);

        // Act
        await Should.ThrowAsync<InternalErrorException>(() => Client.IsSsoAccount(Username, flow, TestContext.Current.CancellationToken));

        // Assert
        flow.RequestCount.ShouldBe(1);
        flow.Delays.ShouldBeEmpty();
    }

    [Fact]
    public async Task OpenVault_retries_duo_status()
    {
        // Arrange
        var flow = new RestFlow()
            .Get(RegularLoginResponse)
            .Post(IterationResponse)
            .Post(DuoV4RequiredResponse)
            .Duo()
            .Post("unavailable", HttpStatusCode.ServiceUnavailable)
            .ExpectUrl("/lmiapi/duo/status")
            .Post(RestFlowDuoExtensions.LmiapiDuoResponse)
            .ExpectUrl("/lmiapi/duo/status")
            .Post(OkResponseValidPrivateKey)
            .Get(BlobBase64)
            .Post("");

        // Act
        var accounts = await OpenRetryVault(flow, TestContext.Current.CancellationToken, ui: GetWaitingForOobUi());

        // Assert
        accounts.ShouldNotBeEmpty();
        flow.RequestCount.ShouldBe(14);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    [Fact]
    public async Task OpenVault_stops_when_retry_wait_is_canceled()
    {
        // Arrange
        using var cts = new CancellationTokenSource();
        var flow = new CancelingRetryFlow(cts);
        flow.Get(RegularLoginResponse).Post("unavailable", HttpStatusCode.ServiceUnavailable);

        // Act
        var exception = await Should.ThrowAsync<OperationCanceledException>(() => OpenRetryVault(flow, cts.Token));

        // Assert
        exception.CancellationToken.ShouldBe(cts.Token);
        flow.RequestCount.ShouldBe(2);
        flow.Delays.ShouldBe([TimeSpan.FromMilliseconds(500)]);
    }

    //
    // Helpers
    //

    private Task<Account[]> OpenRetryVault(RestFlow flow, CancellationToken cancellationToken, bool logging = false, IAsyncUi? ui = null) =>
        Client.OpenVault(Username, Password, ClientInfo, ui, flow, new ParserOptions { LoggingEnabled = logging }, null, cancellationToken);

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
