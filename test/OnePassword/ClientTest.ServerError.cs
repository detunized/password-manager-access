// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Net;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.OnePassword;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.OnePassword;

public partial class ClientTest
{
    [Theory]
    [InlineData("""{"errorCode":102,"errorMessage":"Invalid credentials"}""", typeof(BadCredentialsException), "is incorrect")]
    [InlineData("""{"errorCode":117,"errorMessage":"Item missing"}""", typeof(Client.NotFoundException), "'Item missing'")]
    [InlineData("""{"errorCode":105,"errorMessage":"Oops"}""", typeof(InternalErrorException), "error code 105 and the message 'Oops'")]
    [InlineData("""{"errorCode":117,"errorMessage":"Item missing","reason":{}}""", typeof(Client.NotFoundException), "'Item missing'")]
    [InlineData("""{"errorCode":117,"errorMessage":"Item missing","reason":"denied"}""", typeof(Client.NotFoundException), "'Item missing'")]
    [InlineData("""{"errorCode":117,"errorMessage":null}""", typeof(Client.NotFoundException), "not found: ''")]
    [InlineData("""{"errorCode":102,"errorMessage":"\uD800","reason":"denied"}""", typeof(InternalErrorException), "failure reason: 'denied'")]
    [InlineData("""{"reason":"deprecated"}""", typeof(InternalErrorException), "failure reason: 'deprecated'")]
    [InlineData("""{"reason":"deprecated","errorCode":"102"}""", typeof(InternalErrorException), "failure reason: 'deprecated'")]
    [InlineData(
        """{"errorCode":"102","errorMessage":"Invalid credentials","reason":"deprecated"}""",
        typeof(InternalErrorException),
        "failure reason: 'deprecated'"
    )]
    public void ParseServerError_returns_error(string response, Type type, string message)
    {
        // Act
        var error = Client.ParseServerError(response.ToBytes());

        // Assert
        error.ShouldBeOfType(type);
        error.Message.ShouldContain(message);
    }

    [Theory]
    [InlineData("""{"errorCode":102,"errorMessage":"Authentication required"}""", typeof(BadCredentialsException), "incorrect")]
    [InlineData("""{"reason":"deprecated"}""", typeof(InternalErrorException), "failure reason: 'deprecated'")]
    [InlineData("""{"reason":"Accès refusé"}""", typeof(InternalErrorException), "failure reason: 'Accès refusé'")]
    [InlineData("not json", typeof(InternalErrorException), "HTTP status: BadRequest")]
    [InlineData(null, typeof(InternalErrorException), "HTTP status: BadRequest")]
    public void MakeError_parses_error_response(string? content, Type type, string message)
    {
        // Arrange
        var response = new RestResponse<string> { StatusCode = HttpStatusCode.BadRequest, Content = content! };

        // Act
        var error = Client.MakeError(response);

        // Assert
        error.ShouldBeOfType(type);
        error.Message.ShouldContain(message);
    }

    [Fact]
    public void DecryptResponse_throws_server_error_with_invalid_utf8_message()
    {
        // Arrange
        var key = new AesKey("key", new byte[32]);
        var encrypted = key.Encrypt(UtilTest.InvalidUtf8Json("{\"errorCode\":102,\"errorMessage\":\"", "\"}"));

        // Act/Assert
        Should.Throw<BadCredentialsException>(() => Client.DecryptResponse<Model.Mfa>(encrypted.ToModel(), key));
    }

    [Fact]
    public void DecryptResponse_replaces_invalid_utf8_in_response()
    {
        // Arrange
        var key = new AesKey("key", new byte[32]);
        var encrypted = key.Encrypt(UtilTest.InvalidUtf8Json("{\"title\":\"a", "b\"}"));

        // Act
        var overview = Client.DecryptResponse<Model.VaultItemOverview>(encrypted.ToModel(), key);

        // Assert
        overview.Title.ShouldBe("a\uFFFDb");
    }

    [Theory]
    [InlineData("""{"uuid":"wm3uxq4xsmb4mghxw6o3s7zrem","items":[{"errorCode":102,"reason":"nested"}]}""")]
    [InlineData("""{"reason":""}""")]
    [InlineData("""{"errorMessage":"No code"}""")]
    [InlineData("""{"errorCode":0}""")]
    [InlineData("""{"errorCode":102,"errorMessage":5}""")]
    [InlineData("""{"reason":null}""")]
    [InlineData("""{"reason":"\uD800"}""")]
    [InlineData("""{"errorCode":"102"}""")]
    [InlineData("""[]""")]
    [InlineData("null")]
    [InlineData("")]
    public void ParseServerError_returns_null_when_there_is_no_error(string response)
    {
        // Act
        var error = Client.ParseServerError(response.ToBytes());

        // Assert
        error.ShouldBeNull();
    }
}
