// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using PasswordManagerAccess.Bitwarden;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public class ClientInfoTest
{
    [Fact]
    public void ClientInfoApi_ToString_hides_secrets()
    {
        // Arrange
        var clientInfo = new ClientInfoApi
        {
            ClientId = "client-id",
            ClientSecret = "secret-client-secret",
            Password = "secret-password",
        };

        // Act
        var text = clientInfo.ToString();

        // Assert
        text.ShouldNotContain("secret-");
        text.ShouldContain("ClientId = client-id");
    }
}
