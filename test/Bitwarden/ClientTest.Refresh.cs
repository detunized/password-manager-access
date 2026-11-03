// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;
using PasswordManagerAccess.Bitwarden;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public partial class ClientTest
{
    [Theory]
    [InlineData(null, "existing-refresh-token")]
    [InlineData("replacement-refresh-token", "replacement-refresh-token")]
    public async Task RefreshAuthToken_keeps_or_replaces_refresh_token(string? replacementToken, string expectedToken)
    {
        // Arrange
        var storage = new MemoryStorage();
        var token = new Dictionary<string, object>
        {
            ["token_type"] = "Bearer",
            ["access_token"] = "renewed-access-token",
            ["expires_in"] = 3600,
        };
        if (replacementToken != null)
            token["refresh_token"] = replacementToken;

        var flow = new RestFlow { UseSystemJson = true }
            .Post(JsonSerializer.Serialize(token, JsonOptions.Default))
            .ExpectUrl(BaseUrl + "/identity/connect/token")
            .ExpectContent("refresh_token=existing-refresh-token");
        var rest = flow.ToRestClient(BaseUrl);
        var session = new Session([], new Profile([], [], []), storage, rest, flow) { RefreshToken = "existing-refresh-token" };

        // Act
        var refreshed = await Client.RefreshAuthToken(session, DefaultCt);

        // Assert
        refreshed.ShouldBeTrue();
        session.RefreshToken.ShouldBe(expectedToken);
        rest.DefaultHeaders["Authorization"].ShouldBe("Bearer renewed-access-token");
        var auth = ReadAuth(storage)!;
        auth.RefreshToken.ShouldBe(expectedToken);
        auth.AuthToken.ShouldBe("Bearer renewed-access-token");
    }
}
