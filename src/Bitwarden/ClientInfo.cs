// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.Bitwarden;

public record ApiKeyCredentials
{
    public required string ClientId { get; init; }
    public required string ClientSecret { get; init; }
    public required string Password { get; init; }

    // Base URL for the Bitwarden API. Defaults to the US region.
    public string BaseUrl { get; init; } = Client.DefaultBaseUlr;
}
