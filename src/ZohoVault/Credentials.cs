// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.ZohoVault;

public record Credentials
{
    public required string Username { get; init; }
    public required string Password { get; init; }
    public required string Passphrase { get; init; }

    // Optional. The lookup endpoint redirects to the user's actual data center anyway, but
    // starting from the right region saves a round trip and one extra CAPTCHA prompt.
    public Region Region { get; init; } = Region.Us;
}

public record OAuthCredentials
{
    public required Region Region { get; init; }
    public required string Passphrase { get; init; }
}

// OAuth 2.0 Self Client (Client-Credentials grant). The user registers a Self Client in Zoho's
// API console (https://api-console.zoho.{tld}/) and copies the client id / secret here. The
// exchange is fully headless: no browser, no TOTP, no refresh token. Access tokens expire in
// ~1 h and are re-exchanged from the client id / secret on demand.
public record SelfClientCredentials
{
    public required string ClientId { get; init; }
    public required string ClientSecret { get; init; }
    public required Region Region { get; init; }
    public required string Passphrase { get; init; }
}
