// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.ZohoVault;

public record Credentials
{
    public required string Username { get; init; }
    public required string Password { get; init; }
    public required string Passphrase { get; init; }
}

public record OAuthCredentials
{
    public required Region Region { get; init; }
    public required string Passphrase { get; init; }
}
