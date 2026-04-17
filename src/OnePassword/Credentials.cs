// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.OnePassword;

public record Credentials
{
    public required string Username { get; init; }
    public required string Password { get; init; }
    public required string AccountKey { get; init; }
    public required string Domain { get; init; }
    public required string DeviceUuid { get; init; }

    //
    // Internal
    //

    // TODO: Convert to bytes
    internal string? SrpX { get; set; }
    internal AesKey? Key { get; set; }

    internal AccountKey ParsedAccountKey => _parsedAccountKey ??= OnePassword.AccountKey.Parse(AccountKey);
    private AccountKey? _parsedAccountKey;
}
