// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.OnePassword;

internal record ClientIdentity
{
    public required string ClientName { get; init; }
    public required string ClientVersion { get; init; }
    public string ClientId => $"{ClientName}/{ClientVersion}";
    public required string UserAgent { get; init; }
    public required string OpUserAgent { get; init; }
}
