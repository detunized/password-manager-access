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

    // Template for the Op-User-Agent header. Use {0} for the device UUID placeholder.
    public required string OpUserAgentTemplate { get; init; }

    public string GetOpUserAgent(string deviceUuid) => string.Format(OpUserAgentTemplate, deviceUuid);
}

internal record ClientInfo(ClientIdentity Identity, AppInfo App);
