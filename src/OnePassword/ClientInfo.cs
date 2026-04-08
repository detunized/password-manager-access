// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.OnePassword;

internal record ClientInfo
{
    public required string ClientName { get; init; }
    public required string ClientVersion { get; init; }
    public string ClientId => $"{ClientName}/{ClientVersion}";
    public required string UserAgent { get; init; }
    public required string OpUserAgentTemplate { get; init; }
    public required string AppName { get; init; }
    public required string AppVersion { get; init; }
    public required string DeviceUuid { get; init; }

    public string OpUserAgent => string.Format(OpUserAgentTemplate, DeviceUuid);

    public static ClientInfo ForDesktop(Credentials credentials, AppInfo app) =>
        new()
        {
            ClientName = "1Password for Mac",
            ClientVersion = "81208026",
            UserAgent = "1Password for Mac/81208026",
            OpUserAgentTemplate = "1|M|81208026|{0}|||reqwest|0.12.24|MacOSX|26.3.1|aarch64",
            AppName = app.Name,
            AppVersion = app.Version,
            DeviceUuid = credentials.DeviceUuid,
        };

    public static ClientInfo ForCli(Credentials credentials, AppInfo app) =>
        new()
        {
            ClientName = "1Password CLI",
            ClientVersion = "2330001",
            UserAgent = "1Password CLI/2330001 (darwin)",
            OpUserAgentTemplate = "1|C|2330001|{0}|||net/http|go1.25.7|MacOSX|26.3.1|arm64",
            AppName = app.Name,
            AppVersion = app.Version,
            DeviceUuid = credentials.DeviceUuid,
        };

    // Minimal desktop client info for requests that don't need app or device context (e.g. SSO check)
    internal static ClientInfo ForDesktop() =>
        new()
        {
            ClientName = "1Password for Mac",
            ClientVersion = "81208026",
            UserAgent = "1Password for Mac/81208026",
            OpUserAgentTemplate = "1|M|81208026|{0}|||reqwest|0.12.24|MacOSX|26.3.1|aarch64",
            AppName = "",
            AppVersion = "",
            DeviceUuid = "",
        };
}
