// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.OnePassword;

// TODO: Do we need this public?
public enum Platform
{
    Windows,
    Mac,
    Linux,
}

internal record ClientInfo
{
    public required string ClientName { get; init; }
    public required string ClientVersion { get; init; }
    public required string UserAgent { get; init; }
    public required string OpUserAgent { get; init; }
    public required string AppName { get; init; }
    public required string AppVersion { get; init; }
    public required string DeviceUuid { get; init; }

    public string ClientId => $"{ClientName}/{ClientVersion}";

    public static ClientInfo ForDesktop(AppInfo app, string deviceUuid) => ForDesktop(app, deviceUuid, DetectPlatform());

    public static ClientInfo ForDesktop(AppInfo app, string deviceUuid, Platform platform)
    {
        var template = platform switch
        {
            Platform.Mac => DesktopMac,
            Platform.Linux => DesktopLinux,
            _ => DesktopWindows,
        };

        return template with
        {
            OpUserAgent = string.Format(template.OpUserAgent, deviceUuid),
            AppName = app.Name,
            AppVersion = app.Version,
            DeviceUuid = deviceUuid,
        };
    }

    public static ClientInfo ForCli(AppInfo app, string deviceUuid) => ForCli(app, deviceUuid, DetectPlatform());

    public static ClientInfo ForCli(AppInfo app, string deviceUuid, Platform platform)
    {
        var template = platform switch
        {
            Platform.Mac => CliMac,
            Platform.Linux => CliLinux,
            _ => CliWindows,
        };

        return template with
        {
            OpUserAgent = string.Format(template.OpUserAgent, deviceUuid),
            AppName = app.Name,
            AppVersion = app.Version,
            DeviceUuid = deviceUuid,
        };
    }

    // Minimal desktop client info for requests that don't need app or device context (e.g. SSO check)
    internal static ClientInfo ForDesktop() => ForDesktop(new AppInfo { Name = "", Version = "" }, "");

    //
    // Platform templates (OpUserAgent uses {0} as a placeholder for deviceUuid)
    //

    // 1Password for Windows 8.12.10
    // April 7 2026
    // https://releases.1password.com/windows/stable/#1password-for-windows-8.12.10
    // https://releases.1password.com/mac/stable/#1password-for-mac-8.12.10
    // https://releases.1password.com/linux/stable/#1password-for-linux-8.12.10
    private const string DesktopVersion = "81210036";
    private const string DesktopHttpLib = "reqwest|0.12.24";

    // 1Password CLI 2.33.1
    // March 24 2026
    // https://releases.1password.com/developers/cli/#1password-cli-2.33.1
    private const string CliVersion = "2330101";
    private const string CliHttpLib = "net/http|go1.25.7";

    private static ClientInfo DesktopTemplate(string os, string opCode, string osSuffix) =>
        new()
        {
            ClientName = $"1Password for {os}",
            ClientVersion = DesktopVersion,
            UserAgent = $"1Password for {os}/{DesktopVersion}",
            OpUserAgent = $"1|{opCode}|{DesktopVersion}|{{0}}|||{DesktopHttpLib}|{osSuffix}",
            AppName = "",
            AppVersion = "",
            DeviceUuid = "",
        };

    private static ClientInfo CliTemplate(string osTag, string opSuffix) =>
        new()
        {
            ClientName = "1Password CLI",
            ClientVersion = CliVersion,
            UserAgent = $"1Password CLI/{CliVersion} ({osTag})",
            OpUserAgent = $"1|C|{CliVersion}|{{0}}|||{CliHttpLib}|{opSuffix}",
            AppName = "",
            AppVersion = "",
            DeviceUuid = "",
        };

    private static readonly ClientInfo DesktopMac = DesktopTemplate("Mac", "M", "MacOSX|26.3.1|aarch64");
    private static readonly ClientInfo DesktopWindows = DesktopTemplate("Windows", "W", "Windows|25H2 11.0.26200|x86_64");
    private static readonly ClientInfo DesktopLinux = DesktopTemplate("Linux", "L", "Linux|Ubuntu 24.04|x86_64");

    private static readonly ClientInfo CliMac = CliTemplate("darwin", "MacOSX|26.3.1|arm64");
    private static readonly ClientInfo CliWindows = CliTemplate("windows", "Windows|10.0.26200.7840|amd64");
    private static readonly ClientInfo CliLinux = CliTemplate("linux", "Linux|24.04|amd64");

    internal static Platform DetectPlatform()
    {
        if (System.OperatingSystem.IsMacOS())
            return Platform.Mac;
        if (System.OperatingSystem.IsLinux())
            return Platform.Linux;

        // We default to Windows on all platforms including iOS and Android
        // TODO: See if we need special handling for the mobile platforms
        return Platform.Windows;
    }
}
