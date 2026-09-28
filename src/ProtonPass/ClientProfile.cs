// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.ProtonPass;

// Everything that differs between the emulated clients. The login flow and the requests are shared.
internal sealed record ClientProfile
{
    public required LoginMode Mode { get; init; }

    // Identifies the client. Sent with every request.
    public required Dictionary<string, string> DefaultHeaders { get; init; }

    // Android sends a device fingerprint with the new session and the SRP login requests
    public required bool SendsChallenge { get; init; }

    public static ClientProfile For(LoginMode mode) =>
        mode switch
        {
            LoginMode.Android => Android,
            LoginMode.Cli => Cli,
            _ => throw new InternalErrorException($"Unknown login mode: {mode}"),
        };

    // Proton Pass Android app
    public static readonly ClientProfile Android =
        new()
        {
            Mode = LoginMode.Android,

            // Same order as the Android client
            DefaultHeaders = new()
            {
                ["X-Pm-Appversion"] = AndroidAppVersion,
                ["X-Pm-Locale"] = "en",
                ["User-Agent"] = AndroidUserAgent,
                ["Accept"] = "application/vnd.protonmail.v1+json",
            },
            SendsChallenge = true,
        };

    // Proton Pass CLI, see https://github.com/protonpass/pass-cli
    // The real CLI tags its account requests with the muon SDK, sends session creation and refresh with a higher
    // priority and without an SDK. We send the same SDK and priority with all requests to keep the protocol simple.
    public static readonly ClientProfile Cli =
        new()
        {
            Mode = LoginMode.Cli,

            // Same order as muon, the CLI HTTP client
            DefaultHeaders = new()
            {
                ["X-Pm-Appversion"] = CliAppVersion,
                ["X-Pm-Sdk-Versions"] = "muon@3.0.0",
                ["User-Agent"] = MakeCliUserAgent(),
                ["Accept-Language"] = "en-US,en;q=0.9",
                ["Priority"] = "u=4",
                ["X-Pm-Origin-Sdk"] = $"pass-cli@{CliVersion}",
            },
            SendsChallenge = false,
        };

    // The CLI describes the host OS as in pass-domain/src/os_info
    internal static string MakeCliUserAgent() => $"ProtonCli-pass/{CliVersion} ({GetCliOsDescription()})";

    internal static string GetCliOsDescription()
    {
        var version = Environment.OSVersion.Version;

        if (OperatingSystem.IsWindows())
            return $"Windows {version.Build}";

        if (OperatingSystem.IsMacOS())
            return $"Mac OS X {version.Major}.{version.Minor}.{Math.Max(version.Build, 0)}";

        if (OperatingSystem.IsLinux())
            return "Linux";

        return "Unknown";
    }

    //
    // Data
    //

    // Keep the version, User-Agent and Challenge.CreateDeviceFrame paired, as in the Proton Pass Android client.
    // Android builds the User-Agent from Build.BRAND, which is lowercase on Pixel phones.
    internal const string AndroidVersion = "1.40.3";
    internal const string AndroidAppVersion = $"android-pass@{AndroidVersion}";
    internal const string AndroidUserAgent = $"ProtonPass/{AndroidVersion} (Android 16; google Pixel 9)";

    // Proton Pass CLI 2.4.1 is built with muon 3.0.0
    internal const string CliVersion = "2.4.1";
    internal const string CliAppVersion = $"cli-pass@{CliVersion}";
}
