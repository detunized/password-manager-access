// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.Duo;

// Duo applies its device policies (allowed operating systems and browsers, out-of-date browser warnings)
// based on the User-Agent. Without one the access device shows up as "Unknown" and the login might be
// denied. We present ourselves as the current stable Chrome on the OS we're running on.
internal static class Browser
{
    public static IReadOnlyDictionary<string, string> Headers { get; } = MakeHeaders(DetectPlatform());

    internal enum Platform
    {
        Windows,
        Mac,
        Linux,
        Android,
        Ios,
    }

    internal static Platform DetectPlatform()
    {
        if (OperatingSystem.IsWindows())
            return Platform.Windows;

        // Mac Catalyst also reports itself as iOS, so it has to be checked first
        if (OperatingSystem.IsMacOS() || OperatingSystem.IsMacCatalyst())
            return Platform.Mac;

        if (OperatingSystem.IsIOS())
            return Platform.Ios;

        if (OperatingSystem.IsAndroid())
            return Platform.Android;

        if (OperatingSystem.IsLinux())
            return Platform.Linux;

        // Windows is the most common platform, so it's the safest guess
        return Platform.Windows;
    }

    internal static Dictionary<string, string> MakeHeaders(Platform platform) => new() { ["User-Agent"] = GetUserAgent(platform) };

    // Since the User-Agent reduction Chrome reports only the major version and frozen OS versions on the
    // desktop and Android. Chrome on iOS uses the WebKit User-Agent with the full Chrome version.
    internal static string GetUserAgent(Platform platform) =>
        platform switch
        {
            Platform.Windows => $"Mozilla/5.0 (Windows NT 10.0; Win64; x64) {ChromeSuffix}",
            Platform.Mac => $"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) {ChromeSuffix}",
            Platform.Linux => $"Mozilla/5.0 (X11; Linux x86_64) {ChromeSuffix}",
            Platform.Android => $"Mozilla/5.0 (Linux; Android 10; K) {ChromeMobileSuffix}",
            Platform.Ios => $"Mozilla/5.0 (iPhone; CPU iPhone OS {IosVersion} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                + $"CriOS/{ChromeIosVersion} Mobile/15E148 Safari/604.1",
            _ => throw new InternalErrorException($"Unknown platform: {platform}"),
        };

    //
    // Data
    //

    // Keep these in sync with the latest stable Chrome. Duo can be configured to warn about or block
    // out-of-date browsers. The current versions are listed here:
    // https://versionhistory.googleapis.com/v1/chrome/platforms/win/channels/stable/versions
    // https://versionhistory.googleapis.com/v1/chrome/platforms/ios/channels/stable/versions
    internal const string ChromeMajorVersion = "157";
    internal const string ChromeIosVersion = "157.0.8103.37";
    internal const string IosVersion = "18_6";

    private const string ChromeSuffix = $"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ChromeMajorVersion}.0.0.0 Safari/537.36";
    private const string ChromeMobileSuffix = $"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ChromeMajorVersion}.0.0.0 Mobile Safari/537.36";
}
