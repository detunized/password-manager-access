// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using PasswordManagerAccess.Duo;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Duo;

public class BrowserTest
{
    [Theory]
    [InlineData(nameof(Browser.Platform.Windows), "(Windows NT 10.0; Win64; x64)")]
    [InlineData(nameof(Browser.Platform.Mac), "(Macintosh; Intel Mac OS X 10_15_7)")]
    [InlineData(nameof(Browser.Platform.Linux), "(X11; Linux x86_64)")]
    [InlineData(nameof(Browser.Platform.Android), "(Linux; Android 10; K)")]
    public void GetUserAgent_returns_chrome_for_platform(string platform, string os)
    {
        // Act
        var userAgent = Browser.GetUserAgent(Enum.Parse<Browser.Platform>(platform));

        // Assert
        userAgent.ShouldStartWith($"Mozilla/5.0 {os} AppleWebKit/537.36 (KHTML, like Gecko) ");
        userAgent.ShouldContain($" Chrome/{Browser.ChromeMajorVersion}.0.0.0 ");
        userAgent.ShouldEndWith("Safari/537.36");
    }

    [Fact]
    public void GetUserAgent_returns_mobile_chrome_for_android()
    {
        // Act
        var userAgent = Browser.GetUserAgent(Browser.Platform.Android);

        // Assert
        userAgent.ShouldEndWith(" Mobile Safari/537.36");
    }

    [Fact]
    public void GetUserAgent_returns_chrome_for_ios()
    {
        // Act
        var userAgent = Browser.GetUserAgent(Browser.Platform.Ios);

        // Assert
        userAgent.ShouldBe(
            $"Mozilla/5.0 (iPhone; CPU iPhone OS {Browser.IosVersion} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                + $"CriOS/{Browser.ChromeIosVersion} Mobile/15E148 Safari/604.1"
        );
    }

    [Fact]
    public void ChromeIosVersion_matches_major_version()
    {
        // Act
        var major = Browser.ChromeIosVersion.Split('.')[0];

        // Assert
        major.ShouldBe(Browser.ChromeMajorVersion);
    }

    [Fact]
    public void DetectPlatform_returns_current_platform()
    {
        // Arrange
        // Tests run on the desktop or in the browser (WebAssembly). The browser has no OS, so it falls back to Windows.
        var expected =
            OperatingSystem.IsMacOS() ? Browser.Platform.Mac
            : OperatingSystem.IsLinux() ? Browser.Platform.Linux
            : Browser.Platform.Windows;

        // Act
        var platform = Browser.DetectPlatform();

        // Assert
        platform.ShouldBe(expected);
    }

    [Fact]
    public void Headers_contain_user_agent_for_current_platform()
    {
        // Act
        var headers = Browser.Headers;

        // Assert
        headers["User-Agent"].ShouldBe(Browser.GetUserAgent(Browser.DetectPlatform()));
    }
}
