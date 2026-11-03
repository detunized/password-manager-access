// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Text.Json;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.ProtonPass;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.ProtonPass;

public class ChallengeTest
{
    [Fact]
    public void CreateDeviceFrame_serializes_exactly_like_the_Android_client()
    {
        // Arrange
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Europe/Berlin");
        var now = new DateTimeOffset(2026, 9, 25, 12, 0, 0, TimeSpan.Zero);

        // Act
        var json = JsonSerializer.Serialize(Challenge.CreateDeviceFrame(true, zone, now), JsonOptions.Default);

        // Assert
        json.ShouldBe(
            """{"type":"me.proton.core.challenge.data.frame.ChallengeFrame.Device","v":"2.0.7","appLang":"en","timezone":"Europe/Berlin","deviceName":75831501258,"regionCode":"US","timezoneOffset":-120,"isJailbreak":false,"preferredContentSize":"1.0","storageCapacity":128.0,"isDarkmodeOn":false,"keyboards":["com.google.android.inputmethod.latin","com.google.android.googlequicksearchbox"]}"""
        );
    }

    [Fact]
    public void HashDeviceModel_matches_Proton_deviceModelName()
    {
        // Act
        var hash = Challenge.HashDeviceModel("ONEPLUS A6013", "OnePlus", "OnePlus6T");

        // Assert
        // Captured from Proton Pass on a OnePlus 6T
        hash.ShouldBe(119279488180);
    }
}
