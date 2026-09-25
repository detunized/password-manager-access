// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.ProtonPass;

internal static class Challenge
{
    public static Dictionary<string, object> CreatePayload(bool forLogin) =>
        new() { ["pass-android-v4-challenge-0"] = CreateDeviceFrame(forLogin, TimeZoneInfo.Local, DateTimeOffset.UtcNow) };

    internal static Dictionary<string, object> CreateDeviceFrame(bool forLogin, TimeZoneInfo timeZone, DateTimeOffset now)
    {
        // Android sends a device-only frame when there are no UI interaction frames
        var frame = new Dictionary<string, object>
        {
            ["v"] = "2.0.7",
            ["appLang"] = "en",
            ["timezone"] = GetIanaTimeZoneId(timeZone, now.Year),
            ["deviceName"] = HashDeviceModel(model: "Pixel 9", brand: "google", device: "tokay"),
            ["regionCode"] = "US",
            ["timezoneOffset"] = -(int)timeZone.GetUtcOffset(now).TotalMinutes,
            ["isJailbreak"] = false,
            ["preferredContentSize"] = "1.0",
            // Decimal keeps the trailing ".0" that Kotlin writes for whole doubles
            ["storageCapacity"] = 128.0m,
            ["isDarkmodeOn"] = false,
            ["keyboards"] = new[] { "com.google.android.inputmethod.latin", "com.google.android.googlequicksearchbox" },
        };

        // Only the polymorphic login frame has a type discriminator, and Android sends it first
        if (forLogin)
            return new Dictionary<string, object> { ["type"] = "me.proton.core.challenge.data.frame.ChallengeFrame.Device" }.MergeCopy(frame);

        return frame;
    }

    // Android sends IANA names, which Windows doesn't use, so pick a common zone with the same offsets.
    // The January and July offsets together capture daylight saving time and the hemisphere.
    internal static string GetIanaTimeZoneId(TimeZoneInfo timeZone, int year)
    {
        var january = timeZone.GetUtcOffset(new DateTimeOffset(year, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalHours;
        var july = timeZone.GetUtcOffset(new DateTimeOffset(year, 7, 1, 0, 0, 0, TimeSpan.Zero)).TotalHours;

        // Rare zones, like Nepal or Newfoundland, get the default
        return TimeZonesByOffsets.GetOrDefault((january, july), "Etc/UTC");
    }

    internal static long HashDeviceModel(string model, string brand, string device)
    {
        long hash = 0;
        long coefficient = 1;
        foreach (var b in $"{model}/{brand} {device}".ToBytes())
        {
            // Kotlin bytes are signed
            hash += (sbyte)b * coefficient;
            coefficient = coefficient * 7 % 100_000_007;
        }

        return hash;
    }

    //
    // Data
    //

    // Common zones keyed by their UTC offsets in hours in January and July
    internal static readonly Dictionary<(double January, double July), string> TimeZonesByOffsets =
        new()
        {
            [(-10, -10)] = "Pacific/Honolulu",
            [(-9, -8)] = "America/Anchorage",
            [(-8, -7)] = "America/Los_Angeles",
            [(-7, -7)] = "America/Phoenix",
            [(-7, -6)] = "America/Denver",
            [(-6, -6)] = "America/Mexico_City",
            [(-6, -5)] = "America/Chicago",
            [(-5, -5)] = "America/Bogota",
            [(-5, -4)] = "America/New_York",
            [(-4, -4)] = "America/Puerto_Rico",
            [(-4, -3)] = "America/Halifax",
            [(-3, -4)] = "America/Santiago",
            [(-3, -3)] = "America/Sao_Paulo",
            [(0, 0)] = "Atlantic/Reykjavik",
            [(0, 1)] = "Europe/London",
            [(1, 1)] = "Africa/Lagos",
            [(1, 2)] = "Europe/Berlin",
            [(2, 2)] = "Africa/Johannesburg",
            [(2, 3)] = "Europe/Kyiv",
            [(3, 3)] = "Europe/Istanbul",
            [(4, 4)] = "Asia/Dubai",
            [(5, 5)] = "Asia/Karachi",
            [(5.5, 5.5)] = "Asia/Kolkata",
            [(6, 6)] = "Asia/Dhaka",
            [(7, 7)] = "Asia/Bangkok",
            [(8, 8)] = "Asia/Shanghai",
            [(9, 9)] = "Asia/Tokyo",
            [(10, 10)] = "Australia/Brisbane",
            [(11, 10)] = "Australia/Sydney",
            [(13, 12)] = "Pacific/Auckland",
        };
}
