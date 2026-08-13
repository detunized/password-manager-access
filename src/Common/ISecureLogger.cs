// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace PasswordManagerAccess.Common;

public readonly record struct LogEntry(DateTime Timestamp, string Tag, string Message);

public interface ISecureLogger
{
    void Log(LogEntry entry);
}

//
// Internal
//

internal interface ISimpleLogger : ISecureLogger
{
    void Log(string message);
}

internal interface ICensoredLogger : ISimpleLogger
{
    void AddFilter(string filter);
}

internal class NullLogger : ISecureLogger
{
    public void Log(LogEntry entry) { }
}

internal class TaggedLogger(string tag, ISecureLogger logger) : ICensoredLogger
{
    public string Tag { get; } = tag;
    public ISecureLogger Logger { get; } = logger;
    public List<LogEntry> Entries { get; } = [];

    private readonly HashSet<string> _textFilters = [];
    private readonly HashSet<Regex> _regexFilters = [];

    //
    // ISecureLogger implementation
    //

    public void Log(LogEntry entry)
    {
        var censored = entry with { Message = Censor(entry.Message) };
        Entries.Add(censored);
        Logger.Log(censored);
    }

    //
    // ISimpleLogger implementation
    //

    public void Log(string message) => Log(new LogEntry(DateTime.UtcNow, Tag, message));

    //
    // ICensoredLogger implementation
    //

    public void AddFilter(string filter)
    {
        if (filter.Length == 0)
            return;

        _textFilters.Add(filter);
    }

    public void AddFilter(Regex filter)
    {
        if (filter.IsMatch(""))
            return;

        _regexFilters.Add(filter);
    }

    public void AddRegexFilter(string filter) => AddFilter(new Regex(filter, RegexOptions.IgnoreCase));

    //
    // Internal
    //

    internal string Censor(string message)
    {
        foreach (var filter in _textFilters)
        {
            var start = 0;
            while (true)
            {
                var index = message.IndexOf(filter, start, StringComparison.OrdinalIgnoreCase);
                if (index == -1)
                    break;

                var masked = Mask(message.Substring(index, filter.Length));
                message = message.Remove(index, filter.Length).Insert(index, masked);
                start = index + filter.Length;
            }
        }

        foreach (var filter in _regexFilters)
            message = filter.Replace(message, m => Mask(m.Value));

        return message;
    }

    // Replaces the middle of a value with '*', keeping a few characters at each end so a censored
    // entry stays identifiable in the logs. Short values are fully masked so nothing meaningful leaks.
    internal static string Mask(string value)
    {
        const int edge = 3;

        if (value.Length <= 2 * edge + 2)
            return new string('*', value.Length);

        return value.Substring(0, edge) + new string('*', value.Length - 2 * edge) + value.Substring(value.Length - edge);
    }
}
