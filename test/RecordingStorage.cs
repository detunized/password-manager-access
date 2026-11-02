// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.Test;

// Records the order of writes and can fail writing one key
internal sealed class RecordingStorage(Dictionary<string, string> values, string? failingKey = null) : IAsyncSecureStorage
{
    public Dictionary<string, string> Values { get; } = new(values);
    public List<string> Writes { get; } = [];

    public Task<string?> LoadString(string name, CancellationToken cancellationToken) =>
        Task.FromResult(Values.TryGetValue(name, out var value) ? value : null);

    public Task StoreString(string name, string? value, CancellationToken cancellationToken)
    {
        if (name == failingKey)
            throw new IOException("Storage failure");

        Writes.Add(name);
        if (value == null)
            Values.Remove(name);
        else
            Values[name] = value;

        return Task.CompletedTask;
    }
}
