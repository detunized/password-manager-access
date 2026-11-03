// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace PasswordManagerAccess.Common;

internal static class JsonOptions
{
    // Trimmed apps turn the reflection based System.Text.Json off by default, an explicit resolver keeps it working
    public static readonly JsonSerializerOptions Default = Create();

    internal static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions { TypeInfoResolver = new DefaultJsonTypeInfoResolver() };
        options.MakeReadOnly();
        return options;
    }
}
