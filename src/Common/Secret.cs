// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;

namespace PasswordManagerAccess.Common;

// A password, code or token that prints as *** in ToString, so it can't end up in a log or an exception message by
// accident. Apps assign the plain value through the implicit conversion; only the library reads it back. The debugger
// still shows the value.
[DebuggerDisplay("{Value}")]
public sealed class Secret<T>(T value) : IEquatable<Secret<T>>
    where T : notnull
{
    internal T Value { get; } = value;

    // A null value gives a null secret, so optional secrets stay null
    [return: NotNullIfNotNull(nameof(value))]
    public static implicit operator Secret<T>?(T? value) => value is null ? null : new(value);

    public override string ToString() => "***";

    // Structural, so secrets holding equal byte arrays are equal, like secrets holding equal strings
    public bool Equals(Secret<T>? other) => other is not null && StructuralComparisons.StructuralEqualityComparer.Equals(Value, other.Value);

    public override bool Equals(object? obj) => Equals(obj as Secret<T>);

    public override int GetHashCode() => StructuralComparisons.StructuralEqualityComparer.GetHashCode(Value);

    public static bool operator ==(Secret<T>? a, Secret<T>? b) => a?.Equals(b) ?? b is null;

    public static bool operator !=(Secret<T>? a, Secret<T>? b) => !(a == b);
}
