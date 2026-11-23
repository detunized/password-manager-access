// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

public class SecretTest
{
    [Fact]
    public void Implicit_conversion_keeps_value()
    {
        // Arrange
        Secret<string> secret = "password";

        // Act
        var value = secret.Value;

        // Assert
        value.ShouldBe("password");
    }

    [Fact]
    public void Implicit_conversion_from_null_returns_null()
    {
        // Arrange
        string? value = null;

        // Act
        Secret<string>? secret = value;

        // Assert
        secret.ShouldBeNull();
    }

    [Fact]
    public void ToString_masks_value()
    {
        // Arrange
        Secret<string> secret = "password";

        // Act
        var text = secret.ToString();

        // Assert
        text.ShouldBe("***");
    }

    [Fact]
    public void ToString_of_record_masks_secret_property()
    {
        // Arrange
        var record = new Login { Username = "username", Password = "password" };

        // Act
        var text = record.ToString();

        // Assert
        text.ShouldBe("Login { Username = username, Password = *** }");
    }

    [Fact]
    public void String_interpolation_masks_value()
    {
        // Arrange
        Secret<string> secret = "password";

        // Act
        var text = $"Password: {secret}";

        // Assert
        text.ShouldBe("Password: ***");
    }

    [Fact]
    public void Equals_compares_strings_by_value()
    {
        // Arrange
        Secret<string> a = "password";
        Secret<string> b = "pass" + "word";
        Secret<string> c = "other";

        // Act
        var same = a.Equals(b);
        var different = a.Equals(c);

        // Assert
        same.ShouldBeTrue();
        different.ShouldBeFalse();
        a.GetHashCode().ShouldBe(b.GetHashCode());
    }

    [Fact]
    public void Equals_compares_byte_arrays_by_content()
    {
        // Arrange
        Secret<byte[]> a = new byte[] { 1, 2, 3 };
        Secret<byte[]> b = new byte[] { 1, 2, 3 };
        Secret<byte[]> c = new byte[] { 1, 2, 4 };

        // Act
        var same = a.Equals(b);
        var different = a.Equals(c);

        // Assert
        same.ShouldBeTrue();
        different.ShouldBeFalse();
        a.GetHashCode().ShouldBe(b.GetHashCode());
    }

    [Fact]
    public void Equality_operators_compare_by_value()
    {
        // Arrange
        // Built at runtime, so the strings are different instances
        Secret<string> a = new string('x', 8);
        Secret<string> b = new string('x', 8);
        Secret<string> c = new string('y', 8);
        Secret<string>? none = null;

        // Act/Assert
        (a == b).ShouldBeTrue();
        (a != b).ShouldBeFalse();
        (a == c).ShouldBeFalse();
        (a != c).ShouldBeTrue();
        (a == none).ShouldBeFalse();
        (none == a).ShouldBeFalse();
        (a != none).ShouldBeTrue();
        (none == null).ShouldBeTrue();
        (none != null).ShouldBeFalse();
        (new Secret<byte[]>([1, 2, 3]) == new Secret<byte[]>([1, 2, 3])).ShouldBeTrue();
    }

    [Fact]
    public void Records_with_equal_secrets_are_equal()
    {
        // Arrange
        var a = new Login { Username = "username", Password = "password" };
        var b = new Login { Username = "username", Password = "password" };

        // Act
        var equal = a == b;

        // Assert
        equal.ShouldBeTrue();
    }

    //
    // Data
    //

    private record Login
    {
        public required string Username { get; init; }
        public required Secret<string> Password { get; init; }
    }
}
