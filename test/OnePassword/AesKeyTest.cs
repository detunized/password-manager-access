// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using PasswordManagerAccess.Common;
using PasswordManagerAccess.OnePassword;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.OnePassword;

public class AesKeyTest
{
    [Fact]
    public void Decrypt_decrypts_encrypted_data()
    {
        // Arrange
        var key = new AesKey("id", new byte[32]);
        var encrypted = key.Encrypt("secret".ToBytes(), new byte[12]);

        // Act
        var decrypted = key.Decrypt(encrypted);

        // Assert
        decrypted.ShouldBe("secret".ToBytes());
    }

    [Fact]
    public void Decrypt_throws_on_tampered_ciphertext()
    {
        // Arrange
        var key = new AesKey("id", new byte[32]);
        var encrypted = key.Encrypt("secret".ToBytes(), new byte[12]);
        encrypted.Ciphertext[0]++;

        // Act
        var act = () => key.Decrypt(encrypted);

        // Assert
        act.ShouldThrow<InternalErrorException>().Message.ShouldContain("Tag doesn't match");
    }

    [Fact]
    public void Decrypt_decrypts_with_associated_data()
    {
        // Arrange
        var key = new AesKey("id", new byte[32]);
        var encrypted = key.Encrypt("secret".ToBytes(), new byte[12], "adata".ToBytes());

        // Act
        var decrypted = key.Decrypt(encrypted, "adata".ToBytes());

        // Assert
        decrypted.ShouldBe("secret".ToBytes());
    }

    [Fact]
    public void Decrypt_throws_on_mismatching_associated_data()
    {
        // Arrange
        var key = new AesKey("id", new byte[32]);
        var encrypted = key.Encrypt("secret".ToBytes(), new byte[12], "adata".ToBytes());

        // Act
        var act = () => key.Decrypt(encrypted, "other".ToBytes());

        // Assert
        act.ShouldThrow<InternalErrorException>().Message.ShouldContain("Tag doesn't match");
    }

    [Fact]
    public void Decrypt_throws_on_missing_iv()
    {
        // Arrange
        var key = new AesKey("id", new byte[32]);
        var encrypted = key.Encrypt("secret".ToBytes(), new byte[12]) with { Iv = null! };

        // Act
        var act = () => key.Decrypt(encrypted);

        // Assert
        act.ShouldThrow<InternalErrorException>().Message.ShouldContain("IV is missing");
    }
}
