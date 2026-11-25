// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.IO;
using System.Security.Cryptography;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

public class AesBouncyCastleTest
{
    [Fact]
    public void CreateDecryptor_decrypts_openssl_ciphertext()
    {
        // Arrange
        using var aes = MakeAes(CipherMode.CBC, PaddingMode.PKCS7);

        // Act
        var plaintext = Run(aes.CreateDecryptor(), Ciphertext);

        // Assert
        plaintext.ShouldBe(Plaintext);
    }

    [NotInBrowserTheory("System AES is not available in the browser")]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 0)]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 1)]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 15)]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 16)]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 17)]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 1000)]
    [InlineData(CipherMode.CBC, PaddingMode.None, 16)]
    [InlineData(CipherMode.CBC, PaddingMode.None, 1024)]
    [InlineData(CipherMode.ECB, PaddingMode.PKCS7, 31)]
    [InlineData(CipherMode.ECB, PaddingMode.PKCS7, 32)]
    [InlineData(CipherMode.ECB, PaddingMode.None, 0)]
    [InlineData(CipherMode.ECB, PaddingMode.None, 48)]
    public void Transforms_match_system_aes(CipherMode mode, PaddingMode padding, int length)
    {
        // Arrange
        var plaintext = Crypto.RandomBytes(length);
        using var system = Aes.Create();
        system.Key = Key;
        system.IV = Iv;
        system.Mode = mode;
        system.Padding = padding;
        using var aes = MakeAes(mode, padding);

        // Act
        var ciphertext = Run(aes.CreateEncryptor(), plaintext);
        var decrypted = Run(aes.CreateDecryptor(), Run(system.CreateEncryptor(), plaintext));

        // Assert
        ciphertext.ShouldBe(Run(system.CreateEncryptor(), plaintext));
        decrypted.ShouldBe(plaintext);
    }

    // Kdbx AES-KDF works like this and ignores the returned count
    [NotInBrowserTheory("System AES is not available in the browser")]
    [InlineData(PaddingMode.None)]
    [InlineData(PaddingMode.PKCS7)]
    public void TransformBlock_encrypts_ecb_block_in_place(PaddingMode padding)
    {
        // Arrange
        var block = Crypto.RandomBytes(16);
        var expected = (byte[])block.Clone();
        using var system = Aes.Create();
        system.Key = Key;
        system.Mode = CipherMode.ECB;
        system.Padding = padding;
        using var systemEncryptor = system.CreateEncryptor();
        using var aes = MakeAes(CipherMode.ECB, padding);
        using var encryptor = aes.CreateEncryptor();

        // Act
        for (var i = 0; i < 3; i++)
        {
            encryptor.TransformBlock(block, 0, 16, block, 0).ShouldBe(16);
            systemEncryptor.TransformBlock(expected, 0, 16, expected, 0);
        }

        // Assert
        block.ShouldBe(expected);
    }

    [NotInBrowserTheory("System AES is not available in the browser")]
    [InlineData(PaddingMode.None)]
    [InlineData(PaddingMode.PKCS7)]
    public void TransformBlock_returns_same_counts_as_system_decryptor(PaddingMode padding)
    {
        // Arrange
        var ciphertext = Crypto.RandomBytes(64);
        using var system = Aes.Create();
        system.Key = Key;
        system.IV = Iv;
        system.Padding = padding;
        using var systemDecryptor = system.CreateDecryptor();
        using var aes = MakeAes(CipherMode.CBC, padding);
        using var decryptor = aes.CreateDecryptor();
        var output = new byte[64];
        var expected = new byte[64];

        // Act
        var first = decryptor.TransformBlock(ciphertext, 0, 32, output, 0);
        var second = decryptor.TransformBlock(ciphertext, 32, 32, output, first);

        // Assert
        first.ShouldBe(systemDecryptor.TransformBlock(ciphertext, 0, 32, expected, 0));
        second.ShouldBe(systemDecryptor.TransformBlock(ciphertext, 32, 32, expected, first));
        output.ShouldBe(expected);
    }

    [Fact]
    public void CreateDecryptor_returns_empty_plaintext_for_empty_ciphertext()
    {
        // Arrange
        using var aes = MakeAes(CipherMode.CBC, PaddingMode.PKCS7);

        // Act
        var plaintext = Run(aes.CreateDecryptor(), []);

        // Assert
        plaintext.ShouldBeEmpty();
    }

    [Fact]
    public void CreateDecryptor_throws_on_incorrect_padding()
    {
        // Arrange
        var ciphertext = (byte[])Ciphertext.Clone();
        ciphertext[^1] ^= 1;
        using var aes = MakeAes(CipherMode.CBC, PaddingMode.PKCS7);

        // Act/Assert
        Should.Throw<CryptographicException>(() => Run(aes.CreateDecryptor(), ciphertext));
    }

    [Fact]
    public void CreateDecryptor_throws_on_incomplete_block()
    {
        // Arrange
        using var aes = MakeAes(CipherMode.CBC, PaddingMode.PKCS7);

        // Act/Assert
        Should.Throw<CryptographicException>(() => Run(aes.CreateDecryptor(), Ciphertext[..^1]));
    }

    [Fact]
    public void CreateEncryptor_throws_on_invalid_key_size()
    {
        // Arrange
        using var aes = MakeAes(CipherMode.CBC, PaddingMode.PKCS7);

        // Act/Assert
        Should.Throw<CryptographicException>(() => aes.CreateEncryptor(new byte[20], Iv));
    }

    [Fact]
    public void CreateEncryptor_throws_on_missing_iv_in_cbc_mode()
    {
        // Arrange
        using var aes = MakeAes(CipherMode.CBC, PaddingMode.PKCS7);

        // Act/Assert
        Should.Throw<CryptographicException>(() => aes.CreateEncryptor(Key, null));
    }

    [Fact]
    public void CreateEncryptor_throws_on_unsupported_mode()
    {
        // Arrange
        using var aes = MakeAes(CipherMode.CFB, PaddingMode.PKCS7);

        // Act/Assert
        Should.Throw<CryptographicException>(() => aes.CreateEncryptor());
    }

    //
    // Helpers
    //

    private static AesBouncyCastle MakeAes(CipherMode mode, PaddingMode padding) =>
        new()
        {
            Key = Key,
            IV = Iv,
            Mode = mode,
            Padding = padding,
        };

    // Like Crypto.DecryptAes256, through a CryptoStream
    private static byte[] Run(ICryptoTransform transform, byte[] input)
    {
        using (transform)
        using (var stream = new CryptoStream(new MemoryStream(input, false), transform, CryptoStreamMode.Read))
            return stream.ReadAll(256);
    }

    //
    // Data
    //

    private static readonly byte[] Key = "39f394bd59d0cc1e2fe3db0d878f8f7702056fd16be7e8d57d64537fe1361a18".DecodeHex();
    private static readonly byte[] Iv = "605ba2015660383d8afaceb2f3268c3b".DecodeHex();
    private static readonly byte[] Plaintext = "All your base are belong to us".ToBytes();

    // $ echo -n 'All your base are belong to us' | openssl enc -aes-256-cbc -K <Key> -iv <Iv> | base64
    private static readonly byte[] Ciphertext = "TZ1+if9ofqRKTatyUaOnfudletslMJ/RZyUwJuR/+aI=".Decode64();
}
