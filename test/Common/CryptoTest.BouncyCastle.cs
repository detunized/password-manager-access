// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

// The browser versions run natively here and are compared to the system ones
public partial class CryptoTest
{
    [Theory]
    [InlineData(0, 0)]
    [InlineData(0, 1)]
    [InlineData(3, 55)]
    [InlineData(0, 56)]
    [InlineData(7, 64)]
    [InlineData(1, 1000)]
    public void Md5BouncyCastle_matches_Md5(int start, int size)
    {
        // Arrange
        var message = Crypto.RandomBytes(start + size + 5);

        // Act
        var hash = Crypto.Md5BouncyCastle(message, start, size);

        // Assert
        hash.ShouldBe(Crypto.Md5(message, start, size));
    }

    [Fact]
    public void DecryptRsaBouncyCastle_decrypts_pkcs1_ciphertext()
    {
        // Act
        var plaintext = Crypto.DecryptRsaBouncyCastle(RsaPkcs1.Ciphertext, RsaKey, RSAEncryptionPadding.Pkcs1);

        // Assert
        plaintext.ShouldBe(RsaPlaintext.ToBytes());
    }

    [Fact]
    public void DecryptRsaBouncyCastle_decrypts_oaep_sha1_ciphertext()
    {
        // Act
        var plaintext = Crypto.DecryptRsaBouncyCastle(RsaSha1.Ciphertext, RsaKey, RSAEncryptionPadding.OaepSHA1);

        // Assert
        plaintext.ShouldBe(RsaPlaintext.ToBytes());
    }

    [Fact]
    public void DecryptRsaBouncyCastle_decrypts_oaep_sha256_ciphertext()
    {
        // Act
        var plaintext = Crypto.DecryptRsaBouncyCastle(RsaSha256.Ciphertext, RsaKey, RSAEncryptionPadding.OaepSHA256);

        // Assert
        plaintext.ShouldBe(RsaPlaintext.ToBytes());
    }

    [NotInBrowserTheory("System RSA is not available in the browser")]
    [InlineData("pkcs1", 1024)]
    [InlineData("sha1", 2048)]
    [InlineData("sha256", 2048)]
    [InlineData("sha256", 4096)]
    public void DecryptRsaBouncyCastle_matches_system(string paddingName, int bits)
    {
        // Arrange
        var padding = ToRsaPadding(paddingName);
        using var rsa = RSA.Create(bits);
        var key = rsa.ExportParameters(true);
        var message = Crypto.RandomBytes(32);
        var ciphertext = rsa.Encrypt(message, padding);

        // Act
        var plaintext = Crypto.DecryptRsaBouncyCastle(ciphertext, key, padding);

        // Assert
        plaintext.ShouldBe(Crypto.DecryptRsaSystemCryptography(ciphertext, key, padding));
        plaintext.ShouldBe(message);
    }

    [Fact]
    public void DecryptRsaBouncyCastle_throws_on_corrupted_ciphertext()
    {
        // Arrange
        var ciphertext = (byte[])RsaSha256.Ciphertext.Clone();
        ciphertext[^1] ^= 1;

        // Act/Assert
        Should
            .Throw<CryptoException>(() => Crypto.DecryptRsaBouncyCastle(ciphertext, RsaKey, RSAEncryptionPadding.OaepSHA256))
            .Message.ShouldBe("RSA decryption failed");
    }

    [Fact]
    public void DecryptRsaBouncyCastle_throws_on_missing_key_component()
    {
        // Arrange
        var key = RsaKey with
        {
            D = null,
        };

        // Act/Assert
        Should.Throw<CryptoException>(() => Crypto.DecryptRsaBouncyCastle(RsaSha256.Ciphertext, key, RSAEncryptionPadding.OaepSHA256));
    }

    [Fact]
    public void DecryptRsaBouncyCastle_throws_on_invalid_key_component()
    {
        // Arrange
        var key = RsaKey with
        {
            DP = [0],
        };

        // Act/Assert
        Should.Throw<CryptoException>(() => Crypto.DecryptRsaBouncyCastle(RsaSha256.Ciphertext, key, RSAEncryptionPadding.OaepSHA256));
    }

    [Fact]
    public void DecryptRsaBouncyCastle_throws_on_unsupported_hash()
    {
        // Act/Assert
        Should.Throw<UnsupportedFeatureException>(() => Crypto.DecryptRsaBouncyCastle(RsaSha256.Ciphertext, RsaKey, RSAEncryptionPadding.OaepSHA512));
    }

    [Theory]
    [InlineData(1, 8, 1, 32)]
    [InlineData(2, 32, 1, 16)]
    [InlineData(3, 64, 2, 32)]
    [InlineData(1, 128, 4, 64)]
    [InlineData(4, 1024, 1, 32)]
    public void Argon2id_BouncyCastle_matches_Konscious(int iterations, int memorySize, int parallelism, int byteCount)
    {
        // Arrange
        var password = "password".ToBytes();
        var salt = "saltsaltsaltsalt".ToBytes();

        // Act
        var key = Crypto.Argon2BouncyCastle(Argon2Parameters.Argon2id, password, salt, iterations, memorySize, parallelism, byteCount);

        // Assert
        key.ShouldBe(Crypto.Argon2id(password, salt, iterations, memorySize, parallelism, byteCount));
    }

    [Theory]
    [InlineData(1, 8, 1, 32)]
    [InlineData(3, 64, 2, 32)]
    [InlineData(2, 1024, 4, 32)]
    public void Argon2d_BouncyCastle_matches_Konscious(int iterations, int memorySize, int parallelism, int byteCount)
    {
        // Arrange
        var password = "password".ToBytes();
        var salt = "saltsaltsaltsalt".ToBytes();

        // Act
        var key = Crypto.Argon2BouncyCastle(Argon2Parameters.Argon2d, password, salt, iterations, memorySize, parallelism, byteCount);

        // Assert
        key.ShouldBe(Crypto.Argon2d(password, salt, iterations, memorySize, parallelism, byteCount));
    }

    [Fact]
    public void DecryptAes256GcmBouncyCastle_decrypts_ciphertext()
    {
        // Act
        var plaintext = Crypto.DecryptAes256GcmBouncyCastle(AesGcmCiphertext, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData);

        // Assert
        plaintext.ShouldBe(AesGcmPlaintext);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void DecryptAes256GcmBouncyCastle_throws_on_corrupt_data(int index)
    {
        // Arrange
        var corrupted = Corrupt(AesGcmCiphertext, index);

        // Act/Assert
        Exceptions.AssertThrowsCrypto(
            () => Crypto.DecryptAes256GcmBouncyCastle(corrupted, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData),
            "Tag doesn't match, the data is corrupted or the key is incorrect"
        );
    }

    [Theory]
    [MemberData(nameof(AesGcmTestCases))]
    public void EncryptAes256GcmBouncyCastle_encrypts_plaintext(AesGcmTestCase tc)
    {
        // Act
        var ciphertext = Crypto.EncryptAes256GcmBouncyCastle(tc.Plaintext, tc.Nonce, tc.Key, tc.AssociatedData);

        // Assert
        ciphertext.ShouldBe(tc.CiphertextWithTag);
    }

    [Theory]
    [MemberData(nameof(AesGcmTestCases))]
    public void DecryptAes256GcmBouncyCastle_decrypts_test_vectors(AesGcmTestCase tc)
    {
        // Act
        var plaintext = Crypto.DecryptAes256GcmBouncyCastle(tc.CiphertextWithTag, tc.Nonce, tc.Key, tc.AssociatedData);

        // Assert
        plaintext.ShouldBe(tc.Plaintext);
    }

    [Theory]
    [MemberData(nameof(AesGcmTestCases))]
    public void DecryptAes256GcmBouncyCastle_throws_on_corrupt_test_vectors(AesGcmTestCase tc)
    {
        foreach (var index in new[] { 0, -1 })
        {
            // Arrange
            var corrupted = Corrupt(tc.CiphertextWithTag, index);

            // Act/Assert
            Exceptions.AssertThrowsCrypto(
                () => Crypto.DecryptAes256GcmBouncyCastle(corrupted, tc.Nonce, tc.Key, tc.AssociatedData),
                "Tag doesn't match, the data is corrupted or the key is incorrect"
            );
        }
    }

    [Fact]
    public void EncryptAes256GcmBouncyCastle_round_trips()
    {
        // Act
        var ciphertext = Crypto.EncryptAes256GcmBouncyCastle(AesGcmPlaintext, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData);
        var plaintext = Crypto.DecryptAes256GcmBouncyCastle(ciphertext, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData);

        // Assert
        ciphertext.ShouldBe(AesGcmCiphertext);
        plaintext.ShouldBe(AesGcmPlaintext);
    }

    //
    // Helpers
    //

    private static RSAEncryptionPadding ToRsaPadding(string name) =>
        name switch
        {
            "pkcs1" => RSAEncryptionPadding.Pkcs1,
            "sha1" => RSAEncryptionPadding.OaepSHA1,
            "sha256" => RSAEncryptionPadding.OaepSHA256,
            _ => throw new ArgumentException($"Unknown padding {name}"),
        };
}
