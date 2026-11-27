// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;

namespace PasswordManagerAccess.Common;

// Managed implementations for the browser, where System.Security.Cryptography and Konscious don't work. They are
// internal so the tests can compare them to the native ones on any platform.
internal static partial class Crypto
{
    internal static byte[] Md5BouncyCastle(byte[] message, int start, int size)
    {
        var digest = new MD5Digest();
        digest.BlockUpdate(message, start, size);

        var hash = new byte[digest.GetDigestSize()];
        digest.DoFinal(hash, 0);
        return hash;
    }

    internal static byte[] DecryptRsaBouncyCastle(byte[] ciphertext, RSAParameters privateKey, RSAEncryptionPadding padding)
    {
        IAsymmetricBlockCipher cipher = padding.Mode switch
        {
            RSAEncryptionPaddingMode.Pkcs1 => new Pkcs1Encoding(new RsaBlindedEngine()),

            // Like System.Security.Cryptography, MGF1 uses the same hash as OAEP
            RSAEncryptionPaddingMode.Oaep => new OaepEncoding(
                new RsaBlindedEngine(),
                MakeDigest(padding.OaepHashAlgorithm),
                MakeDigest(padding.OaepHashAlgorithm),
                null
            ),

            _ => throw new UnsupportedFeatureException($"RSA padding mode {padding.Mode} is not supported"),
        };

        try
        {
            cipher.Init(
                false,
                new RsaPrivateCrtKeyParameters(
                    ToBigInteger(privateKey.Modulus),
                    ToBigInteger(privateKey.Exponent),
                    ToBigInteger(privateKey.D),
                    ToBigInteger(privateKey.P),
                    ToBigInteger(privateKey.Q),
                    ToBigInteger(privateKey.DP),
                    ToBigInteger(privateKey.DQ),
                    ToBigInteger(privateKey.InverseQ)
                )
            );

            return cipher.ProcessBlock(ciphertext, 0, ciphertext.Length);
        }
        // BouncyCastle throws ArgumentException on invalid key components
        catch (Exception e) when (e is Org.BouncyCastle.Crypto.CryptoException or ArgumentException)
        {
            throw new CryptoException("RSA decryption failed", e);
        }
    }

    internal static byte[] EncryptAes256GcmBouncyCastle(byte[] plaintext, byte[] nonce, byte[] key, byte[] associatedData)
    {
        var gcm = new GcmBlockCipher(new AesEngine());
        gcm.Init(true, new AeadParameters(new KeyParameter(key), 128, nonce, associatedData));

        var ciphertext = new byte[gcm.GetOutputSize(plaintext.Length)];
        var length = gcm.ProcessBytes(plaintext, 0, plaintext.Length, ciphertext, 0);
        gcm.DoFinal(ciphertext, length);

        return ciphertext;
    }

    internal static byte[] DecryptAes256GcmBouncyCastle(byte[] ciphertext, byte[] nonce, byte[] key, byte[] associatedData)
    {
        var gcm = new GcmBlockCipher(new AesEngine());
        gcm.Init(false, new AeadParameters(new KeyParameter(key), 128, nonce, associatedData));

        var plaintext = new byte[gcm.GetOutputSize(ciphertext.Length)];
        var length = gcm.ProcessBytes(ciphertext, 0, ciphertext.Length, plaintext, 0);

        try
        {
            gcm.DoFinal(plaintext, length);
        }
        catch (InvalidCipherTextException e)
        {
            throw new CryptoException(TagMismatchMessage, e);
        }

        return plaintext;
    }

    // The memory size is in KiB. The version is 1.3 like in Konscious.
    internal static byte[] Argon2BouncyCastle(int type, byte[] password, byte[] salt, int iterations, int memorySize, int parallelism, int byteCount)
    {
        var parameters = new Argon2Parameters.Builder(type)
            .WithVersion(Argon2Parameters.Version13)
            .WithSalt(salt)
            .WithIterations(iterations)
            .WithMemoryAsKB(memorySize)
            .WithParallelism(parallelism)
            .Build();

        var generator = new Argon2BytesGenerator();
        generator.Init(parameters);

        var key = new byte[byteCount];
        generator.GenerateBytes(password, key);
        return key;
    }

    //
    // Helpers
    //

    private static BigInteger ToBigInteger(byte[]? bytes) =>
        bytes is null ? throw new CryptoException("RSA key is missing a component") : new BigInteger(1, bytes);

    private static IDigest MakeDigest(HashAlgorithmName name) =>
        name.Name switch
        {
            nameof(HashAlgorithmName.SHA1) => new Sha1Digest(),
            nameof(HashAlgorithmName.SHA256) => new Sha256Digest(),
            _ => throw new UnsupportedFeatureException($"OAEP with {name.Name} is not supported"),
        };
}
