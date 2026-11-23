// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.Bitwarden;

// The subset of COSE (RFC 9052) used by the Bitwarden V2 encryption: COSE_Encrypt0 messages and symmetric COSE_Key.
internal static class Cose
{
    //
    // Algorithms
    //

    public const long A256Gcm = 3;
    public const long XChaCha20Poly1305 = -70000;
    public const long XAes256Gcm = -70010;
    public const long Aes256CbcHmacSha256Aead = -70011;

    //
    // Content types
    //

    public const string ContentTypePaddedUtf8 = "application/x.bitwarden.utf8-padded";
    public const string ContentTypePaddedCbor = "application/x.bitwarden.cbor-padded";
    public const string ContentTypeLegacyKey = "application/x.bitwarden.legacy-key";
    public const long ContentFormatCoseKey = 101;

    //
    // Header labels
    //

    public const long HeaderAlgorithm = 1;
    public const long HeaderCritical = 2;
    public const long HeaderContentType = 3;
    public const long HeaderKeyId = 4;
    public const long HeaderIv = 5;
    public const long HeaderPartialIv = 6;

    //
    // Decryption
    //

    // Encrypted keys are padded to be told apart from the 32 and 64 byte legacy keys
    public const int MinPaddedKeyLength = 65;

    // Decrypts the message and returns the content without removing any padding
    public static byte[] Decrypt(Encrypt0 message, Key key)
    {
        if (message.Algorithm != key.Algorithm)
            throw new CryptoException($"The message algorithm {message.Algorithm} doesn't match the key algorithm {key.Algorithm}");

        if (!message.KeyId.SequenceEqual(key.KeyId))
            throw new CryptoException("The message is encrypted with a different key");

        var associatedData = message.MakeAssociatedData();
        return key.Algorithm switch
        {
            A256Gcm => Crypto.DecryptAes256Gcm(message.Ciphertext, message.Iv, key.Bytes, associatedData),
            XAes256Gcm => Crypto.DecryptXAes256Gcm(message.Ciphertext, message.Iv, key.Bytes, associatedData),
            XChaCha20Poly1305 => Crypto.DecryptXChaCha20Poly1305(message.Ciphertext, message.Iv, key.Bytes, associatedData),
            Aes256CbcHmacSha256Aead => DecryptAes256CbcHmacSha256Aead(message.Ciphertext, message.Iv, key.Bytes, associatedData),
            _ => throw new UnsupportedFeatureException($"COSE algorithm {key.Algorithm} is not supported"),
        };
    }

    // AES-256-CBC-HMAC-SHA256 as an encrypt-then-MAC AEAD with the legacy 64 byte keys. The MAC covers a domain string,
    // the IV, and the ciphertext and the associated data, each preceded by its length.
    internal static byte[] DecryptAes256CbcHmacSha256Aead(byte[] ciphertextWithMac, byte[] iv, byte[] key, byte[] associatedData)
    {
        if (iv.Length != 16)
            throw MakeError($"The IV must be 16 bytes long, got {iv.Length}");

        if (key.Length != 64)
            throw MakeError($"The key must be 64 bytes long, got {key.Length}");

        // At least one block of the PKCS#7 padded ciphertext and the MAC
        var length = ciphertextWithMac.Length - 32;
        if (length < 16 || length % 16 != 0)
            throw MakeError($"Invalid ciphertext length {ciphertextWithMac.Length}");

        var ciphertext = ciphertextWithMac.Sub(0, length);

        var domain = "bitwarden.aes256-cbc-hmac-sha256-aead.v1"u8;
        var macInput = new byte[domain.Length + iv.Length + 8 + length + 8 + associatedData.Length];
        var stream = new OutputSpanStream(macInput);
        stream.WriteBytes(domain);
        stream.WriteBytes(iv);
        stream.WriteUInt64BigEndian((ulong)length);
        stream.WriteBytes(ciphertext);
        stream.WriteUInt64BigEndian((ulong)associatedData.Length);
        stream.WriteBytes(associatedData);

        var mac = Crypto.HmacSha256(key.Sub(32, 32), macInput);
        if (!Crypto.AreEqual(mac, ciphertextWithMac.AsSpan(length)))
            throw new CryptoException("MAC doesn't match, the data is corrupted or the key is incorrect");

        return Crypto.DecryptAes256Cbc(ciphertext, iv, key.Sub(0, 32));
    }

    // Removes the padding: the last N bytes all have the value N
    public static byte[] Unpad(byte[] padded)
    {
        var length = padded.Length == 0 ? 0 : padded[^1];
        if (length == 0 || length > padded.Length)
            throw new InternalErrorException("Invalid padding");

        return padded.Sub(0, padded.Length - length);
    }

    // Pads to at least the minimum length and always with at least one byte, each padding byte is the number of padding
    // bytes
    public static byte[] Pad(byte[] bytes, int minLength)
    {
        var length = Math.Max(minLength - bytes.Length, 1);
        if (length > 255)
            throw new InternalErrorException("Invalid padding");

        return bytes.Concat(Enumerable.Repeat((byte)length, length)).ToArray();
    }

    //
    // COSE_Encrypt0
    //

    internal record Encrypt0(
        byte[] ProtectedHeaderBytes,
        Dictionary<object, object?> ProtectedHeader,
        long Algorithm,
        byte[] KeyId,
        object? ContentType,
        byte[] Iv,
        byte[] Ciphertext
    )
    {
        public static Encrypt0 Parse(byte[] bytes)
        {
            if (Cbor.Decode(bytes) is not object?[] { Length: 3 } message)
                throw MakeError("COSE_Encrypt0 must be an array of 3 items");

            var protectedHeaderBytes = Cast<byte[]>(message[0], "protected header");
            var protectedHeader =
                protectedHeaderBytes.Length == 0
                    ? new Dictionary<object, object?>()
                    : Cast<Dictionary<object, object?>>(Cbor.Decode(protectedHeaderBytes), "protected header");
            var unprotectedHeader = Cast<Dictionary<object, object?>>(message[1], "unprotected header");
            if (unprotectedHeader.ContainsKey(HeaderPartialIv) || protectedHeader.ContainsKey(HeaderPartialIv))
                throw MakeError("Partial IV is not supported");

            if (protectedHeader.ContainsKey(HeaderCritical))
                throw MakeError("Critical headers are not supported");

            var contentType = protectedHeader.GetValueOrDefault(HeaderContentType);
            if (contentType is not (null or string or long))
                throw MakeError("Invalid content type");
            var ciphertext = Cast<byte[]>(message[2], "ciphertext");

            // The algorithm, key ID and content type are authenticated only in the protected header
            var algorithm = Cast<long>(protectedHeader.GetValueOrDefault(HeaderAlgorithm), "algorithm");
            var keyId = Cast<byte[]>(protectedHeader.GetValueOrDefault(HeaderKeyId), "key ID");
            var iv = Cast<byte[]>(unprotectedHeader.GetValueOrDefault(HeaderIv), "IV");

            return new Encrypt0(protectedHeaderBytes, protectedHeader, algorithm, keyId, contentType, iv, ciphertext);
        }

        // Enc_structure = ["Encrypt0", protected, external_aad] with an empty external_aad
        internal byte[] MakeAssociatedData()
        {
            var context = "Encrypt0"u8;
            var associatedData = new byte[2 + context.Length + GetByteStringSize(ProtectedHeaderBytes) + GetByteStringSize([])];
            var stream = new OutputSpanStream(associatedData);
            stream.WriteByte(0x83); // An array of 3 items
            stream.WriteByte(0x68); // A text string of 8 bytes
            stream.WriteBytes(context);
            WriteByteString(ref stream, ProtectedHeaderBytes);
            WriteByteString(ref stream, []);
            return associatedData;
        }
    }

    //
    // COSE_Key
    //

    internal record Key(long Algorithm, byte[] KeyId, byte[] Bytes)
    {
        public static Key Parse(byte[] bytes)
        {
            var key = Cast<Dictionary<object, object?>>(Cbor.Decode(bytes), "COSE key");

            if (Cast<long>(key.GetValueOrDefault(KeyType), "key type") != KeyTypeSymmetric)
                throw MakeError("Only symmetric COSE keys are supported");

            // The CBC-HMAC AEAD is only used with the legacy keys and never serialized as a COSE key
            var algorithm = Cast<long>(key.GetValueOrDefault(KeyAlgorithm), "key algorithm");
            if (algorithm is not (A256Gcm or XAes256Gcm or XChaCha20Poly1305))
                throw MakeError($"Unsupported key algorithm {algorithm}");
            var keyId = Cast<byte[]>(key.GetValueOrDefault(KeyKeyId), "key ID");
            var keyBytes = Cast<byte[]>(key.GetValueOrDefault(KeySymmetricKey), "key bytes");

            if (keyBytes.Length != 32)
                throw MakeError($"The key must be 32 bytes long, got {keyBytes.Length}");

            if (keyId.Length != 16)
                throw MakeError($"The key ID must be 16 bytes long, got {keyId.Length}");

            // Only the symmetric operations: encrypt, decrypt, wrap key and unwrap key
            if (key.TryGetValue(KeyOperations, out var operations))
            {
                if (
                    operations is not object?[] { Length: > 0 } list
                    || list.Any(x => x is not (3L or 4L or 5L or 6L))
                    || list.Distinct().Count() != list.Length
                )
                    throw MakeError("Missing or invalid key operations");
            }

            return new Key(algorithm, keyId, keyBytes);
        }

        // The legacy 64 byte key has no key ID. It's the first 16 bytes of its RFC 9679 thumbprint: SHA-256 of the
        // deterministically encoded {1: 4, -1: key}.
        public static Key FromLegacy(byte[] bytes)
        {
            if (bytes.Length != 64)
                throw MakeError($"The legacy key must be 64 bytes long, got {bytes.Length}");

            ReadOnlySpan<byte> mapPrefix = [0xA2, 0x01, 0x04, 0x20];
            var thumbprintInput = new byte[mapPrefix.Length + GetByteStringSize(bytes)];
            var stream = new OutputSpanStream(thumbprintInput);
            stream.WriteBytes(mapPrefix);
            WriteByteString(ref stream, bytes);

            return new Key(Aes256CbcHmacSha256Aead, Crypto.Sha256(thumbprintInput).Sub(0, 16), bytes);
        }

        // The keys longer than the legacy 32 and 64 byte keys are padded COSE keys
        public static Key ParsePadded(byte[] bytes)
        {
            if (bytes.Length < MinPaddedKeyLength)
                throw MakeError($"A padded COSE key must be at least {MinPaddedKeyLength} bytes long, got {bytes.Length}");

            return Parse(Unpad(bytes));
        }

        private const long KeyType = 1;
        private const long KeyKeyId = 2;
        private const long KeyAlgorithm = 3;
        private const long KeyOperations = 4;
        private const long KeySymmetricKey = -1;
        private const long KeyTypeSymmetric = 4;
    }

    //
    // Helpers
    //

    internal static T Cast<T>(object? value, string name)
    {
        if (value is T typed)
            return typed;

        throw MakeError($"Missing or invalid {name}");
    }

    // The size of a CBOR byte string: the head with the length and the bytes
    internal static int GetByteStringSize(byte[] bytes) =>
        bytes.Length switch
        {
            < 24 => 1,
            <= 0xFF => 2,
            <= 0xFFFF => 3,
            _ => 5,
        } + bytes.Length;

    internal static void WriteByteString(ref OutputSpanStream stream, byte[] bytes)
    {
        switch (bytes.Length)
        {
            case < 24:
                stream.WriteByte((byte)(0x40 | bytes.Length));
                break;
            case <= 0xFF:
                stream.WriteByte(0x58);
                stream.WriteByte((byte)bytes.Length);
                break;
            case <= 0xFFFF:
                stream.WriteByte(0x59);
                stream.WriteByte((byte)(bytes.Length >> 8));
                stream.WriteByte((byte)bytes.Length);
                break;
            default:
                stream.WriteByte(0x5A);
                stream.WriteUInt32BigEndian((uint)bytes.Length);
                break;
        }

        stream.WriteBytes(bytes);
    }

    internal static InternalErrorException MakeError(string message) => new($"Invalid COSE object: {message}");
}
