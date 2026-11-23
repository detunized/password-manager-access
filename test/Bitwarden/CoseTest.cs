// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Linq;
using PasswordManagerAccess.Bitwarden;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public class CoseTest
{
    [Fact]
    public void Decrypt_decrypts_xchacha20_poly1305()
    {
        // Arrange
        var (message, key) = GetVector("xchacha20");

        // Act
        var plaintext = Cose.Decrypt(message, key);

        // Assert
        plaintext.ShouldBe("All your base are belong to us".ToBytes());
    }

    [Fact]
    public void Decrypt_decrypts_aes256_cbc_hmac()
    {
        // Arrange
        var (message, key) = GetVector("aes256-cbc-hmac");

        // Act
        var plaintext = Cose.Decrypt(message, key);

        // Assert
        plaintext.ShouldBe("Somebody set up us the bomb".ToBytes());
    }

    [Fact]
    public void Decrypt_decrypts_xaes256_gcm_folder_name_from_server()
    {
        // Arrange
        var (message, key) = GetVector("xaes256-gcm");

        // Act
        var plaintext = Cose.Decrypt(message, key);

        // Assert
        plaintext.ShouldBe(ServerFolderNamePlaintext.DecodeHex());
        Cose.Unpad(plaintext).ToUtf8().ShouldBe("V2 Folder");
    }

    [Fact]
    public void Decrypt_decrypts_a256gcm_item_envelope_from_server()
    {
        // Arrange
        var (message, key) = GetVector("a256gcm");

        // Act
        var plaintext = Cose.Decrypt(message, key);

        // Assert
        plaintext.ShouldBe(ServerItemPlaintext.DecodeHex());
        var item = Cbor.Decode(Cose.Unpad(plaintext)).ShouldBeOfType<Dictionary<object, object?>>();
        var content = item["content"].ShouldBeOfType<Dictionary<object, object?>>();
        content["name"].ShouldBe("V2 Login");
    }

    [Theory]
    [InlineData("xchacha20", "ciphertext")]
    [InlineData("xchacha20", "tag")]
    [InlineData("xchacha20", "iv")]
    [InlineData("xchacha20", "protected header")]
    [InlineData("xchacha20", "key")]
    [InlineData("aes256-cbc-hmac", "ciphertext")]
    [InlineData("aes256-cbc-hmac", "tag")]
    [InlineData("aes256-cbc-hmac", "iv")]
    [InlineData("aes256-cbc-hmac", "protected header")]
    [InlineData("aes256-cbc-hmac", "key")]
    [InlineData("xaes256-gcm", "ciphertext")]
    [InlineData("xaes256-gcm", "tag")]
    [InlineData("xaes256-gcm", "iv")]
    [InlineData("xaes256-gcm", "protected header")]
    [InlineData("xaes256-gcm", "key")]
    [InlineData("a256gcm", "ciphertext")]
    [InlineData("a256gcm", "tag")]
    [InlineData("a256gcm", "iv")]
    [InlineData("a256gcm", "protected header")]
    [InlineData("a256gcm", "key")]
    public void Decrypt_throws_on_corrupted_input(string vector, string corrupt)
    {
        // Arrange
        var (message, key) = GetVector(vector);
        switch (corrupt)
        {
            case "ciphertext":
                message = message with { Ciphertext = Corrupt(message.Ciphertext, 0) };
                break;
            case "tag":
                message = message with { Ciphertext = Corrupt(message.Ciphertext, -1) };
                break;
            case "iv":
                message = message with { Iv = Corrupt(message.Iv, 0) };
                break;
            case "protected header":
                // Only changes the associated data, the parsed algorithm and key ID stay the same
                message = message with
                {
                    ProtectedHeaderBytes = Corrupt(message.ProtectedHeaderBytes, -1),
                };
                break;
            case "key":
                // The last byte is in the MAC key half of the legacy 64 byte key
                key = key with
                {
                    Bytes = Corrupt(key.Bytes, -1),
                };
                break;
        }

        // Act
        var act = () => Cose.Decrypt(message, key);

        // Assert
        Should.Throw<CryptoException>(act).Message.ShouldContain("doesn't match, the data is corrupted or the key is incorrect");
    }

    [Fact]
    public void Decrypt_throws_on_key_id_mismatch()
    {
        // Arrange
        var (message, key) = GetVector("xchacha20");
        key = key with { KeyId = Enumerable.Repeat((byte)0xFF, 16).ToArray() };

        // Act
        var act = () => Cose.Decrypt(message, key);

        // Assert
        Should.Throw<CryptoException>(act).Message.ShouldBe("The message is encrypted with a different key");
    }

    // Only the algorithm differs, so the key ID check can't catch it instead
    [Fact]
    public void Decrypt_throws_on_algorithm_mismatch()
    {
        // Arrange
        var (message, key) = GetVector("xchacha20");
        key = key with { Algorithm = Cose.Aes256CbcHmacSha256Aead };

        // Act
        var act = () => Cose.Decrypt(message, key);

        // Assert
        Should
            .Throw<CryptoException>(act)
            .Message.ShouldBe($"The message algorithm {Cose.XChaCha20Poly1305} doesn't match the key algorithm {Cose.Aes256CbcHmacSha256Aead}");
    }

    [Fact]
    public void Decrypt_throws_on_unsupported_algorithm()
    {
        // Arrange
        var (message, key) = GetVector("xchacha20");
        message = message with { Algorithm = 42 };
        key = key with { Algorithm = 42 };

        // Act
        var act = () => Cose.Decrypt(message, key);

        // Assert
        Should.Throw<UnsupportedFeatureException>(act).Message.ShouldBe("COSE algorithm 42 is not supported");
    }

    [Theory]
    [InlineData(15, 64, "The IV must be 16 bytes long, got 15")]
    [InlineData(16, 63, "The key must be 64 bytes long, got 63")]
    public void DecryptAes256CbcHmacSha256Aead_throws_on_invalid_iv_or_key_size(int ivSize, int keySize, string message)
    {
        // Act
        var act = () => Cose.DecryptAes256CbcHmacSha256Aead(new byte[48], new byte[ivSize], new byte[keySize], []);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldContain(message);
    }

    [Theory]
    [InlineData(32)] // No ciphertext
    [InlineData(47)] // A partial block
    [InlineData(49)] // A block and a byte
    public void DecryptAes256CbcHmacSha256Aead_throws_on_invalid_ciphertext_length(int length)
    {
        // Act
        var act = () => Cose.DecryptAes256CbcHmacSha256Aead(new byte[length], new byte[16], new byte[64], []);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldContain($"Invalid ciphertext length {length}");
    }

    // The smallest valid length, one block and the MAC, gets past the size check to the MAC check
    [Fact]
    public void DecryptAes256CbcHmacSha256Aead_checks_mac_of_one_block()
    {
        // Act
        var act = () => Cose.DecryptAes256CbcHmacSha256Aead(new byte[48], new byte[16], new byte[64], []);

        // Assert
        Should.Throw<CryptoException>(act).Message.ShouldStartWith("MAC doesn't match");
    }

    [Theory]
    [InlineData("", 4, "04040404")]
    [InlineData("0000", 4, "00000202")]
    [InlineData("000000", 4, "00000001")]
    [InlineData("00000000", 4, "0000000001")]
    [InlineData("abababababab", 9, "abababababab030303")]
    public void Pad_and_Unpad_round_trip(string hex, int minLength, string paddedHex)
    {
        // Act
        var padded = Cose.Pad(hex.DecodeHex(), minLength);
        var unpadded = Cose.Unpad(padded);

        // Assert
        padded.ShouldBe(paddedHex.DecodeHex());
        unpadded.ShouldBe(hex.DecodeHex());
    }

    [Theory]
    [InlineData(0, 255)]
    [InlineData(1, 256)]
    public void Pad_pads_with_255_bytes(int length, int minLength)
    {
        // Arrange
        var bytes = new byte[length];

        // Act
        var padded = Cose.Pad(bytes, minLength);

        // Assert
        padded.ShouldBe(bytes.Concat(Enumerable.Repeat((byte)255, 255)).ToArray());
        Cose.Unpad(padded).ShouldBe(bytes);
    }

    [Fact]
    public void Pad_throws_on_more_than_255_bytes_of_padding()
    {
        // Act
        var act = () => Cose.Pad([0xAB], 257);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid padding");
    }

    [Theory]
    [InlineData("")] // Empty
    [InlineData("abcd05")] // Longer than the input
    [InlineData("abcd00")] // Zero
    [InlineData("00")] // Zero and nothing else
    [InlineData("0003")] // Longer than the input
    public void Unpad_throws_on_invalid_padding(string hex)
    {
        // Act
        var act = () => Cose.Unpad(hex.DecodeHex());

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid padding");
    }

    [Fact]
    public void Key_ParsePadded_returns_key()
    {
        // Act
        var key = Cose.Key.ParsePadded(XAesKey);

        // Assert
        key.Algorithm.ShouldBe(Cose.XAes256Gcm);
        key.KeyId.ShouldBe("6f9326bed10d26ddc5860424a356978d".DecodeHex());
        key.Bytes.ShouldBe("e960267cc40feff0a2ad45b8263a229b97aeb371e53a3747d77418b33d92cc9f".DecodeHex());
    }

    [Fact]
    public void Key_Parse_returns_key_without_key_operations()
    {
        // Arrange
        // {1: 4, 2: kid, 3: 3, -1: 32 bytes}, the key operations are optional
        var bytes = ("a4010402500102030405060708090a0b0c0d0e0f100303205820" + Key32Hex).DecodeHex();

        // Act
        var key = Cose.Key.Parse(bytes);

        // Assert
        key.Algorithm.ShouldBe(Cose.A256Gcm);
        key.KeyId.ShouldBe("0102030405060708090a0b0c0d0e0f10".DecodeHex());
        key.Bytes.ShouldBe(Key32Hex.DecodeHex());
    }

    [Theory]
    // {1: 2, 2: kid, 3: -70010, -1: 32 bytes}
    [InlineData("a4010202500102030405060708090a0b0c0d0e0f10033a00011179205820" + Key32Hex, "Only symmetric COSE keys")]
    // {1: 4, 2: kid, 3: -70010, -1: 31 bytes}
    [InlineData("a4010402500102030405060708090a0b0c0d0e0f10033a0001117920581f" + Key31Hex, "key must be 32 bytes long")]
    // {1: 4, 2: 15 byte kid, 3: -70010, -1: 32 bytes}
    [InlineData("a40104024f0102030405060708090a0b0c0d0e0f033a00011179205820" + Key32Hex, "key ID must be 16 bytes long")]
    // {1: 4, 2: kid, -1: 32 bytes}
    [InlineData("a3010402500102030405060708090a0b0c0d0e0f10205820" + Key32Hex, "Missing or invalid key algorithm")]
    // {1: 4, 2: kid, 3: -70010, 4: true, -1: 32 bytes}
    [InlineData("a5010402500102030405060708090a0b0c0d0e0f10033a0001117904f5205820" + Key32Hex, "invalid key operations")]
    // {1: 4, 2: kid, 3: -70010, 4: [], -1: 32 bytes}
    [InlineData("a5010402500102030405060708090a0b0c0d0e0f10033a000111790480205820" + Key32Hex, "invalid key operations")]
    // {1: 4, 2: kid, 3: -70010, 4: [4, 4], -1: 32 bytes}
    [InlineData("a5010402500102030405060708090a0b0c0d0e0f10033a0001117904820404205820" + Key32Hex, "invalid key operations")]
    // {1: 4, 2: kid, 3: -70010, 4: [1], -1: 32 bytes}
    [InlineData("a5010402500102030405060708090a0b0c0d0e0f10033a00011179048101205820" + Key32Hex, "invalid key operations")]
    // {1: 4, 2: kid, 3: -70011, -1: 32 bytes}
    [InlineData("a4010402500102030405060708090a0b0c0d0e0f10033a0001117a205820" + Key32Hex, "Unsupported key algorithm -70011")]
    // [1]
    [InlineData("8101", "Missing or invalid COSE key")]
    public void Key_Parse_throws_on_invalid_key(string hex, string message)
    {
        // Act
        var act = () => Cose.Key.Parse(hex.DecodeHex());

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldContain(message);
    }

    [Fact]
    public void Key_FromLegacy_derives_key_id_from_thumbprint()
    {
        // Act
        var key = Cose.Key.FromLegacy(LegacyKey);

        // Assert
        // The first 16 bytes of the RFC 9679 thumbprint of LegacyKey, computed with Python (cbor2 and hashlib)
        key.KeyId.ShouldBe("453fda785682a7eec431b41d03035d0a".DecodeHex());
        key.Algorithm.ShouldBe(Cose.Aes256CbcHmacSha256Aead);
    }

    [Fact]
    public void Key_FromLegacy_throws_on_wrong_length()
    {
        // Act
        var act = () => Cose.Key.FromLegacy(new byte[63]);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldContain("The legacy key must be 64 bytes long, got 63");
    }

    // 64 bytes is a legacy key length
    [Fact]
    public void Key_ParsePadded_throws_on_short_key()
    {
        // Act
        var act = () => Cose.Key.ParsePadded(new byte[64]);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldContain("at least 65 bytes long");
    }

    [Fact]
    public void Encrypt0_Parse_returns_message()
    {
        // Arrange
        var bytes = XChaCha20Message.DecodeHex();

        // Act
        var message = Cose.Encrypt0.Parse(bytes);

        // Assert
        // The fields of XChaCha20Message as cbor2 decodes them
        message.ProtectedHeaderBytes.ShouldBe("a3013a0001116f03182a0450202122232425262728292a2b2c2d2e2f".DecodeHex());
        message.ProtectedHeader.Count.ShouldBe(3);
        message.ProtectedHeader[1L].ShouldBe(-70000L);
        message.ProtectedHeader[3L].ShouldBe(42L);
        message.ProtectedHeader[4L].ShouldBe(XChaCha20KeyId);
        message.Algorithm.ShouldBe(Cose.XChaCha20Poly1305);
        message.KeyId.ShouldBe(XChaCha20KeyId);
        message.ContentType.ShouldBe(42L);
        message.Iv.ShouldBe("f5bced922ed9ccf4cf8a6a944fe5a415cb8115db5030f603".DecodeHex());
        message.Ciphertext.ShouldBe("6b9b6ee95898d9c7709e972aa0c4ed31ac26bd55cfd0fde057f0b3c2599f50f802318b1e492f8eaba057e025b847".DecodeHex());
    }

    [Theory]
    [InlineData("a0", "COSE_Encrypt0 must be an array of 3 items")]
    [InlineData("824040", "COSE_Encrypt0 must be an array of 3 items")]
    [InlineData("83a0a040", "Missing or invalid protected header")]
    [InlineData("8340a040", "Missing or invalid algorithm")]
    [InlineData("8340a106410040", "Partial IV is not supported")]
    [InlineData("8344a1028101a040", "Critical headers are not supported")]
    [InlineData("8348a3010303f5044100a040", "Invalid content type")]
    // The algorithm and key ID in the unprotected header are not authenticated and are ignored
    [InlineData("8340a301030450000102030405060708090a0b0c0d0e0f054c000102030405060708090a0b40", "Missing or invalid algorithm")]
    public void Encrypt0_Parse_throws_on_invalid_message(string hex, string message)
    {
        // Act
        var act = () => Cose.Encrypt0.Parse(hex.DecodeHex());

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldContain(message);
    }

    [Fact]
    public void Encrypt0_MakeAssociatedData_returns_enc_structure()
    {
        // Arrange
        // [h'a20103044100', {5: 12 byte IV}, h''] with the protected header {1: 3, 4: h'00'}
        var message = Cose.Encrypt0.Parse("8346a20103044100a1054c000102030405060708090a0b40".DecodeHex());

        // Act
        var associatedData = message.MakeAssociatedData();

        // Assert
        // ["Encrypt0", h'a20103044100', h''], the same as cbor2 encodes it
        associatedData.ShouldBe("8368456e63727970743046a2010304410040".DecodeHex());
    }

    // The lengths where the CBOR head of a byte string grows (RFC 8949, section 3). The heads match cbor2.
    [Theory]
    [InlineData(0, "40")]
    [InlineData(23, "57")]
    [InlineData(24, "5818")]
    [InlineData(255, "58ff")]
    [InlineData(256, "590100")]
    [InlineData(65535, "59ffff")]
    [InlineData(65536, "5a00010000")]
    public void WriteByteString_writes_head_and_bytes(int length, string headHex)
    {
        // Arrange
        var bytes = Enumerable.Repeat((byte)0xAB, length).ToArray();
        var output = new byte[Cose.GetByteStringSize(bytes)];
        var stream = new OutputSpanStream(output);

        // Act
        Cose.WriteByteString(ref stream, bytes);

        // Assert
        stream.IsEof.ShouldBeTrue();
        output.ShouldBe(headHex.DecodeHex().Concat(bytes).ToArray());
    }

    //
    // Helpers
    //

    private static (Cose.Encrypt0 Message, Cose.Key Key) GetVector(string name) =>
        name switch
        {
            "xchacha20" => (Cose.Encrypt0.Parse(XChaCha20Message.DecodeHex()), new Cose.Key(Cose.XChaCha20Poly1305, XChaCha20KeyId, XChaCha20Key)),
            "aes256-cbc-hmac" => (Cose.Encrypt0.Parse(Aes256CbcHmacMessage.DecodeHex()), Cose.Key.FromLegacy(LegacyKey)),
            "xaes256-gcm" => (Cose.Encrypt0.Parse(ServerFolderName.Decode64()), Cose.Key.ParsePadded(XAesKey)),
            "a256gcm" => (Cose.Encrypt0.Parse(ServerItemEnvelope.Decode64()), Cose.Key.Parse(ServerItemContentKey.DecodeHex())),
            _ => throw new System.ArgumentException($"Unknown vector {name}"),
        };

    // Corrupts a copy of the bytes at the index. A negative index counts from the end.
    private static byte[] Corrupt(byte[] original, int index)
    {
        var corrupted = original.ToArray();
        corrupted[index < 0 ? corrupted.Length + index : index] ^= 1;
        return corrupted;
    }

    //
    // Data
    //

    private const string Key32Hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private const string Key31Hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e";

    // The messages are generated with Python: CBOR with cbor2, XChaCha20-Poly1305 with PyNaCl (libsodium),
    // AES-256-CBC with cryptography and HMAC-SHA256 with the standard library. Both messages have the content format
    // 42 (application/octet-stream) and no padding.
    private static readonly byte[] XChaCha20KeyId = Enumerable.Range(0x20, 16).Select(x => (byte)x).ToArray();
    private static readonly byte[] XChaCha20Key = Enumerable.Range(0x30, 32).Select(x => (byte)x).ToArray();
    private static readonly byte[] LegacyKey = Enumerable.Range(0x80, 64).Select(x => (byte)x).ToArray();

    private const string XChaCha20Message =
        "83581ca3013a0001116f03182a0450202122232425262728292a2b2c2d2e2fa1055818f5bced922ed9ccf4cf8a6a944fe5a415cb"
        + "8115db5030f603582e6b9b6ee95898d9c7709e972aa0c4ed31ac26bd55cfd0fde057f0b3c2599f50f802318b1e492f8eaba057e0"
        + "25b847";

    private const string Aes256CbcHmacMessage =
        "83581ca3013a0001117a03182a0450453fda785682a7eec431b41d03035d0aa10550ed284658c4ef33c0e0fe205fc45b1c315840"
        + "a6f532e92eadf32a4c6e0fb6c552428b9a5b7b9fee97907f0d2113c7daa2a591c789d7b3c495c5393efae5498ae5cbecacbd01aa"
        + "ad02f4874fe0c97f20ac4186";

    // From the sync of a V2 account on a self-hosted Bitwarden 2026.11.0 server, see Fixtures/vault-v2-encryption.json:
    // the user key (decrypted from profile.key with the master key), the folder name encrypted with it, and the
    // envelope of the "V2 Login" item with its content key. To get the content key, the item's key is decrypted with
    // the user key, the wrapped_cek in its data with the item key, and the padding is removed. The plaintexts and the
    // content key were decrypted with Python (cbor2 and cryptography).
    private static readonly byte[] XAesKey =
        "pQEEAlBvkya+0Q0m3cWGBCSjVpeNAzoAARF5BIQDBAUGIFgg6WAmfMQP7/CirUW4Jjoim5eus3HlOjdH13QYsz2SzJ8B".Decode64();

    private const string ServerFolderName =
        "g1g/owE6AAEReQN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFBvkya+0Q0m3cWGBCSjVpeNoQVYGORfRF+/+6dZ"
        + "O6RrbERAlzc3BgVGJOpErVgwmb/aAnlcbnigmwwSzimkTpSFx3qkz/Ln32/d1+41N88Dw/lBiCqao/wivH/7Mda0";

    private const string ServerItemContentKey =
        "a501040250ec93cbab9a601a94effba23737a20db503030481042058205ca540929c3e2e077e3978799c170db0c0a632307c50137f" + "c1afc634c5125335";

    private const string ServerItemEnvelope =
        "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUOyTy6uaYBqU7/uiNzeiDbU6AAE4gQI6AAE4gAGhBUxs"
        + "msGdYDw6BO/681pZAXkTHzVUlBEWORYSYzq3ESwOzPC6ktLf3wF3CvOGvQRGj3WLpjsuwVqSVW1DfkJwBugUc2QwmE8cjc9vEy5/VLVi"
        + "luYkopQ/UNTn8VMYqu3LnL0XhJJiSHKMHRcOiT2pk5iJ8vVYOZrd1c0jrXvVQYrIoGKHJKKbIEkEX4in8N9LQ5dD7Ox2D8nMeyiJhBKY"
        + "skHOVLgmi6nLUlQ4+yYRF24QLf0B1w2ZkXVbAf99/O0+No7hX1ix3Slb7E4nKJA1x8TnU49364F6lYQrm3/XZSH+428HJ+HP1SIYRBqJ"
        + "kfty6HJzQbCGcll9t0hdsuc9LPUdAOaHfsq+vxYsOvpCgeOMdS3EccVIp1StrH2t1IOTN5nGNvQFKO5DLlsSvuC6dc6Qr5R8Wuh4iV9A"
        + "2/UkXPclcOhuy4IEuAemWb2sy1hiNM8vHZhLdAdWwmWKt+/ibsXk35DBhjn9OJBFbYzDHSfJLY2xnZJgHxrzzRPGud1oaI6Hii6LKgJM"
        + "VQ==";

    private const string ServerFolderNamePlaintext = "563220466f6c646572" + "1717171717171717171717171717171717171717171717";

    private const string ServerItemPlaintext =
        "a26776657273696f6e613167636f6e74656e74a4646e616d65685632204c6f67696e656e6f7465736e5632206c6f67696e206e6f"
        + "746573687479706544617461a86474797065656c6f67696e68757365726e616d656776322d757365726870617373776f72646b76"
        + "322d70617373776f72647470617373776f72645265766973696f6e44617465f6647572697381a2637572697668747470733a2f2f"
        + "76322e6578616d706c652e636f6d656d61746368f664746f7470704a425357593344504548504b33505850726175746f66696c6c"
        + "4f6e506167654c6f6164f678196874747041757468656e7469636174696f6e456e61626c6564f4666669656c647382a4646e616d"
        + "656a4669656c6420746578746576616c75656b6669656c642076616c7565647479706500686c696e6b65644964f6a4646e616d65"
        + "6c4669656c642068696464656e6576616c75656c68696464656e2076616c7565647479706501686c696e6b65644964f601";
}
