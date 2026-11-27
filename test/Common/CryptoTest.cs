// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common
{
    public partial class CryptoTest
    {
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(16)]
        [InlineData(129)]
        [InlineData(1337)]
        public void RandomBytes_returns_correct_number_of_bytes(int numBytes)
        {
            // Arrange/Act
            var bytes = Crypto.RandomBytes(numBytes);

            // Assert
            bytes.Length.ShouldBe(numBytes);
        }

        [Fact]
        public void RandomBytes_looks_random()
        {
            // Act/Arrange
            var bytes1 = Crypto.RandomBytes(32);
            var bytes2 = Crypto.RandomBytes(32);
            var bytes3 = Crypto.RandomBytes(32);

            // Assert
            bytes1.ShouldNotBe(bytes2);
            bytes1.ShouldNotBe(bytes3);
            bytes2.ShouldNotBe(bytes3);
        }

        //
        // MD5
        //

        [Fact]
        public void Md5_string_returns_hashed_message()
        {
            Assert.Equal(MessageMd5, Crypto.Md5(Message));
        }

        [Fact]
        public void Md5_bytes_returns_hashed_message()
        {
            Assert.Equal(MessageMd5, Crypto.Md5(MessageBytes));
        }

        [Fact]
        public void Md5_byte_range_returns_hashed_message()
        {
            Assert.Equal(MessageMd5, Crypto.Md5(MessageBlahBytes, MessageStart, MessageLength));
        }

        [Fact]
        public void Md5_span_returns_hashed_message()
        {
            Assert.Equal(MessageMd5, Crypto.Md5(MessageBytes.AsRoSpan()));
        }

        //
        // SHA-1
        //

        [Fact]
        public void Sha1_string_returns_hashed_message()
        {
            Assert.Equal(MessageSha1, Crypto.Sha1(Message));
        }

        [Fact]
        public void Sha1_bytes_returns_hashed_message()
        {
            Assert.Equal(MessageSha1, Crypto.Sha1(MessageBytes));
        }

        [Fact]
        public void Sha1_byte_range_returns_hashed_message()
        {
            Assert.Equal(MessageSha1, Crypto.Sha1(MessageBlahBytes, MessageStart, MessageLength));
        }

        [Fact]
        public void Sha1_span_returns_hashed_message()
        {
            Assert.Equal(MessageSha1, Crypto.Sha1(MessageBytes.AsRoSpan()));
        }

        //
        // SHA-256
        //

        [Fact]
        public void Sha256_string_returns_hashed_message()
        {
            Assert.Equal(MessageSha256, Crypto.Sha256(Message));
        }

        [Fact]
        public void Sha256_bytes_returns_hashed_message()
        {
            Assert.Equal(MessageSha256, Crypto.Sha256(MessageBytes));
        }

        [Fact]
        public void Sha256_byte_range_returns_hashed_message()
        {
            Assert.Equal(MessageSha256, Crypto.Sha256(MessageBlahBytes, MessageStart, MessageLength));
        }

        [Fact]
        public void Sha256_span_returns_hashed_message()
        {
            Assert.Equal(MessageSha256, Crypto.Sha256(MessageBytes.AsRoSpan()));
        }

        //
        // SHA-512
        //

        [Fact]
        public void Sha512_string_returns_hashed_message()
        {
            Assert.Equal(MessageSha512, Crypto.Sha512(Message));
        }

        [Fact]
        public void Sha512_bytes_returns_hashed_message()
        {
            Assert.Equal(MessageSha512, Crypto.Sha512(MessageBytes));
        }

        [Fact]
        public void Sha512_byte_range_returns_hashed_message()
        {
            Assert.Equal(MessageSha512, Crypto.Sha512(MessageBlahBytes, MessageStart, MessageLength));
        }

        [Fact]
        public void Sha512_span_returns_hashed_message()
        {
            Assert.Equal(MessageSha512, Crypto.Sha512(MessageBytes.AsRoSpan()));
        }

        //
        // HMAC-SHA-256
        //

        [Fact]
        public void HmacSha256_string_returns_mac()
        {
            Assert.Equal(MessageHmacSha256, Crypto.HmacSha256("key".ToBytes(), Message));
        }

        [Fact]
        public void HmacSha256_bytes_returns_mac()
        {
            Assert.Equal(MessageHmacSha256, Crypto.HmacSha256("key".ToBytes(), MessageBytes));
        }

        [Fact]
        public void HmacSha256_byte_range_returns_mac()
        {
            Assert.Equal(MessageHmacSha256, Crypto.HmacSha256("key".ToBytes(), MessageBlahBytes, MessageStart, MessageLength));
        }

        [Fact]
        public void HmacSha256_span_returns_mac()
        {
            Assert.Equal(MessageHmacSha256, Crypto.HmacSha256("key".ToBytes(), MessageBytes.AsRoSpan()));
        }

        //
        // HMAC-SHA-384
        //

        [Fact]
        public void HmacSha384_string_returns_mac()
        {
            Assert.Equal(MessageHmacSha384, Crypto.HmacSha384("key".ToBytes(), Message));
        }

        [Fact]
        public void HmacSha384_bytes_returns_mac()
        {
            Assert.Equal(MessageHmacSha384, Crypto.HmacSha384("key".ToBytes(), MessageBytes));
        }

        [Fact]
        public void HmacSha384_byte_range_returns_mac()
        {
            Assert.Equal(MessageHmacSha384, Crypto.HmacSha384("key".ToBytes(), MessageBlahBytes, MessageStart, MessageLength));
        }

        [Fact]
        public void HmacSha384_span_returns_mac()
        {
            Assert.Equal(MessageHmacSha384, Crypto.HmacSha384("key".ToBytes(), MessageBytes.AsRoSpan()));
        }

        //
        // HMAC-SHA-512
        //

        [Fact]
        public void HmacSha512_string_returns_mac()
        {
            Assert.Equal(MessageHmacSha512, Crypto.HmacSha512("key".ToBytes(), Message));
        }

        [Fact]
        public void HmacSha512_bytes_returns_mac()
        {
            Assert.Equal(MessageHmacSha512, Crypto.HmacSha512("key".ToBytes(), MessageBytes));
        }

        [Fact]
        public void HmacSha512_byte_range_returns_mac()
        {
            Assert.Equal(MessageHmacSha512, Crypto.HmacSha512("key".ToBytes(), MessageBlahBytes, MessageStart, MessageLength));
        }

        [Fact]
        public void HmacSha512_span_returns_mac()
        {
            Assert.Equal(MessageHmacSha512, Crypto.HmacSha512("key".ToBytes(), MessageBytes.AsRoSpan()));
        }

        //
        // PBKDF2
        //
        // We're not implementing the algorithm in Crypto and it doesn't make sense to have
        // an exhaustive test suite here. PBKDF2 is tested elsewhere. We just need to check
        // that we're calling the functions correctly.

        [Fact]
        public void Pbkdf2Sha1_returns_correct_result()
        {
            var derived = Crypto.Pbkdf2Sha1("password", "saltsalt".ToBytes(), 13, 32);

            Assert.Equal("Uyh7Yhywug6MOvQr33lUKcwxFx/bFNLViotFCggREnc=".Decode64(), derived);
        }

        [Fact]
        public void Pbkdf2Sha256_returns_correct_result()
        {
            var derived = Crypto.Pbkdf2Sha256("password", "saltsalt".ToBytes(), 13, 32);

            Assert.Equal("vJEouk0ert2NexzPxbIn09X1I34luPYBn2IKmJQu66s=".Decode64(), derived);
        }

        [Fact]
        public void Pbkdf2Sha512_returns_correct_result()
        {
            var derived = Crypto.Pbkdf2Sha512("password", "saltsalt".ToBytes(), 13, 32);

            Assert.Equal("zpWyQNRZlkwRdVOkHlemEWCjT8P8js2m6sYqcakt+ns=".Decode64(), derived);
        }

        //
        // Argon2
        //

        [Fact]
        public void Argon2id_falls_back_to_managed_on_short_salt()
        {
            // Arrange
            var password = "password".ToBytes();
            var salt = "salt".ToBytes();

            // Act
            var derived = Crypto.Argon2id(password, salt, 1, 64, 1, 32);

            // Assert
            derived.ShouldBe(Crypto.Argon2BouncyCastle(Argon2Parameters.Argon2id, password, salt, 1, 64, 1, 32));
        }

        //
        // AES (CBC)
        //

        [Fact]
        public void DecryptAes256Cbc_decrypts_ciphertext()
        {
            var plaintext = Crypto.DecryptAes256Cbc(AesCiphertextCbc, AesIv, AesKey);

            Assert.Equal(AesPlaintext, plaintext);
        }

        [Fact]
        public void DecryptAes256CbcNoPadding_decrypts_ciphertext()
        {
            var plaintext = Crypto.DecryptAes256CbcNoPadding(AesCiphertextCbcAligned, AesIv, AesKey);

            Assert.Equal(AesPlaintextAligned, plaintext);
        }

        [Fact]
        public void EncryptAes256Cbc_encrypts_plaintext()
        {
            var ciphertext = Crypto.EncryptAes256Cbc(AesPlaintext, AesIv, AesKey);

            Assert.Equal(AesCiphertextCbc, ciphertext);
        }

        //
        // AES (general)
        //

        [Theory]
        [InlineData("invalid ciphertext", "invalid iv", "invalid key")]
        [InlineData("too short", "iviviviviviviviv", "key key key key key key key key!")]
        [InlineData("too long too long", "iviviviviviviviv", "key key key key key key key key!")]
        public void DecryptAes256_throws_on_invalid_input(string ciphertext, string iv, string key)
        {
            foreach (var cipherMode in new[] { CipherMode.ECB, CipherMode.CBC })
            foreach (var padding in new[] { PaddingMode.None, PaddingMode.PKCS7 })
                Exceptions.AssertThrowsCrypto(() => Crypto.DecryptAes256(ciphertext.ToBytes(), iv.ToBytes(), key.ToBytes(), cipherMode, padding));
        }

        //
        // AES-GCM
        //

        [Fact]
        public void DecryptAes256Gcm_decrypts_ciphertext()
        {
            // Act
            var plaintext = Crypto.DecryptAes256Gcm(AesGcmCiphertext, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData);

            // Assert
            plaintext.ShouldBe(AesGcmPlaintext);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        public void DecryptAes256Gcm_throws_on_corrupt_data(int index)
        {
            // Arrange
            var corrupted = Corrupt(AesGcmCiphertext, index);

            // Act/Assert
            Exceptions.AssertThrowsCrypto(
                () => Crypto.DecryptAes256Gcm(corrupted, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData),
                "Tag doesn't match, the data is corrupted or the key is incorrect"
            );
        }

        [Theory]
        [MemberData(nameof(AesGcmTestCases))]
        public void EncryptAes256Gcm_encrypts_plaintext(AesGcmTestCase tc)
        {
            // Act
            var ciphertext = Crypto.EncryptAes256Gcm(tc.Plaintext, tc.Nonce, tc.Key, tc.AssociatedData);

            // Assert
            ciphertext.ShouldBe(tc.CiphertextWithTag);
        }

        [Theory]
        [MemberData(nameof(AesGcmTestCases))]
        public void DecryptAes256Gcm_decrypts_test_vectors(AesGcmTestCase tc)
        {
            // Act
            var plaintext = Crypto.DecryptAes256Gcm(tc.CiphertextWithTag, tc.Nonce, tc.Key, tc.AssociatedData);

            // Assert
            plaintext.ShouldBe(tc.Plaintext);
        }

        [Theory]
        [MemberData(nameof(AesGcmTestCases))]
        public void DecryptAes256Gcm_throws_on_corrupt_test_vectors(AesGcmTestCase tc)
        {
            foreach (var index in new[] { 0, -1 })
            {
                // Arrange
                var corrupted = Corrupt(tc.CiphertextWithTag, index);

                // Act/Assert
                Exceptions.AssertThrowsCrypto(
                    () => Crypto.DecryptAes256Gcm(corrupted, tc.Nonce, tc.Key, tc.AssociatedData),
                    "Tag doesn't match, the data is corrupted or the key is incorrect"
                );
            }
        }

        [Fact]
        public void EncryptAes256Gcm_round_trips()
        {
            // Act
            var ciphertext = Crypto.EncryptAes256Gcm(AesGcmPlaintext, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData);
            var plaintext = Crypto.DecryptAes256Gcm(ciphertext, AesGcmNonce, XAesLongKey, XAesC2spAssociatedData);

            // Assert
            ciphertext.ShouldBe(AesGcmCiphertext);
            plaintext.ShouldBe(AesGcmPlaintext);
        }

        [Theory]
        [InlineData(31, 12, "Key must be 32 bytes long, got 31")]
        [InlineData(32, 24, "Nonce must be 12 bytes long, got 24")]
        public void EncryptAes256Gcm_throws_on_invalid_input_size(int keySize, int nonceSize, string message)
        {
            // Act/Assert
            Exceptions.AssertThrowsInternalError(() => Crypto.EncryptAes256Gcm(new byte[16], new byte[nonceSize], new byte[keySize], []), message);
        }

        [Theory]
        [InlineData(31, 12, 16, "Key must be 32 bytes long, got 31")]
        [InlineData(32, 24, 16, "Nonce must be 12 bytes long, got 24")]
        [InlineData(32, 12, 15, "Ciphertext must be at least 16 bytes long, got 15")]
        public void DecryptAes256Gcm_throws_on_invalid_input_size(int keySize, int nonceSize, int ciphertextSize, string message)
        {
            // Act/Assert
            Exceptions.AssertThrowsInternalError(
                () => Crypto.DecryptAes256Gcm(new byte[ciphertextSize], new byte[nonceSize], new byte[keySize], []),
                message
            );
        }

        //
        // XAES-256-GCM
        //

        // From https://c2sp.org/XAES-256-GCM, or generated with filippo.io/xaes256gcm v0.1.0, the reference
        // implementation by the author of the spec, with the key, nonce and associated data of the second spec vector
        [Theory]
        [InlineData(0x01, "", "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271", "XAES-256-GCM")] // Spec
        [InlineData(0x03, "c2sp.org/XAES-256-GCM", "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d", "XAES-256-GCM")] // Spec
        [InlineData(0x03, "c2sp.org/XAES-256-GCM", "97e21f97dfde5dcac7af0f79c86fb146", "")] // filippo.io/xaes256gcm, empty plaintext
        [InlineData(
            0x03,
            "c2sp.org/XAES-256-GCM",
            "986ec1832593df5443a17943dc7d85c8f7c5a8d1e7837e83c43461a0315b810bd4d2d2e81c38118cd17ef2fa6ddf8c4d36107dcf0235"
                + "25c4d0552e506b4044828447",
            "XAES-256-GCM with more than one block of plaintext"
        )] // filippo.io/xaes256gcm, more than one block
        public void DecryptXAes256Gcm_decrypts_ciphertext(byte keyByte, string associatedData, string ciphertextHex, string expected)
        {
            // Arrange
            var key = Enumerable.Repeat(keyByte, 32).ToArray();

            // Act
            var plaintext = Crypto.DecryptXAes256Gcm(ciphertextHex.DecodeHex(), XAesNonce, key, associatedData.ToBytes());

            // Assert
            plaintext.ShouldBe(expected.ToBytes());
        }

        [Theory]
        [InlineData("ciphertext", 0)]
        [InlineData("ciphertext", -1)]
        [InlineData("nonce", 0)]
        [InlineData("nonce", 23)]
        [InlineData("key", 0)]
        [InlineData("associatedData", 0)]
        public void DecryptXAes256Gcm_throws_on_corrupt_data(string corrupt, int index)
        {
            // Arrange
            byte[] CorruptIf(string name, byte[] bytes) => name == corrupt ? Corrupt(bytes, index) : bytes;

            var ciphertext = CorruptIf("ciphertext", XAesLongCiphertext);
            var nonce = CorruptIf("nonce", XAesNonce);
            var key = CorruptIf("key", XAesLongKey);
            var associatedData = CorruptIf("associatedData", XAesC2spAssociatedData);

            // Act/Assert
            Exceptions.AssertThrowsCrypto(
                () => Crypto.DecryptXAes256Gcm(ciphertext, nonce, key, associatedData),
                "Tag doesn't match, the data is corrupted or the key is incorrect"
            );
        }

        // The derived key Kx from the test vectors in https://c2sp.org/XAES-256-GCM
        [Theory]
        [InlineData(0x01, "c8612c9ed53fe43e8e005b828a1631a0bbcb6ab2f46514ec4f439fcfd0fa969b")] // The top bit of L is 0
        [InlineData(0x03, "e9c621d4cdd9b11b00a6427ad7e559aeedd66b3857646677748f8ca796cb3fd8")] // The top bit of L is 1
        public void DeriveXAes256GcmKey_returns_derived_key(byte keyByte, string expectedHex)
        {
            // Arrange
            var key = Enumerable.Repeat(keyByte, 32).ToArray();

            // Act
            var derived = Crypto.DeriveXAes256GcmKey(key, XAesNonce);

            // Assert
            derived.ShouldBe(expectedHex.DecodeHex());
        }

        // The accumulated randomized test from https://c2sp.org/XAES-256-GCM. The inputs come from a SHAKE-128 stream and
        // all the ciphertexts are hashed with another SHAKE-128. The expected hash is the one the spec gives for 10,000
        // iterations.
        [Fact]
        public void DecryptXAes256Gcm_passes_accumulated_randomized_test()
        {
            // Arrange
            var rng = new ShakeDigest(128);
            var hash = new ShakeDigest(128);

            byte[] Read(int length)
            {
                var bytes = new byte[length];
                rng.Output(bytes, 0, length);
                return bytes;
            }

            byte[] ReadVector() => Read(Read(1)[0]);

            var mismatches = new List<int>();

            // Act
            for (var i = 0; i < 10_000; i++)
            {
                var key = Read(32);
                var nonce = Read(24);
                var plaintext = ReadVector();
                var associatedData = ReadVector();
                var ciphertext = EncryptXAes256Gcm(plaintext, nonce, key, associatedData);
                hash.BlockUpdate(ciphertext, 0, ciphertext.Length);

                try
                {
                    if (!Crypto.DecryptXAes256Gcm(ciphertext, nonce, key, associatedData).SequenceEqual(plaintext))
                        mismatches.Add(i);
                }
                catch (CryptoException)
                {
                    mismatches.Add(i);
                }
            }

            var result = new byte[32];
            hash.OutputFinal(result, 0, result.Length);

            // Assert
            mismatches.ShouldBeEmpty();
            result.ShouldBe("e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939".DecodeHex());
        }

        [Theory]
        [InlineData(31, 24, 16, "Key must be 32 bytes long, got 31")]
        [InlineData(32, 12, 16, "Nonce must be 24 bytes long, got 12")]
        [InlineData(32, 24, 15, "Ciphertext must be at least 16 bytes long, got 15")]
        public void DecryptXAes256Gcm_throws_on_invalid_input_size(int keySize, int nonceSize, int ciphertextSize, string message)
        {
            // Act/Assert
            Exceptions.AssertThrowsInternalError(
                () => Crypto.DecryptXAes256Gcm(new byte[ciphertextSize], new byte[nonceSize], new byte[keySize], []),
                message
            );
        }

        //
        // XChaCha20Poly1305
        //

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(15)]
        public void DecryptXChaCha20Poly1305_throws_on_too_short_ciphertext(int size)
        {
            Exceptions.AssertThrowsInternalError(
                () => Crypto.DecryptXChaCha20Poly1305(new byte[size], new byte[24], new byte[32]),
                "Ciphertext must be at least 16 bytes long"
            );
        }

        [Theory]
        [MemberData(nameof(XChaCha20Poly1305TestCases))]
        public void DecryptXChaCha20Poly1305_decrypts_ciphertext(CryptoTestVectors.XChaCha20Poly1305TestVector v)
        {
            // Act
            var plaintext = Crypto.DecryptXChaCha20Poly1305(v.Ciphertext, v.Nonce, v.Key, v.AssociatedData);

            // Assert
            Assert.Equal(v.Plaintext, plaintext);
        }

        [Theory]
        [MemberData(nameof(XChaCha20Poly1305TestCases))]
        public void DecryptXChaCha20Poly1305_throws_on_corrupt_data(CryptoTestVectors.XChaCha20Poly1305TestVector v)
        {
            static void Check(byte[] ciphertext, byte[] nonce, byte[] key, byte[] associatedData)
            {
                Exceptions.AssertThrowsCrypto(
                    () => Crypto.DecryptXChaCha20Poly1305(ciphertext, nonce, key, associatedData),
                    "Tag doesn't match, the data is corrupted or the key is incorrect"
                );
            }

            static byte[] Corrupt(byte[] original)
            {
                var corrupted = original.Sub(0, int.MaxValue);
                corrupted[corrupted.Length / 2]++;
                return corrupted;
            }

            // Act/Assert
            Check(Corrupt(v.Ciphertext), v.Nonce, v.Key, v.AssociatedData);
            Check(v.Ciphertext, Corrupt(v.Nonce), v.Key, v.AssociatedData);
            Check(v.Ciphertext, v.Nonce, Corrupt(v.Key), v.AssociatedData);
            if (v.AssociatedData.Length > 0)
                Check(v.Ciphertext, v.Nonce, v.Key, Corrupt(v.AssociatedData));
        }

        //
        // RSA
        //

        [Fact]
        public void DecryptRsaPkcs1_decrypts_ciphertext()
        {
            var plaintext = Crypto.DecryptRsaPkcs1(RsaPkcs1.Ciphertext, RsaKey);

            Assert.Equal(RsaPlaintext.ToBytes(), plaintext);
        }

        [Fact]
        public void DecryptRsaSha1_decrypts_ciphertext()
        {
            var plaintext = Crypto.DecryptRsaSha1(RsaSha1.Ciphertext, RsaKey);

            Assert.Equal(RsaPlaintext.ToBytes(), plaintext);
        }

        [Fact]
        public void DecryptRsaSha256_decrypts_ciphertext()
        {
            var plaintext = Crypto.DecryptRsaSha256(RsaSha256.Ciphertext, RsaKey);

            Assert.Equal(RsaPlaintext.ToBytes(), plaintext);
        }

        [Fact]
        public void RestoreLeadingZeros_pads_to_correct_length()
        {
            var rsa = new RSAParameters
            {
                Exponent = DummyBigInt(24),
                Modulus = DummyBigInt(2040),
                P = DummyBigInt(104),
                Q = DummyBigInt(136),
                DP = DummyBigInt(184),
                DQ = DummyBigInt(296),
                InverseQ = DummyBigInt(424),
                D = DummyBigInt(1064),
            };

            var padded = Crypto.RestoreLeadingZeros(rsa);

            Assert.Equal(3, padded.Exponent.Length);
            Assert.Equal(2048 / 8, padded.Modulus.Length);
            Assert.Equal(1024 / 8, padded.P.Length);
            Assert.Equal(1024 / 8, padded.Q.Length);
            Assert.Equal(1024 / 8, padded.DP.Length);
            Assert.Equal(1024 / 8, padded.DQ.Length);
            Assert.Equal(1024 / 8, padded.InverseQ.Length);
            Assert.Equal(2048 / 8, padded.D.Length);
        }

        [Fact]
        public void RestoreLeadingZeros_doesnt_change_valid_parameters()
        {
            var rsa = new RSAParameters
            {
                Exponent = DummyBigInt(24),
                Modulus = DummyBigInt(2048),
                P = DummyBigInt(1024),
                Q = DummyBigInt(1024),
                DP = DummyBigInt(1024),
                DQ = DummyBigInt(1024),
                InverseQ = DummyBigInt(1024),
                D = DummyBigInt(2048),
            };

            var padded = Crypto.RestoreLeadingZeros(rsa);

            Assert.Equal(rsa.Exponent, padded.Exponent);
            Assert.Equal(rsa.Modulus, padded.Modulus);
            Assert.Equal(rsa.P, padded.P);
            Assert.Equal(rsa.Q, padded.Q);
            Assert.Equal(rsa.DP, padded.DP);
            Assert.Equal(rsa.DQ, padded.DQ);
            Assert.Equal(rsa.InverseQ, padded.InverseQ);
            Assert.Equal(rsa.D, padded.D);
        }

        [Theory]
        [InlineData(1024)]
        [InlineData(2048)]
        [InlineData(4096)]
        public void GuessKeyBitLength_guesses_correctly(int bits)
        {
            foreach (var i in new[] { bits * 3 / 4 + 8, bits - 16, bits - 8, bits })
            {
                var guessed = Crypto.GuessKeyBitLength(new RSAParameters() { Modulus = new byte[i / 8] });
                Assert.Equal(bits, guessed);
            }
        }

        [Theory]
        [InlineData(768)]
        [InlineData(4096 + 8)]
        public void GuessKeyBitLength_throws_on_invalid_values(int bits)
        {
            Exceptions.AssertThrowsUnsupportedFeature(
                () => Crypto.GuessKeyBitLength(new RSAParameters() { Modulus = new byte[bits / 8] }),
                "not supported"
            );
        }

        [Fact]
        public void PrepadWithZeros_pads_with_zeros()
        {
            var original = "deadbeef".DecodeHex();

            Assert.Equal("00deadbeef", Crypto.PrepadWithZeros(original, 5).ToHex());
            Assert.Equal("0000deadbeef", Crypto.PrepadWithZeros(original, 6).ToHex());
            Assert.Equal("000000deadbeef", Crypto.PrepadWithZeros(original, 7).ToHex());
        }

        [Fact]
        public void PrepadWithZeros_returns_original_array()
        {
            var original = "deadbeef".DecodeHex();
            var padded = Crypto.PrepadWithZeros(original, original.Length);

            Assert.Same(original, padded);
        }

        //
        // Misc
        //

        [Fact]
        public void AreEqual_returns_true_for_empty_arrays()
        {
            Assert.True(Crypto.AreEqual("".ToBytes(), "".ToBytes()));
        }

        [Fact]
        public void AreEqual_returns_true_for_equal_arrays()
        {
            Assert.True(Crypto.AreEqual("Blah-blah".ToBytes(), "Blah-blah".ToBytes()));
        }

        [Theory]
        [InlineData("", "Blah-blah")]
        [InlineData("Blah-blah", "")]
        [InlineData("Blah-blah", "Blah-blah-blah")]
        public void AreEqual_returns_false_for_different_arrays(string a, string b)
        {
            Assert.False(Crypto.AreEqual(a.ToBytes(), b.ToBytes()));
        }

        //
        // Helpers
        //

        // Corrupts a copy of the bytes at the index. A negative index counts from the end.
        private static byte[] Corrupt(byte[] original, int index)
        {
            var corrupted = original.Sub(0, int.MaxValue);
            corrupted[index < 0 ? corrupted.Length + index : index]++;
            return corrupted;
        }

        // The library only decrypts. This encrypts with the derived key and BouncyCastle, so it works in the browser too.
        private static byte[] EncryptXAes256Gcm(byte[] plaintext, byte[] nonce, byte[] key, byte[] associatedData)
        {
            var gcm = new GcmBlockCipher(new AesEngine());
            var parameters = new AeadParameters(new KeyParameter(Crypto.DeriveXAes256GcmKey(key, nonce)), 128, nonce.Sub(12, 12), associatedData);
            gcm.Init(true, parameters);

            var ciphertext = new byte[gcm.GetOutputSize(plaintext.Length)];
            var length = gcm.ProcessBytes(plaintext, 0, plaintext.Length, ciphertext, 0);
            gcm.DoFinal(ciphertext, length);
            return ciphertext;
        }

        private static byte[] DummyBigInt(int bits)
        {
            return Enumerable.Range(0, bits / 8).Select(x => (byte)(x % 127 + 1)).ToArray();
        }

        //
        // Data
        //

        //
        // Hashes
        //

        private const string Message = "message";
        private static readonly byte[] MessageBytes = Message.ToBytes();

        // $ echo -n message | openssl dgst -md5 -binary | openssl base64 -A
        private static readonly byte[] MessageMd5 = "eOcxAn2P1Q7WQjQLfJpjsw==".Decode64();

        // $ echo -n message | openssl dgst -sha1 -binary | openssl base64 -A
        private static readonly byte[] MessageSha1 = "b5ua881ui4pzws3O03/p9ZIm4n0=".Decode64();

        // $ echo -n message | openssl dgst -sha256 -binary | openssl base64 -A
        private static readonly byte[] MessageSha256 = "q1MKE+RZFJgrefm34/uplM/R8/si9xzqGvvwK0YMbR0=".Decode64();

        // $ echo -n message | openssl dgst -sha512 -binary | openssl base64 -A
        private static readonly byte[] MessageSha512 =
            "+Nr1ejNHzE1rnVdbMf5gd+LLSH9gqWIzwIy0edvzFTjMkV7G1IvbqpbdwaFttPT5bzcnbPyzUQuCRiQXcNWVLA==".Decode64();

        // $ echo -n message | openssl dgst -sha256 -hmac "key" -binary | openssl base64 -A
        private static readonly byte[] MessageHmacSha256 = "bp7ym3X//Ft6uuUn1Y/a2y/kLnIZARl2kXNDBl9Y7Uo=".Decode64();

        // $ echo -n message | openssl dgst -sha384 -hmac "key" -binary | openssl base64 -A
        private static readonly byte[] MessageHmacSha384 = "D9OuMje+mMZKB1tzlJifxnifMXiPraQurahe5mmL3i/q4gtmJxtnVEuQYsdzsthv".Decode64();

        // $ echo -n message | openssl dgst -sha512 -hmac "key" -binary | openssl base64 -A
        private static readonly byte[] MessageHmacSha512 =
            "5Hc4TXyiKd0UJuZLY+vy0269bX5mmmc1Qk5y6mwB0/i1brOcNtgjL1QnmZuNGj+c0RKPxp9NdbQ0IWgQ+jZ+mA==".Decode64();

        private static readonly byte[] MessageBlahBytes = $"blah-{Message}-blah".ToBytes();
        private const int MessageStart = 5;
        private static readonly int MessageLength = Message.Length;

        //
        // AES
        //

        private static readonly byte[] AesIv = "605ba2015660383d8afaceb2f3268c3b".DecodeHex();
        private static readonly byte[] AesKey = "39f394bd59d0cc1e2fe3db0d878f8f7702056fd16be7e8d57d64537fe1361a18".DecodeHex();

        private static readonly byte[] AesPlaintext = "All your base are belong to us".ToBytes();
        private static readonly byte[] AesPlaintextAligned = "All your base are belong to us!!".ToBytes();

        // $ echo -n 'All your base are belong to us' | openssl enc -aes-256-cbc -K 39f394bd59d0cc1e2fe3db0d878f8f7702056fd16be7e8d57d64537fe1361a18 -iv 605ba2015660383d8afaceb2f3268c3b | base64
        // TZ1+if9ofqRKTatyUaOnfudletslMJ/RZyUwJuR/+aI=
        private static readonly byte[] AesCiphertextCbc = "TZ1+if9ofqRKTatyUaOnfudletslMJ/RZyUwJuR/+aI=".Decode64();

        // $ echo -n 'All your base are belong to us!!' | openssl enc -aes-256-cbc -K 39f394bd59d0cc1e2fe3db0d878f8f7702056fd16be7e8d57d64537fe1361a18 -iv 605ba2015660383d8afaceb2f3268c3b -nopad | base64
        // TZ1+if9ofqRKTatyUaOnfono97F1Jjr+jVBAKgu/dq8=
        private static readonly byte[] AesCiphertextCbcAligned = "TZ1+if9ofqRKTatyUaOnfono97F1Jjr+jVBAKgu/dq8=".Decode64();

        //
        // AES-GCM
        //

        // The test vectors are from
        // http://www.ieee802.org/1/files/public/docs2011/bn-randall-test-vectors-0511-v1.pdf
        public record AesGcmTestCase(
            string KeyHex,
            string PlaintextHex,
            string NonceHex,
            string AssociatedDataHex,
            string CiphertextHex,
            string TagHex
        )
        {
            public byte[] Key => KeyHex.DecodeHex();
            public byte[] Plaintext => PlaintextHex.DecodeHex();
            public byte[] Nonce => NonceHex.DecodeHex();
            public byte[] AssociatedData => AssociatedDataHex.DecodeHex();
            public byte[] CiphertextWithTag => (CiphertextHex + TagHex).DecodeHex();
        }

        public static readonly IEnumerable<object[]> AesGcmTestCases = TestBase.ToMemberData(
            new AesGcmTestCase(
                "e3c08a8f06c6e3ad95a70557b23f75483ce33021a9c72b7025666204c69c0b72",
                "",
                "12153524c0895e81b2c28465",
                "d609b1f056637a0d46df998d88e5222ab2c2846512153524c0895e8108000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233340001",
                "",
                "2f0bc5af409e06d609ea8b7d0fa5ea50"
            ),
            new AesGcmTestCase(
                "e3c08a8f06c6e3ad95a70557b23f75483ce33021a9c72b7025666204c69c0b72",
                "08000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a0002",
                "12153524c0895e81b2c28465",
                "d609b1f056637a0d46df998d88e52e00b2c2846512153524c0895e81",
                "e2006eb42f5277022d9b19925bc419d7a592666c925fe2ef718eb4e308efeaa7c5273b394118860a5be2a97f56ab7836",
                "5ca597cdbb3edb8d1a1151ea0af7b436"
            ),
            new AesGcmTestCase(
                "691d3ee909d7f54167fd1ca0b5d769081f2bde1aee655fdbab80bd5295ae6be7",
                "",
                "f0761e8dcd3d000176d457ed",
                "e20106d7cd0df0761e8dcd3d88e5400076d457ed08000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a0003",
                "",
                "35217c774bbc31b63166bcf9d4abed07"
            ),
            new AesGcmTestCase(
                "691d3ee909d7f54167fd1ca0b5d769081f2bde1aee655fdbab80bd5295ae6be7",
                "08000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233340004",
                "f0761e8dcd3d000176d457ed",
                "e20106d7cd0df0761e8dcd3d88e54c2a76d457ed",
                "c1623f55730c93533097addad25664966125352b43adacbd61c5ef3ac90b5bee929ce4630ea79f6ce519",
                "12af39c2d1fdc2051f8b7b3c9d397ef2"
            ),
            new AesGcmTestCase(
                "83c093b58de7ffe1c0da926ac43fb3609ac1c80fee1b624497ef942e2f79a823",
                "",
                "7cfde9f9e33724c68932d612",
                "84c5d513d2aaf6e5bbd2727788e523008932d6127cfde9f9e33724c608000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0005",
                "",
                "6ee160e8faeca4b36c86b234920ca975"
            ),
            new AesGcmTestCase(
                "83c093b58de7ffe1c0da926ac43fb3609ac1c80fee1b624497ef942e2f79a823",
                "08000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b0006",
                "7cfde9f9e33724c68932d612",
                "84c5d513d2aaf6e5bbd2727788e52f008932d6127cfde9f9e33724c6",
                "110222ff8050cbece66a813ad09a73ed7a9a089c106b959389168ed6e8698ea902eb1277dbec2e68e473155a15a7daeed4",
                "a10f4e05139c23df00b3aadc71f0596a"
            ),
            new AesGcmTestCase(
                "4c973dbc7364621674f8b5b89e5c15511fced9216490fb1c1a2caa0ffe0407e5",
                "",
                "7ae8e2ca4ec500012e58495c",
                "68f2e77696ce7ae8e2ca4ec588e541002e58495c08000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d0007",
                "",
                "00bda1b7e87608bcbf470f12157f4c07"
            ),
            new AesGcmTestCase(
                "4c973dbc7364621674f8b5b89e5c15511fced9216490fb1c1a2caa0ffe0407e5",
                "08000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748490008",
                "7ae8e2ca4ec500012e58495c",
                "68f2e77696ce7ae8e2ca4ec588e54d002e58495c",
                "ba8ae31bc506486d6873e4fce460e7dc57591ff00611f31c3834fe1c04ad80b66803afcf5b27e6333fa67c99da47c2f0ced68d531bd741a943cff7a6713bd0",
                "2611cd7daa01d61c5c886dc1a8170107"
            )
        );

        // The ciphertext is generated with Go's crypto/cipher (AES-256-GCM) with XAesLongKey and XAesC2spAssociatedData.
        // The nonce is the first half of XAesNonce and the plaintext is longer than one block.
        private static readonly byte[] AesGcmNonce = "ABCDEFGHIJKL".ToBytes();
        private static readonly byte[] AesGcmPlaintext = "AES-256-GCM with more than one block of plaintext".ToBytes();
        private static readonly byte[] AesGcmCiphertext = (
            "6ad58a1d2288ee7f7635fa992f371ba77a999487e97a2e1564667e10fd854c9277baf339ab67bf8d8c4397b4f243cbbdd499bd0d7923" + "a6cd3e8ceb1cfc3e193781"
        ).DecodeHex();

        //
        // XAES-256-GCM
        //

        // The nonce of both test vectors in https://c2sp.org/XAES-256-GCM, and the key 0x03 and the associated data of
        // the second one. XAesLongCiphertext is the multi-block case above, generated with filippo.io/xaes256gcm v0.1.0.
        private static readonly byte[] XAesNonce = "ABCDEFGHIJKLMNOPQRSTUVWX".ToBytes();
        private static readonly byte[] XAesLongKey = Enumerable.Repeat((byte)0x03, 32).ToArray();
        private static readonly byte[] XAesC2spAssociatedData = "c2sp.org/XAES-256-GCM".ToBytes();
        private static readonly byte[] XAesLongCiphertext = (
            "986ec1832593df5443a17943dc7d85c8f7c5a8d1e7837e83c43461a0315b810bd4d2d2e81c38118cd17ef2fa6ddf8c4d36107dcf0235"
            + "25c4d0552e506b4044828447"
        ).DecodeHex();

        //
        // XChaCha20Poly1305
        //

        public static readonly IEnumerable<object[]> XChaCha20Poly1305TestCases = TestBase.ToMemberData(
            CryptoTestVectors.XChaCha20Poly1305TestVectors
        );

        //
        // RSA
        //

        private static readonly RSAParameters RsaKey = new RSAParameters()
        {
            Modulus = (
                "snUkaje/g2JTLP6J/3LrA7EL6Zd4tZ72zsFtT1OPLcyUCN9EEGbiYnFtIrUuPGv8AhpfZm6i"
                + "rAXq12uChvW9QVWWKrHAiYz1WF/rXgL7TI1ta5EPCojImh/XJqe4U8ETMVZqa2+gbSeKV+zG"
                + "vhP/Z941z3LFM/h5w4ib+H4utQPaeu6kQ39SIQ0tC/+SKYCQO66KrYy/FhQOgdk3YqqD1bOi"
                + "v4il4+lUrheqk8i/q7RHshhHSCmd1FXymGiiJsBlAq7Ge91f/amsaRcRwBl7toYbz1eNbSqX"
                + "dhdieLGM1hTVxEubBtEroCHecQGlojbwLqYuiT7EhLuti3M2S8Lk5Q=="
            ).Decode64(),

            Exponent = "AQAB".Decode64(),

            D = (
                "eDRPgvxqE6V3QSdy7I4Ln0DyNTXCKRQaSsofRv+Rwde7Hv7EagfjFUwxpt9DdY+HACOjfuumxxh1Rw"
                + "UztpRwFkIAFGIGvqAj4pM5humbO8VHntzmtMHN3YL0+SSgFEpJE0KSDCv0c5HerbrfY8k0kFItDL7R"
                + "9l+4JO0vogHclDATdtE96R7jLo4ws9XuLf0dFO2GadbQX1r3k8kRa/s0Gp6Scs3qf5eO4Ar7T/weAO"
                + "ETA3+hA0/noRnCvsxsdE6bL9ca02yEzYdAcBUK/PbROKAIsx4gAvkeYQ+BwpbTtzO9Rvrx2om0bmHf"
                + "3gqJfnEO7jpRdR50UbsMpOIAoYDTQQ=="
            ).Decode64(),

            P = (
                "xaqDLBwDTaas+Q6ZqdZ4UgM9uklrFDzrWOS39rY4buMXv9icCADR2OikOL1aWMoex8d7DYqAzXfrFo"
                + "rAFFohdoj274S6ZI0h/1g1cP7Nm4TiZoa6AggBN4gPPLZWakDVP3KFpzSrR0ZAVmePIjmVdVJ1hqsj"
                + "qPR6yBlfQ9WhZnM="
            ).Decode64(),

            Q = (
                "5x9yfmdXM9B5cg2BLN8TUDWYdhECngIDLuTZxrjOT9V1Tcjzryjy12aodAA8NzS6CQeMZ6dK2YqGTW"
                + "PFES6KPjBPZGelHW8pOvzme0Hjl+p24lwnaIAz2hJS6uuA9Kos0XSdEyaz9Iq+SErlD9YmvNYDMRpr"
                + "CRkGiuK6vyE42Uc="
            ).Decode64(),

            DP = (
                "B5qEizjUo7MKqlX2cUMPw8/eGwFh/hhN0VCTBwmBaDqSGk4hymkFqXthfdFC3XGA95xjzmSKidzYD"
                + "TjvJJlG+kFQhmwro1yOdz0UaTFUBWx6LQl3tEZMja9NLr+w2Ut/KH6mR4VOJWK9bNV0+xMN/cJbRP"
                + "/mUkR9SJ85O+nG2KM="
            ).Decode64(),

            DQ = (
                "2fNz2vPE7h3IiN9nU1NCOT9xeNVtrGelbNFu9NFN7UcUibfY5PMuniY28L1QC5dzYBR4OT8vfJn/M"
                + "HfHXP6QazjPhZWfxXQQY4oeJ1npMFdwqOHSX9+WBi2Fd/eB8jeQcC0R+v9icFduPWozPI3sleMTu3"
                + "h4O2oYG1zYUmkX3P0="
            ).Decode64(),

            InverseQ = (
                "DQuR3VAvBwjMjADJhmekTbU/BbofAxrIGcu+GpUU7Zz0GWnoJ+CGUc9l0ZaTslbhNOA5HOu"
                + "ma437eKruLiKaop9eTG1M/6YqDQguBZ1fAg9wpYBNMuzCAJnPUVCa4YqxFV3QAf39VkM33v"
                + "ifzU7j2+i8Mho6p67EQLOUZTVqE60="
            ).Decode64(),
        };

        public class RsaTestCase
        {
            public readonly RSAEncryptionPadding Padding;
            public readonly byte[] Ciphertext;

            public RsaTestCase(RSAEncryptionPadding padding, string ciphertext)
            {
                Padding = padding;
                Ciphertext = ciphertext.Decode64();
            }
        }

        private const string RsaPlaintext = "All your base are belong to us";

        private static readonly RsaTestCase RsaPkcs1 = new RsaTestCase(
            RSAEncryptionPadding.Pkcs1,
            "BgHvJEsjMEFMMaEirQkWNrAn/eyfkyahZHUCVTuU0/w9xwkJuA1YKXsBI3lUptu2G8U+PtwyMqTTJAee2WX"
                + "aC37EJImUryPVFJxAed7z0HWMfwwaGIpDex3OiXCnzZZ8pIX1T0NE9qeUcO9aqF2EuN3fp+PDhXW/VhPnwi"
                + "INI7kkVw1PQiMgpEfNAvFj1SJA9yPYQeqSQ3HdT6/+Wxd/NamRonaQRAURElokh8xSBu3QCUzCps/8rUklX"
                + "NbIZf48mnTKZYHa1oCDZBH2rj0EVoRmPRXj0gX3y4TryqRtYdeOKUtKVZKJH6e55lxhSw+U2EBA/jn2crnZ"
                + "rWsOBjM9uQ=="
        );

        private static readonly RsaTestCase RsaSha1 = new RsaTestCase(
            RSAEncryptionPadding.OaepSHA1,
            "o70rRrBsZZmmRgWGCqUPQj1LoxObFP6D9X9X8VsAxd9RolqHRjRzzIy7aQBgJyIiwfxCEBwZO3r+B8vUY61"
                + "rmOQpvhosi1nN8efgKm//YfL5GwWMZ7yEzk5KSPm+uP/renOwHITbpuzlFeJWI1j6PJomAXxLvJvEx0n7pY"
                + "wKFS0Ny79pa7aqwtxKftokLM/ckztZyKQG5svqUAyKQIteduOvi6xg88K5+93a6/hOHc/E/Kn8L6xSVOXBp"
                + "lRokZGYVqhiFk364eyT8X1ZualO4TfTxNeZPCfJADVB6lVWXAIXVhL2wdupX2KsThAYmjPKKGlcOdPnR8ZZ"
                + "WD1F7stgIw=="
        );

        private static readonly RsaTestCase RsaSha256 = new RsaTestCase(
            RSAEncryptionPadding.OaepSHA256,
            "Ap0o4nz8O86QfK2USakYCIPbaQTpXVHo70bDYyNwdCzp61P7kUPMRXcdcmtZzSjUoRkDhuoRpXxxzojLdHt"
                + "XBsvo2/L6/h0sdo7kGHD1nIhBVyda/7akWyCgm5uVUhsZcl/xTsfTLREh/DRKrhyXOBBO5A4raUVmtP/dj1"
                + "GJmSsEdkltPMRpNl2KQptxDROsQ0/I63wEH4Qt1e7Lu1yf+yCP0pN+2i1OaL5RUUYmvzwSbZ5sTgRbtqLO3"
                + "8fJdUgkunM+0An6OpFKXJx1bQNenwe8Cd9qGytgh6FSwTQv77LO/ug3/QpR6GxfCY0hNZTe7J0uticAtthx"
                + "tpGYxyej5Q=="
        );
    }
}
