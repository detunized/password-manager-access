// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Linq;
using PasswordManagerAccess.Bitwarden;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden
{
    public class CipherStringTest
    {
        //
        // Parse
        //

        [Fact]
        public void Parse_handles_default_two_piece_cipher_mode()
        {
            // Arrange/Act
            var cs = CipherString.Parse("aXZpdml2aXZpdml2aXZpdg==|Y2lwaGVydGV4dA==");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Aes256Cbc);
            cs.Iv.ShouldBe(Iv);
            cs.Ciphertext.ShouldBe(Ciphertext);
        }

        [Fact]
        public void Parse_handles_default_three_piece_cipher_mode()
        {
            // Arrange/Act
            var cs = CipherString.Parse("aXZpdml2aXZpdml2aXZpdg==|Y2lwaGVydGV4dA==|bWFjIG1hYyBtYWMgbWFjIG1hYyBtYWMgbWFjIG1hYyA=");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Aes128CbcHmacSha256);
            cs.Iv.ShouldBe(Iv);
            cs.Ciphertext.ShouldBe(Ciphertext);
            cs.Mac.ShouldBe(Mac);
        }

        [Fact]
        public void Parse_handles_cipher_mode_0()
        {
            // Arrange/Act
            var cs = CipherString.Parse("0.aXZpdml2aXZpdml2aXZpdg==|Y2lwaGVydGV4dA==");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Aes256Cbc);
            cs.Iv.ShouldBe(Iv);
            cs.Ciphertext.ShouldBe(Ciphertext);
        }

        [Fact]
        public void Parse_handles_cipher_mode_1()
        {
            // Arrange/Act
            var cs = CipherString.Parse("1.aXZpdml2aXZpdml2aXZpdg==|Y2lwaGVydGV4dA==|bWFjIG1hYyBtYWMgbWFjIG1hYyBtYWMgbWFjIG1hYyA=");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Aes128CbcHmacSha256);
            cs.Iv.ShouldBe(Iv);
            cs.Ciphertext.ShouldBe(Ciphertext);
            cs.Mac.ShouldBe(Mac);
        }

        [Fact]
        public void Parse_handles_cipher_mode_2()
        {
            // Arrange/Act
            var cs = CipherString.Parse("2.aXZpdml2aXZpdml2aXZpdg==|Y2lwaGVydGV4dA==|bWFjIG1hYyBtYWMgbWFjIG1hYyBtYWMgbWFjIG1hYyA=");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Aes256CbcHmacSha256);
            cs.Iv.ShouldBe(Iv);
            cs.Ciphertext.ShouldBe(Ciphertext);
            cs.Mac.ShouldBe(Mac);
        }

        [Fact]
        public void Parse_handles_cipher_mode_4()
        {
            // Arrange/Act
            var cs = CipherString.Parse($"4.{RsaCiphertextBase64}");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha1);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldBeEmpty();
        }

        [Theory]
        [InlineData("0..")]
        [InlineData("0.|||")]
        public void Parse_throws_on_malformed_input(string invalid)
        {
            // Arrange
            var act = () => CipherString.Parse(invalid);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("Invalid/unsupported cipher string format");
        }

        [Theory]
        [InlineData("2.!|Y2lwaGVydGV4dA==|bWFj")]
        [InlineData("2.aXY=|!|bWFj")]
        [InlineData("2.aXY=|Y2lwaGVydGV4dA==|!")]
        public void Parse_throws_on_invalid_base64(string invalid)
        {
            // Act & Assert
            Should.Throw<InternalErrorException>(() => CipherString.Parse(invalid)).Message.ShouldContain("Invalid base64");
        }

        [Fact]
        public void ParseRsa_throws_on_invalid_base64()
        {
            // Act & Assert
            Should.Throw<InternalErrorException>(() => CipherString.ParseRsa("4.!")).Message.ShouldContain("Invalid base64");
        }

        [Theory]
        [InlineData("8.")]
        [InlineData("A.")]
        public void Parse_throws_on_invalid_cipher_mode(string invalid)
        {
            // Arrange
            var act = () => CipherString.Parse(invalid);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("Invalid/unsupported cipher mode");
        }

        //
        // ParseRsa
        //

        [Fact]
        public void ParseRsa_handles_default_mode()
        {
            // Arrange/Act
            var cs = CipherString.ParseRsa(RsaCiphertextBase64);

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha256);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldBeEmpty();
        }

        [Fact]
        public void ParseRsa_handles_modes_3()
        {
            // Arrange/Act
            var cs = CipherString.ParseRsa($"3.{RsaCiphertextBase64}");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha256);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldBeEmpty();
        }

        [Fact]
        public void ParseRsa_handles_modes_4()
        {
            // Arrange/Act
            var cs = CipherString.ParseRsa($"4.{RsaCiphertextBase64}");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha1);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldBeEmpty();
        }

        [Fact]
        public void ParseRsa_handles_modes_5_and_ignores_mac()
        {
            // Arrange/Act
            var cs = CipherString.ParseRsa($"5.{RsaCiphertextBase64}|{MacBase64}");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha256HmacSha256);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldAllBe(x => x == 0);
        }

        [Fact]
        public void ParseRsa_handles_modes_5_without_mac()
        {
            // Arrange/Act
            var cs = CipherString.ParseRsa($"5.{RsaCiphertextBase64}");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha256HmacSha256);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldAllBe(x => x == 0);
        }

        [Fact]
        public void ParseRsa_handles_modes_6_and_ignores_mac()
        {
            // Arrange/Act
            var cs = CipherString.ParseRsa($"6.{RsaCiphertextBase64}|{MacBase64}");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha1HmacSha256);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldAllBe(x => x == 0);
        }

        [Fact]
        public void ParseRsa_handles_modes_6_without_mac()
        {
            // Arrange/Act
            var cs = CipherString.ParseRsa($"6.{RsaCiphertextBase64}");

            // Assert
            cs.Mode.ShouldBe(CipherMode.Rsa2048OaepSha1HmacSha256);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(RsaCiphertext);
            cs.Mac.ShouldAllBe(x => x == 0);
        }

        [Fact]
        public void ParseRsa_throws_on_malformed_input()
        {
            // Arrange
            var act = () => CipherString.ParseRsa("..");

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("Invalid/unsupported cipher string format");
        }

        [Fact]
        public void ParseRsa_throws_on_valid_non_rsa_input()
        {
            // Arrange
            var act = () => CipherString.ParseRsa("0.aXZpdml2aXZpdml2aXZpdg==|Y2lwaGVydGV4dA==");

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("Invalid RSA cipher string format");
        }

        [Fact]
        public void Properties_are_set()
        {
            // Arrange
            var mode = CipherMode.Aes256CbcHmacSha256;

            // Act
            var cs = new CipherString(mode, Iv, Ciphertext, Mac);

            // Assert
            cs.Mode.ShouldBe(mode);
            cs.Iv.ShouldBe(Iv);
            cs.Ciphertext.ShouldBe(Ciphertext);
            cs.Mac.ShouldBe(Mac);
        }

        [Fact]
        public void Ctor_throws_on_null_iv()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes256Cbc, null, Ciphertext, Mac);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV, ciphertext and MAC must not be null");
        }

        [Fact]
        public void Ctor_throws_on_null_ciphertext()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes256Cbc, Iv, null, Mac);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV, ciphertext and MAC must not be null");
        }

        [Fact]
        public void Ctor_throws_on_null_mac()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes256Cbc, Iv, Ciphertext, null);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV, ciphertext and MAC must not be null");
        }

        [Fact]
        public void Ctor_throws_on_invalid_aes_256_cbc_iv_length()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes256Cbc, "invalid iv".ToBytes(), Ciphertext, "".ToBytes());

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV must be 16 bytes long");
        }

        [Fact]
        public void Ctor_throws_on_invalid_aes_256_cbc_mac_not_supported()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes256Cbc, Iv, Ciphertext, Mac);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("MAC is not supported");
        }

        [Fact]
        public void Ctor_throws_on_invalid_aes_128_cbc_hmac_sha_256_iv_length()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes128CbcHmacSha256, "invalid iv".ToBytes(), Ciphertext, Mac);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV must be 16 bytes long");
        }

        [Fact]
        public void Ctor_throws_on_invalid_aes_128_cbc_hmac_sha_256_mac_length()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes128CbcHmacSha256, Iv, Ciphertext, "invalid mac".ToBytes());

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("MAC must be 32 bytes long");
        }

        [Fact]
        public void Ctor_throws_on_invalid_aes_256_cbc_hmac_sha_256_iv_length()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes256CbcHmacSha256, "invalid iv".ToBytes(), Ciphertext, Mac);

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV must be 16 bytes long");
        }

        [Fact]
        public void Ctor_throws_on_invalid_aes_256_cbc_hmac_sha_256_mac_length()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Aes256CbcHmacSha256, Iv, Ciphertext, "invalid mac".ToBytes());

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("MAC must be 32 bytes long");
        }

        [Fact]
        public void Ctor_throws_on_invalid_rsa_2048_oaep_sha_1_iv_not_supported()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Rsa2048OaepSha1, "invalid iv".ToBytes(), RsaCiphertext, "".ToBytes());

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV is not supported");
        }

        [Fact]
        public void Ctor_throws_on_invalid_rsa_2048_oaep_sha_1_ciphertext_length()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Rsa2048OaepSha1, "".ToBytes(), "invalid ciphertext".ToBytes(), "".ToBytes());

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("Ciphertext must be 256 bytes long");
        }

        [Fact]
        public void Ctor_throws_on_invalid_rsa_2048_oaep_sha_1_mac_not_supported()
        {
            // Arrange
            var act = () => new CipherString(CipherMode.Rsa2048OaepSha1, "".ToBytes(), RsaCiphertext, "invalid mac".ToBytes());

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("MAC is not supported");
        }

        [Fact]
        public void Decrypt_decrypts_ciphertext_without_mac()
        {
            // Arrange
            var cs = new CipherString(
                mode: CipherMode.Aes256Cbc,
                iv: "YFuiAVZgOD2K+s6y8yaMOw==".Decode64(),
                ciphertext: "TZ1+if9ofqRKTatyUaOnfudletslMJ/RZyUwJuR/+aI=".Decode64(),
                mac: "".ToBytes()
            );

            // Act
            var plaintext = cs.Decrypt("OfOUvVnQzB4v49sNh4+PdwIFb9Fr5+jVfWRTf+E2Ghg=".Decode64());

            // Assert
            plaintext.ShouldBe("All your base are belong to us".ToBytes());
        }

        [Fact]
        public void Decrypt_decrypts_ciphertext_with_expanded_key()
        {
            // Arrange
            var key = "SLBgfXoityZsz4ZWvpEPULPZMYGH6vSqh3PXTe5DmyM=".Decode64();
            var iv = "XZ2vMa5oFCcp7BUAfPowvA==".Decode64();
            var ciphertext =
                "1/GDPwJWo+2Iacio0UkRfR0zXXUufGjMIxD+y/A/YfQPKKep69B0nfbueqZJ1nA1pv15qVounBVJLhetVMGW7mKSxdVtTYObe0Uiqm/C9/s=".Decode64();
            var mac = "ZLZcTYFq4o1tBSYkGUbQEIj64/rAE8sAVmfzpOhPTNM=".Decode64();
            var expected = "7Zo+OWHAKzu+Ovxisz38Na4en13SnoKHPxFngLUgLiHzSZCWbq42Mohdr6wInwcsWbbezoVaS2vwZlSlB6G7Mg==".Decode64();
            var cs = new CipherString(mode: CipherMode.Aes256CbcHmacSha256, iv: iv, ciphertext: ciphertext, mac: mac);

            // Act
            var plaintext = cs.Decrypt(key);

            // Assert
            plaintext.ShouldBe(expected);
        }

        [Fact]
        public void Decrypt_throws_on_mismatching_mac()
        {
            // Arrange
            var key = "SLBgfXoityZsz4ZWvpEPULPZMYGH6vSqh3PXTe5DmyM=".Decode64();
            var iv = "XZ2vMa5oFCcp7BUAfPowvA==".Decode64();
            var ciphertext =
                "1/GDPwJWo+2Iacio0UkRfR0zXXUufGjMIxD+y/A/YfQPKKep69B0nfbueqZJ1nA1pv15qVounBVJLhetVMGW7mKSxdVtTYObe0Uiqm/C9/s=".Decode64();
            var mac = "mismatching MAC, mismatching MAC".ToBytes();
            var cs = new CipherString(mode: CipherMode.Aes256CbcHmacSha256, iv: iv, ciphertext: ciphertext, mac: mac);

            // Act
            var act = () => cs.Decrypt(key);

            // Assert
            var ex = Should.Throw<CryptoException>(act);
            ex.Message.ShouldContain("MAC doesn't match");
        }

        //
        // COSE
        //

        [Fact]
        public void Parse_handles_cose_encrypt0()
        {
            // Arrange/Act
            var cs = CipherString.Parse(CoseFolderName);

            // Assert
            cs.Mode.ShouldBe(CipherMode.CoseEncrypt0);
            cs.Iv.ShouldBeEmpty();
            cs.Ciphertext.ShouldBe(CoseFolderName[2..].Decode64());
            cs.Mac.ShouldBeEmpty();
        }

        [Theory]
        [InlineData("7.aXZpdg==|Y2lwaGVydGV4dA==", "Invalid/unsupported cipher string format")]
        [InlineData("7.aXZpdg==|Y2lwaGVydGV4dA==|bWFj", "Invalid/unsupported cipher string format")]
        [InlineData("7.", "COSE message must not be empty")]
        public void Parse_throws_on_invalid_cose_encrypt0(string encoded, string message)
        {
            // Act
            var act = () => CipherString.Parse(encoded);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain(message);
        }

        [Theory]
        [InlineData("aXZpdg==", "")]
        [InlineData("", "bWFj")]
        public void Ctor_throws_on_cose_encrypt0_with_iv_or_mac(string iv, string mac)
        {
            // Arrange
            var act = () => new CipherString(CipherMode.CoseEncrypt0, iv.Decode64(), CoseFolderName[2..].Decode64(), mac.Decode64());

            // Act
            var ex = Should.Throw<InternalErrorException>(act);

            // Assert
            ex.Message.ShouldContain("IV and MAC are not supported in COSE mode");
        }

        [Fact]
        public void Decrypt_decrypts_padded_text_with_xaes_key()
        {
            // Act
            var plaintext = CipherString.Parse(CoseFolderName).Decrypt(UserKey);

            // Assert
            plaintext.ToUtf8().ShouldBe("V2 Folder");
        }

        [Fact]
        public void Decrypt_decrypts_padded_text_with_xchacha20_key()
        {
            // Act
            var plaintext = CipherString.Parse(CoseXChaChaText).Decrypt(XChaChaKey);

            // Assert
            plaintext.ToUtf8().ShouldBe("XChaCha20-Poly1305 text");
        }

        [Fact]
        public void Decrypt_returns_unpadded_content_of_other_types()
        {
            // Act
            var plaintext = CipherString.Parse(CoseOctetStream).Decrypt(UserKey);

            // Assert
            plaintext.ToUtf8().ShouldBe("raw bytes");
        }

        [Fact]
        public void Decrypt_throws_on_cose_encrypt0_with_wrong_key()
        {
            // Act
            var act = () => CipherString.Parse(CoseFolderName).Decrypt(XChaChaKey);

            // Assert
            Should.Throw<CryptoException>(act).Message.ShouldContain("doesn't match the key algorithm");
        }

        [Fact]
        public void Decrypt_throws_on_cose_encrypt0_with_other_key_id()
        {
            // Arrange
            var key = UserKey.Sub(0, int.MaxValue);
            key[5] ^= 1;

            // Act
            var act = () => CipherString.Parse(CoseFolderName).Decrypt(key);

            // Assert
            Should.Throw<CryptoException>(act).Message.ShouldContain("encrypted with a different key");
        }

        [Fact]
        public void Decrypt_throws_on_tampered_cose_encrypt0()
        {
            // Arrange
            var bytes = CoseFolderName[2..].Decode64();
            bytes[^1] ^= 1;
            var cs = new CipherString(CipherMode.CoseEncrypt0, [], bytes, []);

            // Act
            var act = () => cs.Decrypt(UserKey);

            // Assert
            Should.Throw<CryptoException>(act).Message.ShouldContain("Tag doesn't match");
        }

        [Fact]
        public void Decrypt_decrypts_cose_encrypt0_with_legacy_key()
        {
            // Act
            var plaintext = CipherString.Parse(CoseAes256CbcHmacText).Decrypt(LegacyKey);

            // Assert
            plaintext.ToUtf8().ShouldBe("Move zig for great justice");
        }

        [Fact]
        public void Decrypt_throws_on_cose_encrypt0_with_legacy_key_and_tampered_mac()
        {
            // Arrange
            var bytes = CoseAes256CbcHmacText[2..].Decode64();
            bytes[^1] ^= 1;
            var cs = new CipherString(CipherMode.CoseEncrypt0, [], bytes, []);

            // Act
            var act = () => cs.Decrypt(LegacyKey);

            // Assert
            Should.Throw<CryptoException>(act).Message.ShouldContain("MAC doesn't match");
        }

        [Fact]
        public void Decrypt_throws_on_cose_encrypt0_with_other_legacy_key()
        {
            // Arrange
            var key = LegacyKey.Sub(0, int.MaxValue);
            key[0] ^= 1;

            // Act
            var act = () => CipherString.Parse(CoseAes256CbcHmacText).Decrypt(key);

            // Assert
            Should.Throw<CryptoException>(act).Message.ShouldContain("encrypted with a different key");
        }

        [Fact]
        public void Decrypt_throws_on_cose_encrypt0_without_content_type()
        {
            // Act
            var act = () => CipherString.Parse(CoseNoContentType).Decrypt(UserKey);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain("COSE message has no content type");
        }

        [Fact]
        public void Decrypt_throws_on_cose_encrypt0_with_short_key()
        {
            // Act
            var act = () => CipherString.Parse(CoseFolderName).Decrypt(new byte[32]);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain("can't be decrypted with a 32 byte key");
        }

        [Fact]
        public void DecryptKey_returns_legacy_key()
        {
            // Act
            var key = CipherString.Parse(CoseItemKey).DecryptKey(UserKey);

            // Assert
            key.ShouldBe(ItemKey);
        }

        [Fact]
        public void DecryptKey_returns_padded_cose_key()
        {
            // Act
            var key = CipherString.Parse(CoseWrappedCoseKey).DecryptKey(UserKey);

            // Assert
            key.ShouldBe(PaddedA256GcmKey);
        }

        [Fact]
        public void DecryptKey_returns_padded_cose_key_with_legacy_key_content_type()
        {
            // Act
            var key = CipherString.Parse(CosePaddedKeyAsLegacyKey).DecryptKey(UserKey);

            // Assert
            key.ShouldBe(PaddedA256GcmKey);
        }

        [Fact]
        public void DecryptKey_throws_on_invalid_cose_key()
        {
            // Act
            var act = () => CipherString.Parse(CoseInvalidCoseKey).DecryptKey(UserKey);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain("Invalid COSE object");
        }

        [Fact]
        public void DecryptKey_throws_on_invalid_legacy_key_length()
        {
            // Arrange
            // Generated with Python: 31 zero bytes encrypted with LegacyKey, AES-256-CBC with cryptography and
            // HMAC-SHA256 with the standard library
            var cs = CipherString.Parse(
                "2.JnEfSH7kVHvlb6rOwS95gw==|gudT0aoLABCPGPBr3G5pDyxJ1XSihKRt7ioNbIeRVIk=|8jK+xLhfJsFYzRbGlqV6Pt/rYEAsOAbH" + "UFCZO17Hvkg="
            );

            // Act
            var act = () => cs.DecryptKey(LegacyKey);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain("got 31 bytes");
        }

        [Fact]
        public void DecryptKey_throws_on_invalid_legacy_key_length_in_cose_encrypt0()
        {
            // Act
            var act = () => CipherString.Parse(CoseShortLegacyKey).DecryptKey(UserKey);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain("got 31 bytes");
        }

        [Theory]
        [InlineData(32)]
        [InlineData(64)]
        public void ValidateEncodedKey_returns_legacy_key(int length)
        {
            // Arrange
            var key = new byte[length];

            // Act
            var validated = CipherString.ValidateEncodedKey(key);

            // Assert
            validated.ShouldBe(key);
        }

        [Fact]
        public void ValidateEncodedKey_returns_padded_cose_key()
        {
            // Act
            var validated = CipherString.ValidateEncodedKey(PaddedA256GcmKey);

            // Assert
            validated.ShouldBe(PaddedA256GcmKey);
        }

        [Theory]
        [InlineData(0, "got 0 bytes")]
        [InlineData(31, "got 31 bytes")]
        [InlineData(33, "got 33 bytes")]
        [InlineData(63, "got 63 bytes")]
        // 65 bytes with valid padding, but not a COSE key
        [InlineData(65, "Invalid COSE object")]
        public void ValidateEncodedKey_throws_on_invalid_key(int length, string message)
        {
            // Arrange
            var key = length == 65 ? Cose.Pad([0x01], 65) : new byte[length];

            // Act
            var act = () => CipherString.ValidateEncodedKey(key);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain(message);
        }

        [Fact]
        public void DecryptKey_throws_on_other_content_type()
        {
            // Act
            var act = () => CipherString.Parse(CoseOctetStream).DecryptKey(UserKey);

            // Assert
            Should.Throw<InternalErrorException>(act).Message.ShouldContain("Unsupported encrypted key content type: 42");
        }

        [Fact]
        public void DecryptKey_returns_plaintext_of_legacy_cipher_string()
        {
            // Arrange
            // The profile key from Fixtures/profile.json with DerivedKek and the decrypted key from ClientTest
            var key = "SLBgfXoityZsz4ZWvpEPULPZMYGH6vSqh3PXTe5DmyM=".Decode64();
            var cs = CipherString.Parse(
                "2.XZ2vMa5oFCcp7BUAfPowvA==|1/GDPwJWo+2Iacio0UkRfR0zXXUufGjMIxD+y/A/YfQPKKep69B0nfbueqZJ1nA1pv15qVounBVJLhetVMGW7mKSx"
                    + "dVtTYObe0Uiqm/C9/s=|ZLZcTYFq4o1tBSYkGUbQEIj64/rAE8sAVmfzpOhPTNM="
            );

            // Act
            var decrypted = cs.DecryptKey(key);

            // Assert
            decrypted.ShouldBe("7Zo+OWHAKzu+Ovxisz38Na4en13SnoKHPxFngLUgLiHzSZCWbq42Mohdr6wInwcsWbbezoVaS2vwZlSlB6G7Mg==".Decode64());
        }

        [Fact]
        public void DecryptKey_returns_padded_cose_key_of_legacy_cipher_string()
        {
            // Arrange
            // Generated with Python: PaddedA256GcmKey encrypted with LegacyKey, AES-256-CBC with cryptography and
            // HMAC-SHA256 with the standard library
            var cs = CipherString.Parse(
                "2.3PuoNtuWrAgR1hhxgcGw9g==|8OUYECgnYFkVM6V945ZcfIvE3XUBa2KOhg85YL/45pTPyGg+EnOtxIbmiQsmb4iCOvPjhP/WhFVv6"
                    + "21UzqmMLaF5C2o9w5cEUjmy1M18vlk=|EQQhKE7MdQouXv66jL9zBLw9D+KRZtdXEfVjgPfn5K8="
            );

            // Act
            var decrypted = cs.DecryptKey(LegacyKey);

            // Assert
            decrypted.ShouldBe(PaddedA256GcmKey);
        }

        //
        // Data
        //

        private static readonly byte[] Iv = "iviviviviviviviv".ToBytes();
        private static readonly byte[] Ciphertext = "ciphertext".ToBytes();

        private static readonly byte[] Mac = "mac mac mac mac mac mac mac mac ".ToBytes();
        private static readonly string MacBase64 = Mac.ToBase64();

        private static readonly byte[] RsaCiphertext = new string('!', 256).ToBytes();
        private static readonly string RsaCiphertextBase64 = RsaCiphertext.ToBase64();

        // UserKey, CoseFolderName and CoseItemKey are from a V2 account on a self-hosted Bitwarden 2026.11.0 server
        private static readonly byte[] UserKey =
            "pQEEAlBvkya+0Q0m3cWGBCSjVpeNAzoAARF5BIQDBAUGIFgg6WAmfMQP7/CirUW4Jjoim5eus3HlOjdH13QYsz2SzJ8B".Decode64();

        private const string CoseFolderName =
            "7.g1g/owE6AAEReQN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFBvkya+0Q0m3cWGBCSjVpeNoQVYGORfRF+/+6dZ"
            + "O6RrbERAlzc3BgVGJOpErVgwmb/aAnlcbnigmwwSzimkTpSFx3qkz/Ln32/d1+41N88Dw/lBiCqao/wivH/7Mda0";

        private const string CoseItemKey =
            "7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUG+TJr7RDSbdxYYEJKNWl42hBVgY6FWI1+6f+IL+"
            + "4GHdUk1tCxifzUAU2wWtWFALxHq5vJg3WKm0kCPFjT3O45E4X89jS1HFZGW0S0OU+HUItmv9E7b1xTeHuvi/8C8q6SIdouookJXoK+c5"
            + "KoSn0L++13e4EhWHzTm6dqbSfw==";

        // CoseItemKey decrypted with UserKey with Python (cbor2 and cryptography)
        private static readonly byte[] ItemKey =
            "Vn/9MDot2BsEVEclE58HsDfENnQhaS5ppOoa7LqrMgQQCAXSkXrl7HLQ10+FQw9pbaTkKNzyC0aiDJxJKXoCow==".Decode64();

        // The values from here to CoseInvalidCoseKey are generated with Python: CBOR with cbor2, XAES-256-GCM built from
        // AES-ECB and AESGCM in cryptography following https://c2sp.org/XAES-256-GCM, XChaCha20-Poly1305 with PyNaCl
        // (libsodium). The messages are encrypted with UserKey, except CoseXChaChaText with XChaChaKey. The associated
        // data is the COSE Enc_structure ["Encrypt0", protected header, h''] from RFC 9052, section 5.3.
        private const string CoseWrappedCoseKey =
            "7.g1gcowE6AAEReQMYZQRQb5MmvtENJt3FhgQko1aXjaEFWBjaI9tnEhSjaVBdt0o6T6fhC+YCi2dpYbdYTY++MZAwdxhxE2UMDesSJY/E"
            + "f1efyu00Rybmm+ojVj4yXCNZSywCksO3JGmBzdKdIyVPRjs+M4Hpz+6zexVfTfcYKJMjX2IkFaF9xTbJ";

        private static readonly byte[] PaddedA256GcmKey =
            "pQEEAlAAAQIDBAUGBwgJCgsMDQ4PAwMEgQQgWCAgISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+PwQEBAQ=".Decode64();

        private static readonly byte[] XChaChaKey =
            "pQEEAlBkZWZnaGlqa2xtbm9wcXJzAzoAARFvBIIDBCBYIEBBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fAQ==".Decode64();

        private const string CoseXChaChaText =
            "7.g1g/owE6AAERbwN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFBkZWZnaGlqa2xtbm9wcXJzoQVYGHgEZ0GdqW3V"
            + "HtnSEXayKRFwLBKBF0GtM1gwtD2tqN1cBeyzUb7HimV1qlXlkEcHGvRZQJ70nGgqPxEzgO/1EL5qr39Yvi0D/zjK";

        private const string CoseNoContentType =
            "7.g1gZogE6AAEReQRQb5MmvtENJt3FhgQko1aXjaEFWBhWPLb9PZApoOxppBYtYcq8vcSIhDlT7ixYH801IYwABsA7CITy9pO04/q6nEPG" + "H7FFwkt+lbpmTvU=";

        private const string CosePaddedKeyAsLegacyKey =
            "7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUG+TJr7RDSbdxYYEJKNWl42hBVgYUy4ygTWVyd2S"
            + "Tf7lrc2P4jTHUgou9dzZWFGzJeWaJxgCDD1MAjjBzFDFE/x2BSlgjUafnbM6elje52QYEVZ157jhyoGA6nfs5xR2jCribT54LYKAtRxy"
            + "SedGLzhn4BWdL2cCP+xVtoIEit8=";

        // 31 bytes with the legacy key content type
        private const string CoseShortLegacyKey =
            "7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUG+TJr7RDSbdxYYEJKNWl42hBVgY3/HF+5e0dpIw"
            + "F5LlG0GIfM2xai0YmBS+WC/T3F2NcKgDgIAb20VsacspJEItTpJZ/2CpHBoG6ePKF8RJiFxQtdoHdAIxagAf0w==";

        // An empty map
        private const string CoseInvalidCoseKey =
            "7.g1gcowE6AAEReQMYZQRQb5MmvtENJt3FhgQko1aXjaEFWBghbwSqHO04oS8Fc01UUgkIWIPkmSVckAxRR95v+dWpIapwUB3JHwob9VE=";

        // CoseAes256CbcHmacText is generated with Python: CBOR with cbor2, AES-256-CBC with
        // cryptography and HMAC-SHA256 with the standard library, encrypted with LegacyKey.
        private static readonly byte[] LegacyKey = Enumerable.Range(0x80, 64).Select(x => (byte)x).ToArray();

        private const string CoseAes256CbcHmacText =
            "7.g1g/owE6AAERegN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFBFP9p4VoKn7sQxtB0DA10KoQVQ9V5Zl4SOTu"
            + "UK9EH3h4edd1hQcSl30Iow12i6YyvBxGb6A6IEGhxLAk+dlhyOiETUVQvv8vfUZc1M+LTo9UXkEmvWFksaNOrxSjEvCyJceFAccmWZ+S"
            + "bo+sa/SwSk3QqCr3A=";

        // Generated with Python like CoseWrappedCoseKey, encrypted with UserKey with the content format 42
        // (application/octet-stream)
        private const string CoseOctetStream =
            "7.g1gcowE6AAEReQMYKgRQb5MmvtENJt3FhgQko1aXjaEFWBhdEHBC/NDx8xPM0Y3JvaKHYPD9L8rpnJlYGXz5Xad9nav1rVodQKxl45Yz" + "CtCyTAGhi3A=";
    }
}
