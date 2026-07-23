// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using PasswordManagerAccess.Common;
using PasswordManagerAccess.RoboForm;
using Xunit;

namespace PasswordManagerAccess.Test.RoboForm
{
    public class UtilTest
    {
        [Fact]
        public void RandomDeviceId_starts_with_B()
        {
            for (var i = 0; i < 10; ++i)
                Assert.StartsWith("B", Util.RandomDeviceId());
        }

        [Fact]
        public void RandomDeviceId_has_correct_length()
        {
            for (var i = 0; i < 10; ++i)
                Assert.Equal(33, Util.RandomDeviceId().Length);
        }

        [Theory]
        [InlineData("dude@example.com", "dude@example.com")] // ordinary username, unchanged
        [InlineData("a=b", "a=3Db")]
        [InlineData("a,b", "a=2Cb")]
        [InlineData("a,b=c", "a=2Cb=3Dc")]
        [InlineData("=,=,", "=3D=2C=3D=2C")] // all occurrences escaped
        public void EscapeUserName_escapes_equals_and_comma(string name, string expected)
        {
            Assert.Equal(expected, Util.EscapeUserName(name));
        }

        [Theory]
        [InlineData("abcXYZ019-_", "abcXYZ019-_")] // URL-safe base64 is already in range
        [InlineData("a,b", "a~b")] // comma becomes ~
        [InlineData(" ", "~")] // below '!' folds up into range
        public void MakeNonceValid_folds_into_printable_ascii_without_comma(string nonce, string expected)
        {
            Assert.Equal(expected, Util.MakeNonceValid(nonce));
        }

        [Fact]
        public void ComputeClientKey_returns_key()
        {
            // Generated with the original JavaScript code
            Assert.Equal("8sbDhSTLwbl0FhiHAxFxGUQvQwcr4JIbpExO64+Jj8o=".Decode64(), Util.ComputeClientKey(TestData.Password, TestData.AuthInfo));
        }

        [Fact]
        public void ComputeClientKey_returns_key_for_md5_algorithm()
        {
            var authInfo = new AuthInfo("sid", "data", "nonce", TestData.AuthInfo.Salt, TestData.AuthInfo.IterationCount, ScramAlgorithm.Md5Sha256);

            // PBKDF2-SHA256 over MD5(password), then HMAC-SHA256
            Assert.Equal("zScKX4nC4QUZ5bLNdFp/NiZGlRDbFnMqCzC9iF9UDvU=".Decode64(), Util.ComputeClientKey(TestData.Password, authInfo));
        }

        [Fact]
        public void ComputeClientKey_returns_64_byte_key_for_sha512_algorithm()
        {
            var authInfo = new AuthInfo("sid", "data", "nonce", TestData.AuthInfo.Salt, TestData.AuthInfo.IterationCount, ScramAlgorithm.Sha512);

            var key = Util.ComputeClientKey(TestData.Password, authInfo);

            // PBKDF2-SHA512, then HMAC-SHA512
            Assert.Equal("4yCGA5X3GWGlLESn73OydlBuUCqvq6yQquZ81D4tIfVcM4e7nGgzzwWuvP5pO1uP/AEfXRhRxD2TgQWoQnVLkw==".Decode64(), key);
            Assert.Equal(64, key.Length);
        }

        [Fact]
        public void HashPassword_returns_hashed_password()
        {
            // TODO: Generate a test case with MD5

            // Generated with the original JavaScript code
            Assert.Equal("b+rd7TUt65+hdE7+lHCBPPWHjxbq6qs0y7zufYfqHto=".Decode64(), Util.HashPassword(TestData.Password, TestData.AuthInfo));
        }
    }
}
