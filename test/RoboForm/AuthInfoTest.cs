// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using PasswordManagerAccess.Common;
using PasswordManagerAccess.RoboForm;
using Xunit;

namespace PasswordManagerAccess.Test.RoboForm
{
    public class AuthInfoTest
    {
        [Fact]
        public void Properties_are_set()
        {
            var info = new AuthInfo("sid", "data", "nonce", "salt".ToBytes(), 1337, ScramAlgorithm.Md5Sha256);

            Assert.Equal("sid", info.Sid);
            Assert.Equal("data", info.Data);
            Assert.Equal("nonce", info.Nonce);
            Assert.Equal("salt".ToBytes(), info.Salt);
            Assert.Equal(1337, info.IterationCount);
            Assert.Equal(ScramAlgorithm.Md5Sha256, info.Algorithm);
        }

        [Fact]
        public void Parse_returns_AuthInfo()
        {
            var info = AuthInfo.Parse(TestData.EncodedAuthInfoHeader);

            Assert.Equal(TestData.AuthInfo.Sid, info.Sid);
            Assert.Equal(TestData.AuthInfo.Data, info.Data);
            Assert.Equal(TestData.AuthInfo.Nonce, info.Nonce);
            Assert.Equal(TestData.AuthInfo.Salt, info.Salt);
            Assert.Equal(TestData.AuthInfo.IterationCount, info.IterationCount);
            Assert.Equal(TestData.AuthInfo.Algorithm, info.Algorithm);
        }

        [Fact]
        public void ParseAuthInfo_throws_on_missing_parts()
        {
            Exceptions.AssertThrowsInternalError(() => AuthInfo.Parse("SibAuth"), "Invalid auth info format");
        }

        [Fact]
        public void ParseAuthInfo_throws_on_invalid_realm()
        {
            Exceptions.AssertThrowsInternalError(() => AuthInfo.Parse("Realm sid=\"\",data=\"\""), "Invalid auth info realm");
        }

        [Fact]
        public void ParseAuthInfo_throws_on_invalid_parameters_format()
        {
            Exceptions.AssertThrowsInternalError(() => AuthInfo.Parse("SibAuth sid=,data="), "Invalid auth info parameter format");
        }

        [Fact]
        public void ParseAuthInfo_throws_on_missing_sid()
        {
            Exceptions.AssertThrowsInternalError(() => AuthInfo.Parse("SibAuth data=\"\""), "Invalid auth info");
        }

        [Fact]
        public void ParseAuthInfo_throws_on_missing_data()
        {
            Exceptions.AssertThrowsInternalError(() => AuthInfo.Parse("SibAuth sid=\"\""), "Invalid auth info");
        }

        [Theory]
        [InlineData("")]
        [InlineData(",,,")]
        [InlineData("s=c2FsdA==,i=1337")]
        [InlineData("r=nonce,i=1337")]
        [InlineData("r=nonce,s=c2FsdA==")]
        public void ParseAuthInfo_throws_on_invalid_data(string data)
        {
            Exceptions.AssertThrowsInternalError(() => AuthInfo.Parse($"SibAuth sid=\"sid\",data=\"{data.ToBase64()}\""), "Invalid auth info");
        }

        [Fact]
        public void ParseAuthInfo_parses_sha256_when_o_is_absent()
        {
            Assert.Equal(ScramAlgorithm.Sha256, AlgorithmOf("r=nonce,s=c2FsdA==,i=1337"));
        }

        [Fact]
        public void ParseAuthInfo_parses_sha256_when_o_is_empty()
        {
            Assert.Equal(ScramAlgorithm.Sha256, AlgorithmOf("r=nonce,s=c2FsdA==,i=1337,o="));
        }

        [Fact]
        public void ParseAuthInfo_parses_md5()
        {
            Assert.Equal(ScramAlgorithm.Md5Sha256, AlgorithmOf("r=nonce,s=c2FsdA==,i=1337,o=pwdMD5"));
        }

        [Fact]
        public void ParseAuthInfo_parses_sha512()
        {
            Assert.Equal(ScramAlgorithm.Sha512, AlgorithmOf("r=nonce,s=c2FsdA==,i=1337,o=s256ps512"));
        }

        [Fact]
        public void ParseAuthInfo_throws_on_unsupported_algorithm()
        {
            var data = "r=nonce,s=c2FsdA==,i=1337,o=somethingnew".ToBase64();

            Exceptions.AssertThrowsUnsupportedFeature(() => AuthInfo.Parse($"SibAuth sid=\"sid\",data=\"{data}\""), "not supported");
        }

        private static ScramAlgorithm AlgorithmOf(string data)
        {
            return AuthInfo.Parse($"SibAuth sid=\"sid\",data=\"{data.ToBase64()}\"").Algorithm;
        }
    }
}
