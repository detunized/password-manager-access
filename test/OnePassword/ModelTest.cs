// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Text.Json;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.OnePassword;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.OnePassword
{
    public class ModelTest : TestBase
    {
        [Fact]
        public void VaultItemDetails_parses_with_all_types_of_fields()
        {
            // Arrange
            var json = GetFixture("vault-item-with-lots-of-fields");

            // Act
            var details = JsonSerializer.Deserialize<Model.VaultItemDetails>(json, JsonOptions.Default);

            // Assert
            Assert.Equal(2, details.Sections!.Length);
            Assert.Equal(6, details.Sections[0].Fields!.Length);
            Assert.Equal(6, details.Sections[1].Fields!.Length);
        }

        [Theory]
        [InlineData("\"-_-_\"", new byte[] { 0xFB, 0xFF, 0xBF })]
        [InlineData("\"YWJjZA\"", new byte[] { 0x61, 0x62, 0x63, 0x64 })]
        [InlineData("\"YWJjZA==\"", new byte[] { 0x61, 0x62, 0x63, 0x64 })]
        [InlineData("\"+/+/\"", new byte[] { 0xFB, 0xFF, 0xBF })] // Regular Base64
        [InlineData("\"YW Jj\"", new byte[] { 0x61, 0x62, 0x63 })] // Whitespace
        [InlineData("\"\\u0059WJj\"", new byte[] { 0x61, 0x62, 0x63 })] // Escaped
        [InlineData("\"\"", new byte[] { })]
        public void Base64Value_decodes_base64(string json, byte[] expected)
        {
            // Act
            var value = JsonSerializer.Deserialize<Model.Base64Value>(json, JsonOptions.Default);

            // Assert
            value.Decode().ShouldBe(expected);
        }

        [Theory]
        [InlineData("\"Y\"")]
        [InlineData("\"YW*j\"")]
        public void Base64Value_defers_invalid_base64_until_decoded(string json)
        {
            // Act
            var value = JsonSerializer.Deserialize<Model.Base64Value>(json, JsonOptions.Default);

            // Assert
            Should.Throw<FormatException>(() => value.Decode());
        }

        [Theory]
        [InlineData("5")]
        [InlineData("{}")]
        [InlineData("[]")]
        public void Base64Value_throws_on_non_string(string json)
        {
            // Act/Assert
            Should.Throw<JsonException>(() => JsonSerializer.Deserialize<Model.Base64Value>(json, JsonOptions.Default));
        }

        [Fact]
        public void Encrypted_keeps_null_and_missing_iv_apart_from_ciphertext()
        {
            // Act
            var missing = JsonSerializer.Deserialize<Model.Encrypted>(
                """{"kid":"k","enc":"A256GCM","cty":"b5+jwk+json","data":"YWJj"}""",
                JsonOptions.Default
            );
            var nullIv = JsonSerializer.Deserialize<Model.Encrypted>(
                """{"kid":"k","enc":"A256GCM","cty":"b5+jwk+json","iv":null,"data":"YWJj"}""",
                JsonOptions.Default
            );

            // Assert
            missing.Iv.ShouldBeNull();
            nullIv.Iv.ShouldBeNull();
            missing.Ciphertext.Decode().ShouldBe("abc".ToBytes());
        }

        [Fact]
        public void Encrypted_requires_data()
        {
            // Act/Assert
            Should.Throw<JsonException>(
                () => JsonSerializer.Deserialize<Model.Encrypted>("""{"kid":"k","enc":"A256GCM","cty":"b5+jwk+json"}""", JsonOptions.Default)
            );
        }

        [Fact]
        public void Encrypted_fails_on_null_data_only_when_used()
        {
            // Arrange
            var encrypted = JsonSerializer.Deserialize<Model.Encrypted>(
                """{"kid":"k","enc":"A256GCM","cty":"b5+jwk+json","data":null}""",
                JsonOptions.Default
            );

            // Act/Assert
            Should.Throw<NullReferenceException>(() => Encrypted.Parse(encrypted));
        }

        [Theory]
        [InlineData("""{"kid":"k","enc":"A256GCM","cty":"b5+jwk+json","iv":"AAEC","data":"YWJj"}""")]
        [InlineData("""{"kid":"k","enc":"A256GCM","cty":"b5+jwk+json","iv":"AA EC","data":"YW Jj"}""")]
        public void Encrypted_serializes_back_to_same_bytes(string json)
        {
            // Arrange
            var encrypted = JsonSerializer.Deserialize<Model.Encrypted>(json, JsonOptions.Default);

            // Act
            var roundTrip = JsonSerializer.Deserialize<Model.Encrypted>(
                JsonSerializer.Serialize(encrypted, JsonOptions.Default),
                JsonOptions.Default
            );

            // Assert
            roundTrip.Iv!.Value.Decode().ShouldBe(encrypted.Iv!.Value.Decode());
            roundTrip.Ciphertext.Decode().ShouldBe(encrypted.Ciphertext.Decode());
        }

        [Fact]
        public void VaultItem_parses_createdAt_and_updatedAt()
        {
            var json = GetFixture("get-vault-item-response");
            var response = JsonSerializer.Deserialize<Model.SingleVaultItem>(json);
            Assert.Equal("2016-08-04T13:15:10Z", response.Item.CreatedAt);
            Assert.Equal("2016-08-04T13:16:07Z", response.Item.UpdatedAt);
        }

        [Fact]
        public void VaultItem_handles_missing_createdAt_and_updatedAt()
        {
            var json = MakeVaultItemJson("");
            var item = JsonSerializer.Deserialize<Model.VaultItem>(json);
            Assert.Null(item.CreatedAt);
            Assert.Null(item.UpdatedAt);
        }

        [Fact]
        public void VaultItem_handles_invalid_createdAt_and_updatedAt()
        {
            var json = MakeVaultItemJson(@"""createdAt"": ""not-a-date"", ""updatedAt"": ""also-not-a-date"",");
            var item = JsonSerializer.Deserialize<Model.VaultItem>(json);
            Assert.Equal("not-a-date", item.CreatedAt);
            Assert.Equal("also-not-a-date", item.UpdatedAt);
        }

        [Fact]
        public void VaultItem_ParseDateTime_parses_valid_date()
        {
            var result = VaultItem.ParseDateTime("2016-08-04T13:15:10Z");
            Assert.Equal(new DateTime(2016, 8, 4, 13, 15, 10, DateTimeKind.Utc), result);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("not-a-date")]
        public void VaultItem_ParseDateTime_returns_default_for_invalid(string input)
        {
            var result = VaultItem.ParseDateTime(input);
            Assert.Equal(default(DateTime), result);
        }

        //
        // Helpers
        //

        private static string MakeVaultItemJson(string dates) =>
            @"{
                ""uuid"": ""test-id"",
                ""templateUuid"": ""001"",
                ""trashed"": ""N"",
                "
            + dates
            + @"
                ""itemVersion"": 1,
                ""encryptedBy"": ""test-key"",
                ""encOverview"": { ""kid"": ""test-key"", ""enc"": ""A256GCM"", ""cty"": ""b5+jwk+json"", ""iv"": ""test-iv"", ""data"": ""test-data"" },
                ""encDetails"": { ""kid"": ""test-key"", ""enc"": ""A256GCM"", ""cty"": ""b5+jwk+json"", ""iv"": ""test-iv"", ""data"": ""test-data"" }
            }";
    }
}
