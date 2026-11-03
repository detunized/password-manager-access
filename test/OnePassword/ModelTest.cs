// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Text.Json;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.OnePassword;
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
