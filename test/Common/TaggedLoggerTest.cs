// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common
{
    public class TaggedLoggerTest
    {
        [Theory]
        // Fully masked: values up to 8 characters
        [InlineData("", "")]
        [InlineData("1", "*")]
        [InlineData("12", "**")]
        [InlineData("123", "***")]
        [InlineData("1234", "****")]
        [InlineData("12345", "*****")]
        [InlineData("123456", "******")]
        [InlineData("1234567", "*******")]
        [InlineData("12345678", "********")]
        // Partially masked: 9 characters and longer
        [InlineData("123456789", "123***789")]
        [InlineData("abcdefghijkl", "abc******jkl")]
        public void Mask_masks_value(string value, string expected)
        {
            // Act
            var masked = TaggedLogger.Mask(value);

            // Assert
            masked.ShouldBe(expected);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(8)]
        [InlineData(9)]
        [InlineData(64)]
        public void Mask_preserves_length(int length)
        {
            // Arrange
            var value = new string('x', length);

            // Act
            var masked = TaggedLogger.Mask(value);

            // Assert
            masked.Length.ShouldBe(length);
        }

        [Theory]
        [InlineData(9)]
        [InlineData(10)]
        [InlineData(64)]
        public void Mask_keeps_three_characters_at_each_end(int length)
        {
            // Arrange
            var value = "abc" + new string('x', length - 6) + "xyz";

            // Act
            var masked = TaggedLogger.Mask(value);

            // Assert
            masked.ShouldStartWith("abc");
            masked.ShouldEndWith("xyz");
            masked.Substring(3, length - 6).ShouldBe(new string('*', length - 6));
        }
    }
}
