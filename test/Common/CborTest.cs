// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Linq;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

public class CborTest
{
    // Examples from RFC 8949, Appendix A
    [Theory]
    [InlineData("00", 0L)]
    [InlineData("17", 23L)]
    [InlineData("1818", 24L)]
    [InlineData("1903e8", 1000L)]
    [InlineData("1a000f4240", 1000000L)]
    [InlineData("1b000000e8d4a51000", 1000000000000L)]
    [InlineData("1b7fffffffffffffff", long.MaxValue)] // The largest long
    [InlineData("1b8000000000000000", 9223372036854775808UL)] // The smallest that doesn't fit in a long
    [InlineData("1bffffffffffffffff", ulong.MaxValue)] // RFC 8949, Appendix A
    // Examples from RFC 8949, Appendix A
    [InlineData("20", -1L)]
    [InlineData("3863", -100L)]
    [InlineData("3903e7", -1000L)]
    [InlineData("3b7fffffffffffffff", long.MinValue)] // The smallest long
    // Examples from RFC 8949, Appendix A
    [InlineData("f4", false)]
    [InlineData("f5", true)]
    [InlineData("f6", null)]
    [InlineData("f7", null)]
    [InlineData("6161", "a")]
    [InlineData("6449455446", "IETF")]
    [InlineData("62225c", "\"\\")]
    [InlineData("63e6b0b4", "水")]
    [InlineData("7f657374726561646d696e67ff", "streaming")]
    [InlineData("f93c00", 1.0)]
    [InlineData("fa47c35000", 100000.0)]
    [InlineData("fb3ff199999999999a", 1.1)]
    public void Decode_returns_scalar(string hex, object? expected)
    {
        // Arrange
        var data = hex.DecodeHex();

        // Act
        var value = Cbor.Decode(data);

        // Assert
        value.ShouldBe(expected);
        value?.GetType().ShouldBe(expected?.GetType());
    }

    // Examples from RFC 8949, Appendix A
    [Theory]
    [InlineData("40", "")]
    [InlineData("4401020304", "01020304")]
    [InlineData("5f42010243030405ff", "0102030405")]
    public void Decode_returns_byte_string(string hex, string expected)
    {
        // Arrange
        var data = hex.DecodeHex();

        // Act
        var value = Cbor.Decode(data);

        // Assert
        value.ShouldBe(expected.DecodeHex());
    }

    // Examples from RFC 8949, Appendix A
    [Theory]
    [InlineData("8301820203820405")]
    [InlineData("9f018202039f0405ffff")]
    [InlineData("9f01820203820405ff")]
    [InlineData("83018202039f0405ff")]
    public void Decode_returns_nested_arrays(string hex)
    {
        // Arrange
        var data = hex.DecodeHex();

        // Act
        var value = Cbor.Decode(data);

        // Assert
        value.ShouldBe(new object?[] { 1L, new object?[] { 2L, 3L }, new object?[] { 4L, 5L } });
    }

    // Examples from RFC 8949, Appendix A
    [Theory]
    [InlineData("a26161016162820203")]
    [InlineData("bf61610161629f0203ffff")]
    public void Decode_returns_map_with_text_keys(string hex)
    {
        // Arrange
        var data = hex.DecodeHex();

        // Act
        var map = Cbor.Decode(data).ShouldBeOfType<Dictionary<object, object?>>();

        // Assert
        map.Count.ShouldBe(2);
        map["a"].ShouldBe(1L);
        map["b"].ShouldBe(new object?[] { 2L, 3L });
    }

    // The example {1: 2, 3: 4} from RFC 8949, Appendix A
    [Fact]
    public void Decode_returns_map_with_integer_keys()
    {
        // Arrange
        var data = "a201020304".DecodeHex();

        // Act
        var map = Cbor.Decode(data).ShouldBeOfType<Dictionary<object, object?>>();

        // Assert
        map.Count.ShouldBe(2);
        map[1L].ShouldBe(2L);
        map[3L].ShouldBe(4L);
    }

    // Invalid input, and valid input the decoder doesn't support
    [Theory]
    [InlineData("", "Unexpected end of data")]
    [InlineData("0000", "Unexpected 1 trailing bytes")]
    [InlineData("18", "Unexpected end of data")] // RFC 8949, Appendix F.1
    [InlineData("1c", "Invalid additional information 28")] // RFC 8949, Appendix F.1
    [InlineData("3bffffffffffffffff", "Integer is too large")] // RFC 8949, Appendix A, doesn't fit in a long
    [InlineData("4401", "Unexpected end of data")]
    [InlineData("5b0000000100000000", "Length is too large")]
    [InlineData("5f4101", "Unexpected end of data")]
    [InlineData("5f6161ff", "Invalid indefinite-length string chunk")]
    [InlineData("62c328", "Invalid UTF-8 in a text string")]
    [InlineData("9b00000000ffffffff", "Unexpected end of data")]
    [InlineData("9f01", "Unexpected end of data")]
    [InlineData("830101", "Unexpected end of data")]
    [InlineData("a2010203", "Unexpected end of data")]
    [InlineData("a201020103", "Duplicate map key")]
    [InlineData("a2617801617802", "Duplicate map key")]
    [InlineData("a1820101f6", "Only integer and text map keys are supported")]
    [InlineData("a1f601", "Only integer and text map keys are supported")]
    [InlineData("7f6161", "Unexpected end of data")]
    [InlineData("7f61c261a2ff", "Invalid UTF-8 in a text string")]
    [InlineData("c074323031332d30332d32315432303a30343a30305a", "Tags are not supported")] // RFC 8949, Appendix A, 0("2013-03-21T20:04:00Z")
    [InlineData("bb00000000000000020102", "Unexpected end of data")]
    [InlineData("f0", "Unsupported simple value 16")] // RFC 8949, Appendix A, simple(16)
    [InlineData("ff", "Unsupported simple value 31")] // RFC 8949, Appendix F.1
    public void Decode_throws_on_invalid_input(string hex, string message)
    {
        // Arrange
        var data = hex.DecodeHex();

        // Act
        var act = () => Cbor.Decode(data);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe($"Invalid CBOR: {message}");
    }

    [Fact]
    public void Decode_throws_on_array_count_beyond_input()
    {
        // Arrange
        // 64 nested arrays that each claim 2^31 - 2 items
        var nested = Enumerable.Range(0, 64).SelectMany(_ => "9a7ffffffe".DecodeHex()).ToArray();

        // Act
        var act = () => Cbor.Decode(nested);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid CBOR: Unexpected end of data");
    }

    [Fact]
    public void Decode_throws_on_too_many_values()
    {
        // Arrange
        // An array of 100,000 zeros, which makes 100,001 values with the array itself
        var data = "9a000186a0".DecodeHex().Concat(new byte[Cbor.MaxValues]).ToArray();

        // Act
        var act = () => Cbor.Decode(data);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid CBOR: Too many values");
    }

    [Fact]
    public void Decode_throws_on_too_many_map_entries()
    {
        // Arrange
        // A map of 1,001 entries {0: 0, 1: 0, ...}
        var entries = Enumerable.Range(0, Cbor.MaxMapSize + 1).SelectMany(x => new byte[] { 0x19, (byte)(x >> 8), (byte)x, 0x00 });
        var data = "b903e9".DecodeHex().Concat(entries).ToArray();

        // Act
        var act = () => Cbor.Decode(data);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid CBOR: Too many map entries");
    }

    [Fact]
    public void Decode_does_not_keep_invalid_utf8_in_exception()
    {
        // Arrange
        // A text string with the invalid UTF-8 sequence c3 28
        var data = "62c328".DecodeHex();

        // Act
        var act = () => Cbor.Decode(data);

        // Assert
        Should.Throw<InternalErrorException>(act).InnerException.ShouldBeNull();
    }

    [Fact]
    public void Decode_throws_on_too_large_input()
    {
        // Arrange
        var data = new byte[Cbor.MaxInputSize + 1];

        // Act
        var act = () => Cbor.Decode(data);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid CBOR: Input is too large");
    }

    [Fact]
    public void Decode_throws_on_too_deep_nesting()
    {
        // Arrange
        var nested = new byte[100];
        System.Array.Fill(nested, (byte)0x81);

        // Act
        var act = () => Cbor.Decode(nested);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid CBOR: Nesting is too deep");
    }

    [Theory]
    [MemberData(nameof(Rfc8949MalformedExamples))]
    public void Decode_throws_on_malformed_examples_from_rfc(string hex)
    {
        // Arrange
        var data = hex.DecodeHex();

        // Act
        var act = () => Cbor.Decode(data);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldStartWith("Invalid CBOR: ");
    }

    //
    // Data
    //

    // The examples of CBOR data items that are not well-formed from RFC 8949, Appendix F.1, copied as they are
    public static readonly TheoryData<string> Rfc8949MalformedExamples = new(new[]
            {
                // End of input in a head
                "18, 19, 1a, 1b, 19 01, 1a 01 02, 1b 01 02 03 04 05 06 07, 38, 58, 78, 98, 9a 01 ff 00, b8, d8, f8, f9 00, "
                    + "fa 00 00, fb 00 00 00",
                // Definite-length strings with short data
                "41, 61, 5a ff ff ff ff 00, 5b ff ff ff ff ff ff ff ff 01 02 03, 7a ff ff ff ff 00, " + "7b 7f ff ff ff ff ff ff ff 01 02 03",
                // Definite-length maps and arrays not closed with enough items
                "81, 81 81 81 81 81 81 81 81 81, 82 00, a1, a2 01 02, a1 00, a2 00 00 00",
                // Tag number not followed by tag content
                "c0",
                // Indefinite-length strings not closed by a "break" stop code
                "5f 41 00, 7f 61 00",
                // Indefinite-length maps and arrays not closed by a "break" stop code
                "9f, 9f 01 02, bf, bf 01 02 01 02, 81 9f, 9f 80 00, 9f 9f 9f 9f 9f ff ff ff ff, 9f 81 9f 81 9f 9f ff ff ff",
                // Reserved additional information values
                "1c, 1d, 1e, 3c, 3d, 3e, 5c, 5d, 5e, 7c, 7d, 7e, 9c, 9d, 9e, bc, bd, be, dc, dd, de, fc, fd, fe",
                // Reserved two-byte encodings of simple values
                "f8 00, f8 01, f8 18, f8 1f",
                // Indefinite-length string chunks not of the correct type
                "5f 00 ff, 5f 21 ff, 5f 61 00 ff, 5f 80 ff, 5f a0 ff, 5f c0 00 ff, 5f e0 ff, 7f 41 00 ff",
                // Indefinite-length string chunks not definite length
                "5f 5f 41 00 ff ff, 7f 7f 61 00 ff ff",
                // Break occurring on its own outside of an indefinite-length item
                "ff",
                // Break occurring in a definite-length array or map or a tag
                "81 ff, 82 00 ff, a1 ff, a1 ff 00, a1 00 ff, a2 00 00 ff, 9f 81 ff, 9f 82 9f 81 9f 9f ff ff ff ff",
                // Break in an indefinite-length map that would lead to an odd number of items (break in a value position)
                "bf 00 ff, bf 00 00 00 ff",
                // Major type 0, 1, 6 with additional information 31
                "1f, 3f, df",
            }.SelectMany(x => x.Split(", ")).Select(x => x.Replace(" ", "")));
}
