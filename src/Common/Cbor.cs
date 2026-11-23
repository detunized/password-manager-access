// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Unicode;

namespace PasswordManagerAccess.Common;

// A minimal CBOR decoder (RFC 8949). The values are decoded to:
//   - unsigned integers: long, or ulong when they don't fit in a long
//   - negative integers: long, the ones that don't fit throw
//   - byte strings: byte[]
//   - text strings: string
//   - arrays: object?[]
//   - maps: Dictionary<object, object?> (the keys are integers or strings)
//   - floats: double
//   - true, false: bool
//   - null, undefined: null
// Tags are not supported. The input is not trusted, so the nesting, the number of values and the size of the maps
// are limited to keep the time and memory in check.
// TODO: Replace the parsing with CborReader from System.Formats.Cbor, see #91
internal static class Cbor
{
    public const int MaxDepth = 64;
    public const int MaxValues = 100_000;
    public const int MaxMapSize = 1_000;
    public const int MaxInputSize = 16 * 1024 * 1024;

    public static object? Decode(byte[] data)
    {
        if (data.Length > MaxInputSize)
            throw MakeError("Input is too large");

        var reader = new Reader(data);
        var value = reader.ReadValue(0);
        if (reader.Offset != data.Length)
            throw MakeError($"Unexpected {data.Length - reader.Offset} trailing bytes");

        return value;
    }

    //
    // Internal
    //

    internal class Reader(byte[] data)
    {
        public int Offset;

        public object? ReadValue(int depth)
        {
            if (depth > MaxDepth)
                throw MakeError("Nesting is too deep");

            if (++_valueCount > MaxValues)
                throw MakeError("Too many values");

            var initial = ReadByte();
            var majorType = initial >> 5;
            var info = initial & 0x1F;

            return majorType switch
            {
                0 => ToUnsigned(ReadArgument(info)),
                1 => -1 - ToLong(ReadArgument(info)),
                2 or 3 => ReadString(info, majorType),
                4 => ReadArray(info, depth),
                5 => ReadMap(info, depth),
                6 => throw MakeError("Tags are not supported"),
                _ => ReadSimpleOrFloat(info),
            };
        }

        internal ulong ReadArgument(int info)
        {
            return info switch
            {
                < 24 => (ulong)info,
                24 => ReadByte(),
                25 => BinaryPrimitives.ReadUInt16BigEndian(ReadBytes(2)),
                26 => BinaryPrimitives.ReadUInt32BigEndian(ReadBytes(4)),
                27 => BinaryPrimitives.ReadUInt64BigEndian(ReadBytes(8)),
                _ => throw MakeError($"Invalid additional information {info}"),
            };
        }

        // Returns byte[] for a byte string and string for a text string. An indefinite-length string is a sequence of
        // definite-length chunks of the same type, and in a text string each chunk must be valid UTF-8 on its own.
        internal object ReadString(int info, int majorType)
        {
            var isText = majorType == 3;
            if (info != IndefiniteLength)
            {
                var bytes = ReadBytes(ToLength(ReadArgument(info)));
                return isText ? DecodeUtf8(bytes) : bytes.ToArray();
            }

            using var binary = new MemoryStream();
            var text = new StringBuilder();
            while (!ReadBreak())
            {
                var chunkInitial = ReadByte();
                var chunkInfo = chunkInitial & 0x1F;
                if (chunkInitial >> 5 != majorType || chunkInfo == IndefiniteLength)
                    throw MakeError("Invalid indefinite-length string chunk");

                var chunk = ReadBytes(ToLength(ReadArgument(chunkInfo)));
                if (isText)
                    text.Append(DecodeUtf8(chunk));
                else
                    binary.Write(chunk);
            }

            return isText ? text.ToString() : binary.ToArray();
        }

        internal object?[] ReadArray(int info, int depth)
        {
            var items = new List<object?>();
            if (info == IndefiniteLength)
            {
                while (!ReadBreak())
                    items.Add(ReadValue(depth + 1));
            }
            else
            {
                var count = ToCount(ReadArgument(info), 1);
                for (var i = 0; i < count; i++)
                    items.Add(ReadValue(depth + 1));
            }

            return items.ToArray();
        }

        internal Dictionary<object, object?> ReadMap(int info, int depth)
        {
            var map = new Dictionary<object, object?>();

            // The key is checked before anything big is decoded. It's not in the error message, as it could be secret.
            void ReadEntry()
            {
                if (map.Count >= MaxMapSize)
                    throw MakeError("Too many map entries");

                if (Offset < data.Length && data[Offset] >> 5 is not (0 or 1 or 3))
                    throw MakeError("Only integer and text map keys are supported");

                var key = ReadValue(depth + 1)!;
                if (map.ContainsKey(key))
                    throw MakeError("Duplicate map key");

                map[key] = ReadValue(depth + 1);
            }

            if (info == IndefiniteLength)
            {
                while (!ReadBreak())
                    ReadEntry();
            }
            else
            {
                var count = ToCount(ReadArgument(info), 2);
                for (var i = 0; i < count; i++)
                    ReadEntry();
            }

            return map;
        }

        internal object? ReadSimpleOrFloat(int info)
        {
            return info switch
            {
                20 => false,
                21 => true,
                22 or 23 => null,
                25 => (double)BinaryPrimitives.ReadHalfBigEndian(ReadBytes(2)),
                26 => (double)BinaryPrimitives.ReadSingleBigEndian(ReadBytes(4)),
                27 => BinaryPrimitives.ReadDoubleBigEndian(ReadBytes(8)),
                _ => throw MakeError($"Unsupported simple value {info}"),
            };
        }

        // Consumes the "break" stop code that terminates indefinite-length items
        internal bool ReadBreak()
        {
            if (Offset >= data.Length)
                throw MakeError("Unexpected end of data");

            if (data[Offset] != Break)
                return false;

            Offset++;
            return true;
        }

        internal byte ReadByte()
        {
            if (Offset >= data.Length)
                throw MakeError("Unexpected end of data");

            return data[Offset++];
        }

        internal ReadOnlySpan<byte> ReadBytes(int length)
        {
            if (length > data.Length - Offset)
                throw MakeError("Unexpected end of data");

            var bytes = data.AsSpan(Offset, length);
            Offset += length;
            return bytes;
        }

        // A count of items that each take at least the given number of bytes can't exceed what's left of the input
        internal int ToCount(ulong value, int minItemSize)
        {
            if (value > (ulong)((data.Length - Offset) / minItemSize))
                throw MakeError("Unexpected end of data");

            return (int)value;
        }

        private int _valueCount;
    }

    internal static object ToUnsigned(ulong value) => value <= long.MaxValue ? (long)value : value;

    internal static long ToLong(ulong value)
    {
        if (value > long.MaxValue)
            throw MakeError("Integer is too large");

        return (long)value;
    }

    internal static int ToLength(ulong value)
    {
        if (value > int.MaxValue)
            throw MakeError("Length is too large");

        return (int)value;
    }

    // Validated up front, the decoder exception would have the invalid bytes in it and they could be secret
    internal static string DecodeUtf8(ReadOnlySpan<byte> bytes)
    {
        if (!Utf8.IsValid(bytes))
            throw MakeError("Invalid UTF-8 in a text string");

        return Encoding.UTF8.GetString(bytes);
    }

    internal static InternalErrorException MakeError(string message) => new($"Invalid CBOR: {message}");

    private const int IndefiniteLength = 31;
    private const byte Break = 0xFF;
}
