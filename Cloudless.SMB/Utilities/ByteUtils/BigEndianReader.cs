/* Copyright (C) 2012-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Buffers.Binary;

#nullable enable

namespace Cloudless.SMB.Utilities;

public class BigEndianReader
{
    public static short ReadInt16(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 2;
        return BigEndianConverter.ToInt16(buffer, offset - 2);
    }

    public static ushort ReadUInt16(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 2;
        return BigEndianConverter.ToUInt16(buffer, offset - 2);
    }

    public static uint ReadUInt24(ReadOnlySpan<byte> buffer, int offset)
    {
        ReadOnlySpan<byte> bytes = buffer.Slice(offset, 3);
        return (uint)((bytes[0] << 16) | (bytes[1] << 8) | bytes[2]);
    }

    public static uint ReadUInt24(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 3;
        return ReadUInt24(buffer, offset - 3);
    }

    public static int ReadInt32(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 4;
        return BigEndianConverter.ToInt32(buffer, offset - 4);
    }

    public static uint ReadUInt32(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 4;
        return BigEndianConverter.ToUInt32(buffer, offset - 4);
    }

    public static long ReadInt64(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 8;
        return BigEndianConverter.ToInt64(buffer, offset - 8);
    }

    public static ulong ReadUInt64(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 8;
        return BigEndianConverter.ToUInt64(buffer, offset - 8);
    }

    public static Guid ReadGuid(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 16;
        return BigEndianConverter.ToGuid(buffer, offset - 16);
    }

    public static short ReadInt16(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[2];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadInt16BigEndian(buffer);
    }

    public static ushort ReadUInt16(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[2];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadUInt16BigEndian(buffer);
    }

    public static uint ReadUInt24(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[3];
        stream.ReadExactly(buffer);
        return ReadUInt24(buffer, 0);
    }

    public static int ReadInt32(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[4];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadInt32BigEndian(buffer);
    }

    public static uint ReadUInt32(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[4];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadUInt32BigEndian(buffer);
    }

    public static long ReadInt64(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[8];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadInt64BigEndian(buffer);
    }

    public static ulong ReadUInt64(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[8];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadUInt64BigEndian(buffer);
    }

    public static Guid ReadGuid(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[16];
        stream.ReadExactly(buffer);
        return new Guid(buffer, bigEndian: true);
    }
}
