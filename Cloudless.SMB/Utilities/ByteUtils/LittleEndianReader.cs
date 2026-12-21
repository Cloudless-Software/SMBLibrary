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

public class LittleEndianReader
{
    public static short ReadInt16(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 2;
        return LittleEndianConverter.ToInt16(buffer, offset - 2);
    }

    public static ushort ReadUInt16(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 2;
        return LittleEndianConverter.ToUInt16(buffer, offset - 2);
    }

    public static int ReadInt32(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 4;
        return LittleEndianConverter.ToInt32(buffer, offset - 4);
    }

    public static uint ReadUInt32(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 4;
        return LittleEndianConverter.ToUInt32(buffer, offset - 4);
    }

    public static long ReadInt64(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 8;
        return LittleEndianConverter.ToInt64(buffer, offset - 8);
    }

    public static ulong ReadUInt64(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 8;
        return LittleEndianConverter.ToUInt64(buffer, offset - 8);
    }

    public static Guid ReadGuid(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset += 16;
        return LittleEndianConverter.ToGuid(buffer, offset - 16);
    }

    public static short ReadInt16(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[2];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadInt16LittleEndian(buffer);
    }

    public static ushort ReadUInt16(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[2];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadUInt16LittleEndian(buffer);
    }

    public static int ReadInt32(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[4];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadInt32LittleEndian(buffer);
    }

    public static uint ReadUInt32(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[4];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadUInt32LittleEndian(buffer);
    }

    public static long ReadInt64(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[8];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadInt64LittleEndian(buffer);
    }

    public static ulong ReadUInt64(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[8];
        stream.ReadExactly(buffer);
        return BinaryPrimitives.ReadUInt64LittleEndian(buffer);
    }

    public static Guid ReadGuid(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[16];
        stream.ReadExactly(buffer);
        return new Guid(buffer, bigEndian: false);
    }
}
