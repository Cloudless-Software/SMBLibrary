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

public class BigEndianWriter
{
    public static void WriteInt16(Span<byte> buffer, int offset, short value)
    {
        BinaryPrimitives.WriteInt16BigEndian(buffer.Slice(offset), value);
    }

    public static void WriteInt16(Span<byte> buffer, ref int offset, short value)
    {
        WriteInt16(buffer, offset, value);
        offset += 2;
    }

    public static void WriteUInt16(Span<byte> buffer, int offset, ushort value)
    {
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(offset), value);
    }

    public static void WriteUInt16(Span<byte> buffer, ref int offset, ushort value)
    {
        WriteUInt16(buffer, offset, value);
        offset += 2;
    }

    /// <summary>
    /// Writes the low 24 bits of value, most significant byte first.
    /// </summary>
    public static void WriteUInt24(Span<byte> buffer, int offset, uint value)
    {
        Span<byte> bytes = buffer.Slice(offset, 3);
        bytes[0] = (byte)(value >> 16);
        bytes[1] = (byte)(value >> 8);
        bytes[2] = (byte)value;
    }

    public static void WriteUInt24(Span<byte> buffer, ref int offset, uint value)
    {
        WriteUInt24(buffer, offset, value);
        offset += 3;
    }

    public static void WriteInt32(Span<byte> buffer, int offset, int value)
    {
        BinaryPrimitives.WriteInt32BigEndian(buffer.Slice(offset), value);
    }

    public static void WriteInt32(Span<byte> buffer, ref int offset, int value)
    {
        WriteInt32(buffer, offset, value);
        offset += 4;
    }

    public static void WriteUInt32(Span<byte> buffer, int offset, uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(offset), value);
    }

    public static void WriteUInt32(Span<byte> buffer, ref int offset, uint value)
    {
        WriteUInt32(buffer, offset, value);
        offset += 4;
    }

    public static void WriteInt64(Span<byte> buffer, int offset, long value)
    {
        BinaryPrimitives.WriteInt64BigEndian(buffer.Slice(offset), value);
    }

    public static void WriteInt64(Span<byte> buffer, ref int offset, long value)
    {
        WriteInt64(buffer, offset, value);
        offset += 8;
    }

    public static void WriteUInt64(Span<byte> buffer, int offset, ulong value)
    {
        BinaryPrimitives.WriteUInt64BigEndian(buffer.Slice(offset), value);
    }

    public static void WriteUInt64(Span<byte> buffer, ref int offset, ulong value)
    {
        WriteUInt64(buffer, offset, value);
        offset += 8;
    }

    public static void WriteGuid(Span<byte> buffer, int offset, Guid value)
    {
        if (!value.TryWriteBytes(buffer.Slice(offset, 16), bigEndian: true, out _))
        {
            throw new ArgumentOutOfRangeException(nameof(offset));
        }
    }

    public static void WriteGuid(Span<byte> buffer, ref int offset, Guid value)
    {
        WriteGuid(buffer, offset, value);
        offset += 16;
    }

    public static void WriteInt16(Stream stream, short value)
    {
        Span<byte> bytes = stackalloc byte[2];
        BinaryPrimitives.WriteInt16BigEndian(bytes, value);
        stream.Write(bytes);
    }

    public static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> bytes = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        stream.Write(bytes);
    }

    public static void WriteUInt24(Stream stream, uint value)
    {
        Span<byte> bytes = stackalloc byte[3];
        WriteUInt24(bytes, 0, value);
        stream.Write(bytes);
    }

    public static void WriteInt32(Stream stream, int value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        stream.Write(bytes);
    }

    public static void WriteUInt32(Stream stream, uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        stream.Write(bytes);
    }

    public static void WriteInt64(Stream stream, long value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        stream.Write(bytes);
    }

    public static void WriteUInt64(Stream stream, ulong value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
        stream.Write(bytes);
    }

    public static void WriteGuid(Stream stream, Guid value)
    {
        Span<byte> bytes = stackalloc byte[16];
        value.TryWriteBytes(bytes, bigEndian: true, out _);
        stream.Write(bytes);
    }
}
