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

public class BigEndianConverter
{
    public static ushort ToUInt16(ReadOnlySpan<byte> buffer, int offset)
    {
        return BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(offset));
    }

    public static short ToInt16(ReadOnlySpan<byte> buffer, int offset)
    {
        return BinaryPrimitives.ReadInt16BigEndian(buffer.Slice(offset));
    }

    public static uint ToUInt32(ReadOnlySpan<byte> buffer, int offset)
    {
        return BinaryPrimitives.ReadUInt32BigEndian(buffer.Slice(offset));
    }

    public static int ToInt32(ReadOnlySpan<byte> buffer, int offset)
    {
        return BinaryPrimitives.ReadInt32BigEndian(buffer.Slice(offset));
    }

    public static ulong ToUInt64(ReadOnlySpan<byte> buffer, int offset)
    {
        return BinaryPrimitives.ReadUInt64BigEndian(buffer.Slice(offset));
    }

    public static long ToInt64(ReadOnlySpan<byte> buffer, int offset)
    {
        return BinaryPrimitives.ReadInt64BigEndian(buffer.Slice(offset));
    }

    public static Guid ToGuid(ReadOnlySpan<byte> buffer, int offset)
    {
        return new Guid(buffer.Slice(offset, 16), bigEndian: true);
    }

    public static byte[] GetBytes(ushort value)
    {
        byte[] result = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(result, value);
        return result;
    }

    public static byte[] GetBytes(short value)
    {
        byte[] result = new byte[2];
        BinaryPrimitives.WriteInt16BigEndian(result, value);
        return result;
    }

    public static byte[] GetBytes(uint value)
    {
        byte[] result = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(result, value);
        return result;
    }

    public static byte[] GetBytes(int value)
    {
        byte[] result = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(result, value);
        return result;
    }

    public static byte[] GetBytes(ulong value)
    {
        byte[] result = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(result, value);
        return result;
    }

    public static byte[] GetBytes(long value)
    {
        byte[] result = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(result, value);
        return result;
    }

    public static byte[] GetBytes(Guid value)
    {
        return value.ToByteArray(bigEndian: true);
    }
}
