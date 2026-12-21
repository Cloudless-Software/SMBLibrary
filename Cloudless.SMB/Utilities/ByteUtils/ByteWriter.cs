/* Copyright (C) 2012-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Text;

#nullable enable

namespace Cloudless.SMB.Utilities;

public class ByteWriter
{
    public static void WriteByte(Span<byte> buffer, int offset, byte value)
    {
        buffer[offset] = value;
    }

    public static void WriteByte(Span<byte> buffer, ref int offset, byte value)
    {
        buffer[offset] = value;
        offset += 1;
    }

    public static void WriteBytes(Span<byte> buffer, int offset, byte[] bytes)
    {
        WriteBytes(buffer, offset, bytes, bytes.Length);
    }

    public static void WriteBytes(Span<byte> buffer, ref int offset, byte[] bytes)
    {
        WriteBytes(buffer, offset, bytes);
        offset += bytes.Length;
    }

    public static void WriteBytes(Span<byte> buffer, int offset, byte[] bytes, int length)
    {
        bytes.AsSpan(0, length).CopyTo(buffer.Slice(offset));
    }

    public static void WriteBytes(Span<byte> buffer, ref int offset, byte[] bytes, int length)
    {
        WriteBytes(buffer, offset, bytes, length);
        offset += length;
    }

    public static void WriteAnsiString(Span<byte> buffer, int offset, string value)
    {
        WriteAnsiString(buffer, offset, value, value.Length);
    }

    public static void WriteAnsiString(Span<byte> buffer, ref int offset, string value)
    {
        WriteAnsiString(buffer, ref offset, value, value.Length);
    }

    /// <summary>
    /// Writes value as Latin-1 (one byte per character), cut to maximumLength characters.
    /// </summary>
    public static void WriteAnsiString(Span<byte> buffer, int offset, string value, int maximumLength)
    {
        int length = Math.Min(value.Length, maximumLength);
        Encoding.Latin1.GetBytes(value.AsSpan(0, length), buffer.Slice(offset, length));
    }

    public static void WriteAnsiString(Span<byte> buffer, ref int offset, string value, int fieldLength)
    {
        WriteAnsiString(buffer, offset, value, fieldLength);
        offset += fieldLength;
    }

    public static void WriteUTF16String(Span<byte> buffer, int offset, string value)
    {
        WriteUTF16String(buffer, offset, value, value.Length);
    }

    public static void WriteUTF16String(Span<byte> buffer, ref int offset, string value)
    {
        WriteUTF16String(buffer, ref offset, value, value.Length);
    }

    /// <summary>
    /// Writes value as UTF-16 little-endian, cut to maximumNumberOfCharacters characters.
    /// </summary>
    public static void WriteUTF16String(Span<byte> buffer, int offset, string value, int maximumNumberOfCharacters)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(value);
        int numberOfBytes = Math.Min(value.Length, maximumNumberOfCharacters) * 2;
        bytes.AsSpan(0, numberOfBytes).CopyTo(buffer.Slice(offset));
    }

    public static void WriteUTF16String(Span<byte> buffer, ref int offset, string value, int numberOfCharacters)
    {
        WriteUTF16String(buffer, offset, value, numberOfCharacters);
        offset += numberOfCharacters * 2;
    }

    public static void WriteNullTerminatedAnsiString(Span<byte> buffer, int offset, string value)
    {
        WriteAnsiString(buffer, offset, value);
        WriteByte(buffer, offset + value.Length, 0x00);
    }

    public static void WriteNullTerminatedAnsiString(Span<byte> buffer, ref int offset, string value)
    {
        WriteNullTerminatedAnsiString(buffer, offset, value);
        offset += value.Length + 1;
    }

    public static void WriteNullTerminatedUTF16String(Span<byte> buffer, int offset, string value)
    {
        WriteUTF16String(buffer, offset, value);
        buffer.Slice(offset + value.Length * 2, 2).Clear();
    }

    public static void WriteNullTerminatedUTF16String(Span<byte> buffer, ref int offset, string value)
    {
        WriteNullTerminatedUTF16String(buffer, offset, value);
        offset += value.Length * 2 + 2;
    }

    public static void WriteBytes(Stream stream, byte[] bytes)
    {
        stream.Write(bytes, 0, bytes.Length);
    }

    public static void WriteBytes(Stream stream, byte[] bytes, int count)
    {
        stream.Write(bytes, 0, count);
    }

    public static void WriteAnsiString(Stream stream, string value)
    {
        WriteAnsiString(stream, value, value.Length);
    }

    /// <summary>
    /// Writes value as Latin-1 into a field of fieldLength bytes: cut if longer, zero-filled if shorter.
    /// </summary>
    public static void WriteAnsiString(Stream stream, string value, int fieldLength)
    {
        byte[] bytes = Encoding.Latin1.GetBytes(value);
        stream.Write(bytes, 0, Math.Min(bytes.Length, fieldLength));
        if (bytes.Length < fieldLength)
        {
            byte[] zeroFill = new byte[fieldLength - bytes.Length];
            stream.Write(zeroFill, 0, zeroFill.Length);
        }
    }

    public static void WriteUTF8String(Stream stream, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        stream.Write(bytes, 0, bytes.Length);
    }

    public static void WriteUTF16String(Stream stream, string value)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(value);
        stream.Write(bytes, 0, bytes.Length);
    }

    public static void WriteUTF16BEString(Stream stream, string value)
    {
        byte[] bytes = Encoding.BigEndianUnicode.GetBytes(value);
        stream.Write(bytes, 0, bytes.Length);
    }
}
