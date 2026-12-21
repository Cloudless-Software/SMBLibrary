/* Copyright (C) 2012-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Buffers.Binary;
using System.Text;

#nullable enable

namespace Cloudless.SMB.Utilities;

public class ByteReader
{
    public static byte ReadByte(ReadOnlySpan<byte> buffer, int offset)
    {
        return buffer[offset];
    }

    public static byte ReadByte(ReadOnlySpan<byte> buffer, ref int offset)
    {
        offset++;
        return buffer[offset - 1];
    }

    public static byte[] ReadBytes(ReadOnlySpan<byte> buffer, int offset, int length)
    {
        return buffer.Slice(offset, length).ToArray();
    }

    public static byte[] ReadBytes(ReadOnlySpan<byte> buffer, ref int offset, int length)
    {
        offset += length;
        return ReadBytes(buffer, offset - length, length);
    }

    /// <summary>
    /// Will return the ANSI string stored in the buffer
    /// </summary>
    public static string ReadAnsiString(ReadOnlySpan<byte> buffer, int offset, int count)
    {
        // Latin-1 (code page 28591) maps every byte value to the character with the same value.
        return Encoding.Latin1.GetString(buffer.Slice(offset, count));
    }

    public static string ReadAnsiString(ReadOnlySpan<byte> buffer, ref int offset, int count)
    {
        offset += count;
        return ReadAnsiString(buffer, offset - count, count);
    }

    public static string ReadUTF16String(ReadOnlySpan<byte> buffer, int offset, int numberOfCharacters)
    {
        int numberOfBytes = numberOfCharacters * 2;
        return Encoding.Unicode.GetString(buffer.Slice(offset, numberOfBytes));
    }

    public static string ReadUTF16String(ReadOnlySpan<byte> buffer, ref int offset, int numberOfCharacters)
    {
        int numberOfBytes = numberOfCharacters * 2;
        offset += numberOfBytes;
        return ReadUTF16String(buffer, offset - numberOfBytes, numberOfCharacters);
    }

    /// <exception cref="ArgumentOutOfRangeException">The string has no null terminator inside the buffer.</exception>
    public static string ReadNullTerminatedAnsiString(ReadOnlySpan<byte> buffer, int offset)
    {
        ReadOnlySpan<byte> remaining = buffer.Slice(offset);
        int length = remaining.IndexOf((byte)0);
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(buffer), "The string has no null terminator");
        }
        return Encoding.Latin1.GetString(remaining.Slice(0, length));
    }

    /// <summary>
    /// Reads UTF-16 code units until a null code unit. Code units are copied as they are, without validation.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The string has no null terminator inside the buffer.</exception>
    public static string ReadNullTerminatedUTF16String(ReadOnlySpan<byte> buffer, int offset)
    {
        ReadOnlySpan<byte> remaining = buffer.Slice(offset);
        int length = 0;
        while (BinaryPrimitives.ReadUInt16LittleEndian(remaining.Slice(length * 2)) != 0)
        {
            length++;
        }

        char[] characters = new char[length];
        for (int index = 0; index < length; index++)
        {
            characters[index] = (char)BinaryPrimitives.ReadUInt16LittleEndian(remaining.Slice(index * 2));
        }
        return new string(characters);
    }

    public static string ReadNullTerminatedAnsiString(ReadOnlySpan<byte> buffer, ref int offset)
    {
        string result = ReadNullTerminatedAnsiString(buffer, offset);
        offset += result.Length + 1;
        return result;
    }

    public static string ReadNullTerminatedUTF16String(ReadOnlySpan<byte> buffer, ref int offset)
    {
        string result = ReadNullTerminatedUTF16String(buffer, offset);
        offset += result.Length * 2 + 2;
        return result;
    }

    /// <exception cref="EndOfStreamException">The stream ends before count bytes were read.</exception>
    public static byte[] ReadBytes(Stream stream, int count)
    {
        byte[] result = new byte[count];
        stream.ReadExactly(result);
        return result;
    }

    /// <summary>
    /// Return all bytes from current stream position to the end of the stream
    /// </summary>
    public static byte[] ReadAllBytes(Stream stream)
    {
        MemoryStream temp = new MemoryStream();
        stream.CopyTo(temp);
        return temp.ToArray();
    }

    /// <exception cref="EndOfStreamException">The stream ends before length bytes were read.</exception>
    public static string ReadAnsiString(Stream stream, int length)
    {
        byte[] buffer = ReadBytes(stream, length);
        return Encoding.Latin1.GetString(buffer);
    }

    /// <exception cref="EndOfStreamException">The stream ends before a null terminator.</exception>
    public static string ReadNullTerminatedAnsiString(Stream stream)
    {
        StringBuilder builder = new StringBuilder();
        int value = stream.ReadByte();
        while (value != 0)
        {
            if (value < 0)
            {
                throw new EndOfStreamException("The stream ended before the string's null terminator");
            }
            builder.Append((char)value);
            value = stream.ReadByte();
        }
        return builder.ToString();
    }
}
