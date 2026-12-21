/* Copyright (C) 2012-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Security.Cryptography;

#nullable enable

namespace Cloudless.SMB.Utilities;

public class ByteUtils
{
    public static byte[] Concatenate(byte[] a, byte[] b)
    {
        byte[] result = new byte[a.Length + b.Length];
        a.CopyTo(result, 0);
        b.CopyTo(result, a.Length);
        return result;
    }

    /// <summary>
    /// Compares in constant time for arrays of the same length, since this is used to check signatures and MICs.
    /// </summary>
    public static bool AreByteArraysEqual(byte[] array1, byte[] array2)
    {
        ArgumentNullException.ThrowIfNull(array1);
        ArgumentNullException.ThrowIfNull(array2);
        return CryptographicOperations.FixedTimeEquals(array1, array2);
    }

    public static byte[] XOR(byte[] array1, byte[] array2)
    {
        if (array1.Length != array2.Length)
        {
            throw new ArgumentException("Arrays must be of equal length");
        }
        return XOR(array1, 0, array2, 0, array1.Length);
    }

    public static byte[] XOR(byte[] array1, int offset1, byte[] array2, int offset2, int length)
    {
        ReadOnlySpan<byte> span1 = array1.AsSpan(offset1, length);
        ReadOnlySpan<byte> span2 = array2.AsSpan(offset2, length);
        byte[] result = new byte[length];
        for (int index = 0; index < length; index++)
        {
            result[index] = (byte)(span1[index] ^ span2[index]);
        }
        return result;
    }

    public static long CopyStream(Stream input, Stream output)
    {
        // input may not support seeking, so don't use input.Position
        return CopyStream(input, output, Int64.MaxValue);
    }

    /// <summary>
    /// Copies up to count bytes, stopping early at the end of input. Returns the number of bytes copied.
    /// </summary>
    public static long CopyStream(Stream input, Stream output, long count)
    {
        const int MaxBufferSize = 1048576; // 1 MB
        int bufferSize = (int)Math.Min(MaxBufferSize, count);
        byte[] buffer = new byte[bufferSize];
        long totalBytesRead = 0;
        while (totalBytesRead < count)
        {
            int numberOfBytesToRead = (int)Math.Min(bufferSize, count - totalBytesRead);
            int bytesRead = input.Read(buffer, 0, numberOfBytesToRead);
            if (bytesRead == 0) // no more bytes to read from input stream
            {
                break;
            }
            output.Write(buffer, 0, bytesRead);
            totalBytesRead += bytesRead;
        }
        return totalBytesRead;
    }
}
