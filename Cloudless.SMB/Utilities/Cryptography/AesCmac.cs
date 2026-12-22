/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Buffers;
using System.Security.Cryptography;

namespace Cloudless.SMB.Utilities;

/// <summary>
/// AES-CMAC as specified in RFC 4493.
/// </summary>
public static class AesCmac
{
    private const int BlockSize = 16;
    private const int ChunkSize = 4096;

    public static byte[] CalculateAesCmac(byte[] key, byte[] buffer, int offset, int length)
    {
        return CalculateAesCmac(key, buffer.AsSpan(offset, length));
    }

    public static byte[] CalculateAesCmac(byte[] key, byte[] data)
    {
        return CalculateAesCmac(key, data.AsSpan());
    }

    /// <summary>
    /// The message is read in place and is not changed.
    /// </summary>
    public static byte[] CalculateAesCmac(byte[] key, ReadOnlySpan<byte> data)
    {
        return CalculateAesCmac(key, ReadOnlySpan<byte>.Empty, data);
    }

    /// <summary>
    /// The MAC of the two parts read one after the other, so a message can be read in place with its first part
    /// changed in a copy (such as a header with its signature field cleared).
    /// </summary>
    /// <param name="first">A whole number of 16-byte blocks</param>
    public static byte[] CalculateAesCmac(byte[] key, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        if (first.Length % BlockSize != 0)
        {
            throw new ArgumentException("The first part must be a whole number of 16-byte blocks", nameof(first));
        }

        using Aes aes = Aes.Create();
        aes.Key = key;

        // RFC 4493 2.3: the subkeys K1 and K2
        Span<byte> firstSubkey = stackalloc byte[BlockSize];
        Span<byte> secondSubkey = stackalloc byte[BlockSize];
        aes.EncryptEcb(stackalloc byte[BlockSize], firstSubkey, PaddingMode.None);
        ShiftLeftAndReduce(firstSubkey);
        firstSubkey.CopyTo(secondSubkey);
        ShiftLeftAndReduce(secondSubkey);

        // RFC 4493 2.4: every block but the last is CBC encrypted with a zero IV; only the last cipher block is kept
        int length = first.Length + second.Length;
        int blockCount = Math.Max(1, (length + BlockSize - 1) / BlockSize);
        bool isLastBlockComplete = length > 0 && length % BlockSize == 0;
        int leadingLength = (blockCount - 1) * BlockSize;
        Span<byte> chainValue = stackalloc byte[BlockSize];
        ReadOnlySpan<byte> lastData;
        if (leadingLength >= first.Length)
        {
            EncryptCbc(aes, first, chainValue);
            EncryptCbc(aes, second.Slice(0, leadingLength - first.Length), chainValue);
            lastData = second.Slice(leadingLength - first.Length);
        }
        else
        {
            // The second part is empty, and the last block is the first part's last block
            EncryptCbc(aes, first.Slice(0, leadingLength), chainValue);
            lastData = first.Slice(leadingLength);
        }

        // The last block is XORed with K1 when it is complete, or padded with 10^i and XORed with K2
        Span<byte> lastBlock = stackalloc byte[BlockSize];
        lastData.CopyTo(lastBlock);
        ReadOnlySpan<byte> subkey = firstSubkey;
        if (!isLastBlockComplete)
        {
            lastBlock[lastData.Length] = 0x80;
            subkey = secondSubkey;
        }
        for (int index = 0; index < BlockSize; index++)
        {
            lastBlock[index] ^= (byte)(subkey[index] ^ chainValue[index]);
        }

        byte[] mac = new byte[BlockSize];
        aes.EncryptEcb(lastBlock, mac, PaddingMode.None);
        return mac;
    }

    /// <summary>
    /// CBC encrypts whole blocks, chaining from and into chainValue.
    /// </summary>
    private static void EncryptCbc(Aes aes, ReadOnlySpan<byte> blocks, Span<byte> chainValue)
    {
        if (blocks.Length == 0)
        {
            return;
        }
        byte[] cipherText = ArrayPool<byte>.Shared.Rent(Math.Min(ChunkSize, blocks.Length));
        try
        {
            while (blocks.Length > 0)
            {
                int length = Math.Min(ChunkSize, blocks.Length);
                Span<byte> output = cipherText.AsSpan(0, length);
                aes.EncryptCbc(blocks.Slice(0, length), chainValue, output, PaddingMode.None);
                output.Slice(length - BlockSize).CopyTo(chainValue);
                blocks = blocks.Slice(length);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(cipherText);
        }
    }
    /// <summary>
    /// Shifts the block left by one bit, and XORs the last byte with 0x87 if the bit shifted out was set.
    /// </summary>
    private static void ShiftLeftAndReduce(Span<byte> block)
    {
        bool mostSignificantBitSet = (block[0] & 0x80) != 0;
        for (int index = 0; index < BlockSize - 1; index++)
        {
            block[index] = (byte)((block[index] << 1) | (block[index + 1] >> 7));
        }
        block[BlockSize - 1] = (byte)(block[BlockSize - 1] << 1);
        if (mostSignificantBitSet)
        {
            block[BlockSize - 1] ^= 0x87;
        }
    }
}
