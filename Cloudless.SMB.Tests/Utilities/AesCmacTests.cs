/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Security.Cryptography;
using Cloudless.SMB.Utilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.Utilities;

[TestClass]
public class AesCmacTests
{
    private static readonly byte[] RfcKey = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
    private static readonly byte[] RfcMessage = Convert.FromHexString(
        "6bc1bee22e409f96e93d7e117393172a" +
        "ae2d8a571e03ac9c9eb76fac45af8e51" +
        "30c81c46a35ce411e5fbc1191a0a52ef" +
        "f69f2445df4f9b17ad2b417be66c3710");

    /// <summary>
    /// RFC 4493 4. Test Vectors
    /// </summary>
    [TestMethod]
    [DataRow(0, "bb1d6929e95937287fa37d129b756746")]
    [DataRow(16, "070a16b46b4d4144f79bdd9dd04a287c")]
    [DataRow(40, "dfa66747de9ae63030ca32611497c827")]
    [DataRow(64, "51f0bebf7e3b9d92fc49741779363cfe")]
    public void CalculateAesCmac_RfcTestVectors(int length, string expectedMac)
    {
        byte[] message = RfcMessage.AsSpan(0, length).ToArray();
        CollectionAssert.AreEqual(Convert.FromHexString(expectedMac), AesCmac.CalculateAesCmac(RfcKey, message));
    }

    /// <summary>
    /// Messages longer than the 4096 bytes encrypted at a time, checked against a plain block by block CMAC.
    /// </summary>
    [TestMethod]
    [DataRow(4095)]
    [DataRow(4096)]
    [DataRow(4097)]
    [DataRow(4112)]
    [DataRow(65536 + 100)]
    public void CalculateAesCmac_LongMessage_MatchesBlockByBlockCmac(int length)
    {
        byte[] key = new byte[16];
        byte[] message = new byte[length + 10];
        new Random(length).NextBytes(key);
        new Random(length + 1).NextBytes(message);

        byte[] expected = CalculateBlockByBlock(key, message.AsSpan(5, length).ToArray());
        CollectionAssert.AreEqual(expected, AesCmac.CalculateAesCmac(key, message, 5, length));
    }

    [TestMethod]
    public void CalculateAesCmac_DoesNotChangeTheMessage()
    {
        byte[] message = RfcMessage.ToArray();
        AesCmac.CalculateAesCmac(RfcKey, message);

        // Before the fix, a message of whole blocks had its last block XORed with a subkey
        CollectionAssert.AreEqual(RfcMessage, message);
    }

    /// <summary>
    /// The MAC of two parts read one after the other is the MAC of the whole message.
    /// </summary>
    [TestMethod]
    [DataRow(0, 0)]
    [DataRow(16, 0)]
    [DataRow(64, 0)]
    [DataRow(64, 1)]
    [DataRow(64, 16)]
    [DataRow(64, 4100)]
    [DataRow(4096, 33)]
    public void CalculateAesCmac_TwoParts_MatchesTheWholeMessage(int firstLength, int secondLength)
    {
        byte[] key = new byte[16];
        byte[] message = new byte[firstLength + secondLength];
        new Random(firstLength).NextBytes(key);
        new Random(secondLength).NextBytes(message);

        byte[] expected = CalculateBlockByBlock(key, message);
        CollectionAssert.AreEqual(expected, AesCmac.CalculateAesCmac(key, message.AsSpan(0, firstLength), message.AsSpan(firstLength)));
    }

    private static byte[] CalculateBlockByBlock(byte[] key, byte[] message)
    {
        using Aes aes = Aes.Create();
        aes.Key = key;
        byte[] subkey1 = Double(aes.EncryptEcb(new byte[16], PaddingMode.None));
        byte[] subkey2 = Double(subkey1);

        int blockCount = Math.Max(1, (message.Length + 15) / 16);
        bool isComplete = message.Length > 0 && message.Length % 16 == 0;
        byte[] x = new byte[16];
        for (int blockIndex = 0; blockIndex < blockCount; blockIndex++)
        {
            byte[] block = new byte[16];
            int start = blockIndex * 16;
            int count = Math.Min(16, message.Length - start);
            Array.Copy(message, start, block, 0, count);
            if (blockIndex == blockCount - 1)
            {
                if (!isComplete)
                {
                    block[count] = 0x80;
                }
                byte[] subkey = isComplete ? subkey1 : subkey2;
                for (int index = 0; index < 16; index++)
                {
                    block[index] ^= subkey[index];
                }
            }
            for (int index = 0; index < 16; index++)
            {
                block[index] ^= x[index];
            }
            x = aes.EncryptEcb(block, PaddingMode.None);
        }
        return x;
    }

    private static byte[] Double(byte[] value)
    {
        System.Numerics.BigInteger number = new System.Numerics.BigInteger(value, isUnsigned: true, isBigEndian: true) << 1;
        byte[] shifted = number.ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] result = new byte[16];
        // Keep the low 128 bits
        Array.Copy(shifted, Math.Max(0, shifted.Length - 16), result, Math.Max(0, 16 - shifted.Length), Math.Min(16, shifted.Length));
        if ((value[0] & 0x80) != 0)
        {
            result[15] ^= 0x87;
        }
        return result;
    }
}
