/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using Cloudless.SMB.Utilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.Utilities;

[TestClass]
public class ByteUtilsTests
{
    private static readonly Guid TestGuid = new Guid("00112233-4455-6677-8899-aabbccddeeff");
    private static readonly byte[] TestGuidLittleEndian = { 0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    private static readonly byte[] TestGuidBigEndian = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };

    [TestMethod]
    public void LittleEndianConverter_ReadsAtOffset()
    {
        byte[] buffer = { 0xEE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        Assert.AreEqual((ushort)0x0201, LittleEndianConverter.ToUInt16(buffer, 1));
        Assert.AreEqual(0x04030201u, LittleEndianConverter.ToUInt32(buffer, 1));
        Assert.AreEqual(0x0807060504030201ul, LittleEndianConverter.ToUInt64(buffer, 1));
        Assert.AreEqual((short)-2, LittleEndianConverter.ToInt16(new byte[] { 0xFE, 0xFF }, 0));
    }

    [TestMethod]
    public void BigEndianConverter_ReadsAtOffset()
    {
        byte[] buffer = { 0xEE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        Assert.AreEqual((ushort)0x0102, BigEndianConverter.ToUInt16(buffer, 1));
        Assert.AreEqual(0x01020304u, BigEndianConverter.ToUInt32(buffer, 1));
        Assert.AreEqual(0x0102030405060708ul, BigEndianConverter.ToUInt64(buffer, 1));
    }

    [TestMethod]
    public void Converters_GetBytes()
    {
        CollectionAssert.AreEqual(new byte[] { 0x04, 0x03, 0x02, 0x01 }, LittleEndianConverter.GetBytes(0x01020304u));
        CollectionAssert.AreEqual(new byte[] { 0x01, 0x02, 0x03, 0x04 }, BigEndianConverter.GetBytes(0x01020304u));
        CollectionAssert.AreEqual(new byte[] { 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01 }, LittleEndianConverter.GetBytes(0x0102030405060708L));
        CollectionAssert.AreEqual(new byte[] { 0x01, 0x02 }, BigEndianConverter.GetBytes((ushort)0x0102));
    }

    [TestMethod]
    public void Guid_LayoutMatchesTheWireFormat()
    {
        CollectionAssert.AreEqual(TestGuidLittleEndian, LittleEndianConverter.GetBytes(TestGuid));
        CollectionAssert.AreEqual(TestGuidBigEndian, BigEndianConverter.GetBytes(TestGuid));
        Assert.AreEqual(TestGuid, LittleEndianConverter.ToGuid(TestGuidLittleEndian, 0));
        Assert.AreEqual(TestGuid, BigEndianConverter.ToGuid(TestGuidBigEndian, 0));

        byte[] buffer = new byte[20];
        int offset = 2;
        LittleEndianWriter.WriteGuid(buffer, ref offset, TestGuid);
        Assert.AreEqual(18, offset);
        offset = 2;
        Assert.AreEqual(TestGuid, LittleEndianReader.ReadGuid(buffer, ref offset));
    }

    [TestMethod]
    public void Writers_WriteAtOffsetAndAdvance()
    {
        byte[] buffer = new byte[16];
        int offset = 1;
        LittleEndianWriter.WriteUInt32(buffer, ref offset, 0x01020304);
        BigEndianWriter.WriteUInt16(buffer, ref offset, 0x0506);
        BigEndianWriter.WriteUInt24(buffer, ref offset, 0x00070809);
        Assert.AreEqual(10, offset);
        CollectionAssert.AreEqual(new byte[] { 0x00, 0x04, 0x03, 0x02, 0x01, 0x05, 0x06, 0x07, 0x08, 0x09, 0x00 }, buffer.AsSpan(0, 11).ToArray());

        offset = 7;
        Assert.AreEqual(0x070809u, BigEndianReader.ReadUInt24(buffer, ref offset));
        Assert.AreEqual(10, offset);
    }

    [TestMethod]
    public void ReadingPastTheEnd_Throws()
    {
        byte[] buffer = new byte[3];
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => LittleEndianConverter.ToUInt32(buffer, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => LittleEndianWriter.WriteUInt32(buffer, 0, 1));
    }

    [TestMethod]
    public void StreamReaders_ReadValues_AndThrowOnShortStream()
    {
        MemoryStream stream = new MemoryStream(new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 });
        Assert.AreEqual(0x04030201u, LittleEndianReader.ReadUInt32(stream));
        Assert.ThrowsExactly<EndOfStreamException>(() => LittleEndianReader.ReadUInt32(stream));

        stream = new MemoryStream(new byte[] { 0x01, 0x02, 0x03 });
        Assert.AreEqual(0x010203u, BigEndianReader.ReadUInt24(stream));

        stream = new MemoryStream(new byte[] { 0x01, 0x02 });
        Assert.ThrowsExactly<EndOfStreamException>(() => ByteReader.ReadBytes(stream, 3));
    }

    [TestMethod]
    public void StreamWriters_WriteValues()
    {
        MemoryStream stream = new MemoryStream();
        LittleEndianWriter.WriteUInt16(stream, 0x0102);
        BigEndianWriter.WriteUInt24(stream, 0x030405);
        BigEndianWriter.WriteGuid(stream, TestGuid);
        byte[] expected = new byte[] { 0x02, 0x01, 0x03, 0x04, 0x05 }.Concat(TestGuidBigEndian).ToArray();
        CollectionAssert.AreEqual(expected, stream.ToArray());
    }

    [TestMethod]
    public void NullTerminatedStrings_RoundTrip()
    {
        byte[] buffer = new byte[32];
        int offset = 0;
        ByteWriter.WriteNullTerminatedAnsiString(buffer, ref offset, "Caf\u00e9");
        ByteWriter.WriteNullTerminatedUTF16String(buffer, ref offset, "\u00e9t\u00e9");
        Assert.AreEqual(5 + 8, offset);

        offset = 0;
        Assert.AreEqual("Caf\u00e9", ByteReader.ReadNullTerminatedAnsiString(buffer, ref offset));
        Assert.AreEqual("\u00e9t\u00e9", ByteReader.ReadNullTerminatedUTF16String(buffer, ref offset));
        Assert.AreEqual(13, offset);
    }

    [TestMethod]
    public void NullTerminatedUTF16_KeepsUnpairedSurrogates()
    {
        // Windows file names may hold unpaired surrogates; they must come back unchanged.
        byte[] buffer = { 0x41, 0x00, 0x00, 0xD8, 0x00, 0x00 };
        Assert.AreEqual("A\uD800", ByteReader.ReadNullTerminatedUTF16String(buffer, 0));
    }

    [TestMethod]
    public void NullTerminatedStrings_WithoutTerminator_Throw()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => ByteReader.ReadNullTerminatedAnsiString(new byte[] { 0x41, 0x42 }, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => ByteReader.ReadNullTerminatedUTF16String(new byte[] { 0x41, 0x00, 0x42 }, 0));
        Assert.ThrowsExactly<EndOfStreamException>(() => ByteReader.ReadNullTerminatedAnsiString(new MemoryStream(new byte[] { 0x41 })));
    }

    [TestMethod]
    public void AnsiString_FixedFieldInStream_IsZeroFilled()
    {
        MemoryStream stream = new MemoryStream();
        ByteWriter.WriteAnsiString(stream, "AB", 4);
        ByteWriter.WriteAnsiString(stream, "CDEF", 2);
        CollectionAssert.AreEqual(new byte[] { 0x41, 0x42, 0x00, 0x00, 0x43, 0x44 }, stream.ToArray());
    }

    [TestMethod]
    public void AreByteArraysEqual_ComparesContentAndRejectsNull()
    {
        Assert.IsTrue(ByteUtils.AreByteArraysEqual(new byte[] { 1, 2 }, new byte[] { 1, 2 }));
        Assert.IsFalse(ByteUtils.AreByteArraysEqual(new byte[] { 1, 2 }, new byte[] { 1, 3 }));
        Assert.IsFalse(ByteUtils.AreByteArraysEqual(new byte[] { 1, 2 }, new byte[] { 1 }));
        Assert.ThrowsExactly<ArgumentNullException>(() => ByteUtils.AreByteArraysEqual(new byte[0], null));
    }

    [TestMethod]
    public void CopyStream_StopsAtCountOrEndOfInput()
    {
        MemoryStream output = new MemoryStream();
        Assert.AreEqual(2L, ByteUtils.CopyStream(new MemoryStream(new byte[] { 1, 2, 3 }), output, 2));
        output = new MemoryStream();
        Assert.AreEqual(3L, ByteUtils.CopyStream(new MemoryStream(new byte[] { 1, 2, 3 }), output, 10));
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, output.ToArray());
    }
}
