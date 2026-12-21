/* Copyright (C) 2017-2019 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.NetBios;
using Cloudless.SMB.Utilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests;

[TestClass]
public class NetBiosTests
{
    [TestMethod]
    public void Test1()
    {
        byte[] buffer = new byte[] { 0x20, 0x46, 0x47, 0x45, 0x4e, 0x44, 0x4a, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x00 };
        int offset = 0;
        string name = NetBiosUtils.DecodeName(buffer, ref offset);
        byte[] encodedName = NetBiosUtils.EncodeName(name, String.Empty);
        Assert.IsTrue(ByteUtils.AreByteArraysEqual(buffer, encodedName));
    }

    [TestMethod]
    public void Test2()
    {
        byte[] buffer = new byte[] { 0x20, 0x46, 0x47, 0x45, 0x4e, 0x44, 0x4a, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x43, 0x41, 0x41, 0x41, 0x00 };
        int offset = 0;
        string name = NetBiosUtils.DecodeName(buffer, ref offset);
        byte[] encodedName = NetBiosUtils.EncodeName(name, String.Empty);
        Assert.IsTrue(ByteUtils.AreByteArraysEqual(buffer, encodedName));
    }

    [TestMethod]
    public void EncodeName_MatchesRfc1001Example()
    {
        // RFC 1001 section 14.1: "FRED" padded with spaces encodes as EGFCEFEECACACACACACACACACACACACA.
        string netBiosName = "FRED".PadRight(16);
        Assert.AreEqual("EGFCEFEECACACACACACACACACACACACA", NetBiosUtils.FirstLevelEncoding(netBiosName, String.Empty));
        Assert.AreEqual(netBiosName, NetBiosUtils.FirstLevelDecoding("EGFCEFEECACACACACACACACACACACACA"));
    }

    [TestMethod]
    public void DecodeName_RejectsMalformedNames()
    {
        Assert.ThrowsExactly<InvalidDataException>(() => NetBiosUtils.FirstLevelDecoding("ABC"));
        byte[] labelTooLong = new byte[] { 0x40, 0x41 };
        int offset = 0;
        Assert.ThrowsExactly<InvalidDataException>(() => NetBiosUtils.DecodeName(labelTooLong, ref offset));
    }

    [TestMethod]
    public void SessionMessagePacket_RoundTrip()
    {
        SessionMessagePacket packet = new SessionMessagePacket();
        packet.Trailer = new byte[] { 1, 2, 3 };
        byte[] bytes = packet.GetBytes();
        CollectionAssert.AreEqual(new byte[] { 0x00, 0x00, 0x00, 0x03, 1, 2, 3 }, bytes);

        SessionPacket parsed = SessionPacket.GetSessionPacket(bytes, 0);
        Assert.IsInstanceOfType<SessionMessagePacket>(parsed);
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, parsed.Trailer);
    }

    [TestMethod]
    public void SessionMessagePacket_LengthAbove64K_UsesTheFlagsByte()
    {
        SessionMessagePacket packet = new SessionMessagePacket();
        packet.Trailer = new byte[0x10005];
        byte[] bytes = packet.GetBytes();
        CollectionAssert.AreEqual(new byte[] { 0x00, 0x01, 0x00, 0x05 }, bytes.AsSpan(0, 4).ToArray());
        Assert.AreEqual(4 + 0x10005, SessionPacket.GetSessionPacketLength(bytes, 0));
    }

    [TestMethod]
    public void SessionPackets_ParseAtANonZeroOffset()
    {
        // Packets after the first one in the receive buffer do not start at offset 0.
        SessionRequestPacket request = new SessionRequestPacket();
        request.CalledName = NetBiosUtils.GetMSNetBiosName("SERVER", NetBiosSuffix.FileServerService);
        request.CallingName = NetBiosUtils.GetMSNetBiosName("CLIENT", NetBiosSuffix.WorkstationService);
        SessionRequestPacket parsedRequest = (SessionRequestPacket)SessionPacket.GetSessionPacket(AtOffset(request.GetBytes(), 7), 7);
        Assert.AreEqual(request.CalledName, parsedRequest.CalledName);
        Assert.AreEqual(request.CallingName, parsedRequest.CallingName);

        NegativeSessionResponsePacket negative = new NegativeSessionResponsePacket();
        negative.ErrorCode = 0x82;
        NegativeSessionResponsePacket parsedNegative = (NegativeSessionResponsePacket)SessionPacket.GetSessionPacket(AtOffset(negative.GetBytes(), 5), 5);
        Assert.AreEqual((byte)0x82, parsedNegative.ErrorCode);
    }

    [TestMethod]
    public void ReceiveBuffer_SplitsPacketsAndWaitsForPartialOnes()
    {
        SessionMessagePacket first = new SessionMessagePacket();
        first.Trailer = new byte[] { 0xAA };
        SessionMessagePacket second = new SessionMessagePacket();
        second.Trailer = new byte[] { 0xBB, 0xCC };
        byte[] stream = ByteUtils.Concatenate(first.GetBytes(), second.GetBytes());

        using NBTConnectionReceiveBuffer receiveBuffer = new NBTConnectionReceiveBuffer();
        // The first packet and the first 3 bytes of the second arrive together.
        Receive(receiveBuffer, stream, 0, 8);
        Assert.IsTrue(receiveBuffer.HasCompletePacket());
        CollectionAssert.AreEqual(new byte[] { 0xAA }, receiveBuffer.DequeuePacket().Trailer);
        Assert.IsFalse(receiveBuffer.HasCompletePacket());

        Receive(receiveBuffer, stream, 8, stream.Length - 8);
        Assert.IsTrue(receiveBuffer.HasCompletePacket());
        CollectionAssert.AreEqual(new byte[] { 0xBB, 0xCC }, receiveBuffer.DequeuePacket().Trailer);
        Assert.AreEqual(0, receiveBuffer.BytesInBuffer);
    }

    [TestMethod]
    public void ReceiveBuffer_MalformedPacket_ThrowsInvalidData()
    {
        using NBTConnectionReceiveBuffer receiveBuffer = new NBTConnectionReceiveBuffer();
        Receive(receiveBuffer, new byte[] { 0x55, 0x00, 0x00, 0x00 }, 0, 4);
        Assert.IsTrue(receiveBuffer.HasCompletePacket());
        Assert.ThrowsExactly<InvalidDataException>(() => receiveBuffer.DequeuePacket());
    }

    [TestMethod]
    public void ReceiveBuffer_AfterDispose_ThrowsObjectDisposed()
    {
        NBTConnectionReceiveBuffer receiveBuffer = new NBTConnectionReceiveBuffer();
        receiveBuffer.Dispose();
        Assert.ThrowsExactly<ObjectDisposedException>(() => receiveBuffer.Buffer);
    }

    [TestMethod]
    public void NodeStatusResponse_RoundTrip()
    {
        NodeStatusResponse response = new NodeStatusResponse();
        response.Header.TransactionID = 0x1234;
        response.Resource.Name = NetBiosUtils.GetMSNetBiosName("*", NetBiosSuffix.WorkstationService);
        response.Names.Add(NetBiosUtils.GetMSNetBiosName("SERVER", NetBiosSuffix.WorkstationService), new NameFlags());
        response.Statistics.UnitID = new byte[] { 1, 2, 3, 4, 5, 6 };
        response.Statistics.NumberOfGoodSends = 0x01020304;
        response.Statistics.NumberOfGoodReceives = 0x05060708;
        response.Statistics.SessionDataPacketSize = 0x0910;

        NodeStatusResponse parsed = new NodeStatusResponse(response.GetBytes(), 0);
        Assert.AreEqual((ushort)0x1234, parsed.Header.TransactionID);
        Assert.AreEqual(response.Names[0].Key, parsed.Names[0].Key);
        CollectionAssert.AreEqual(response.Statistics.UnitID, parsed.Statistics.UnitID);
        Assert.AreEqual(0x01020304u, parsed.Statistics.NumberOfGoodSends);
        Assert.AreEqual(0x05060708u, parsed.Statistics.NumberOfGoodReceives);
        Assert.AreEqual((ushort)0x0910, parsed.Statistics.SessionDataPacketSize);
    }

    private static byte[] AtOffset(byte[] bytes, int offset)
    {
        byte[] buffer = new byte[offset + bytes.Length];
        bytes.CopyTo(buffer, offset);
        return buffer;
    }

    private static void Receive(NBTConnectionReceiveBuffer receiveBuffer, byte[] source, int offset, int count)
    {
        Array.Copy(source, offset, receiveBuffer.Buffer, receiveBuffer.WriteOffset, count);
        receiveBuffer.SetNumberOfBytesReceived(count);
    }
}
