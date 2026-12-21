/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.Server;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using FileAttributes = Cloudless.SMB.FileAttributes;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// File data through the client and the server, which both read messages in place in their receive buffers.
/// </summary>
[TestClass]
public class FileTransferTests
{
    private const int FileSize = 3 * 1024 * 1024 + 123;
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;
    private MemoryFileStore m_store;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        SMBShareCollection shares = new SMBShareCollection();
        m_store = new MemoryFileStore(FileSize);
        shares.Add(new FileSystemShare("Memory", m_store));
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider((username) => "password"));
        m_server = new SMBServer(shares, gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, false, true, false, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    /// <summary>
    /// Writes and reads in the largest pieces the server allows (1 MB), larger than the client's first receive buffer,
    /// and in small pieces that share a receive with the next reply.
    /// </summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public void WriteAndRead_ReturnsTheSameData(bool signed, bool smallPieces)
    {
        SMB2Client client = new SMB2Client();
        client.RequireSigning = signed;
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        ISMBFileStore share = client.TreeConnect("Memory", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        status = share.CreateFile(out object handle, out FileStatus fileStatus, "File.bin", AccessMask.GENERIC_READ | AccessMask.GENERIC_WRITE, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN_IF, 0, null);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        byte[] expected = new byte[FileSize];
        new Random(FileSize).NextBytes(expected);
        int writeSize = smallPieces ? 1000 : (int)client.MaxWriteSize;
        Assert.IsTrue(smallPieces || writeSize == 1024 * 1024);
        for (int offset = 0; offset < FileSize; offset += writeSize)
        {
            byte[] piece = expected.AsSpan(offset, Math.Min(writeSize, FileSize - offset)).ToArray();
            Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.WriteFile(out int written, handle, offset, piece));
            Assert.AreEqual(piece.Length, written);
        }
        CollectionAssert.AreEqual(expected, m_store.Data);

        int readSize = smallPieces ? 1000 : (int)client.MaxReadSize;
        byte[] actual = new byte[FileSize];
        for (int offset = 0; offset < FileSize; offset += readSize)
        {
            int length = Math.Min(readSize, FileSize - offset);
            Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.ReadFile(out int numberOfBytesRead, handle, offset, actual.AsMemory(offset, length)));
            Assert.AreEqual(length, numberOfBytesRead);
        }
        CollectionAssert.AreEqual(expected, actual);

        share.CloseFile(handle);
        client.Disconnect();
    }

    [TestMethod]
    public void ReadLongerThanNegotiated_FailsWithInvalidParameter()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        SMB2FileStore share = (SMB2FileStore)client.TreeConnect("Memory", out NTStatus status);
        status = share.CreateFile(out object handle, out FileStatus fileStatus, "File.bin", AccessMask.GENERIC_READ, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN_IF, 0, null);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        ReadRequest request = new ReadRequest();
        request.Header.TreeID = share.TreeID;
        request.FileId = (FileID)handle;
        request.ReadLength = client.MaxReadSize + 1;
        client.TrySendCommand(request);
        SMB2Command response = client.WaitForCommand(request.MessageID);

        // [MS-SMB2] 3.3.5.12. Before the fix, the server asked the file store for whatever length the client sent.
        Assert.IsNotNull(response);
        Assert.AreEqual(NTStatus.STATUS_INVALID_PARAMETER, response.Header.Status);
        client.Disconnect();
    }

    /// <summary>
    /// The server reads each request in place, so a request that claims more data than its packet holds must not read
    /// the packet that follows it in the receive buffer.
    /// </summary>
    [TestMethod]
    public void WriteRequestWithDataPastItsPacket_ConnectionIsDropped()
    {
        NegotiateRequest negotiate = new NegotiateRequest();
        negotiate.Dialects.Add(SMB2Dialect.SMB202);
        negotiate.ClientStartTime = DateTime.UtcNow;
        byte[] nextPacket = ToPacket(negotiate.GetBytes());

        WriteRequest write = new WriteRequest();
        write.Data = new byte[100];
        byte[] writeBytes = write.GetBytes();
        // DataLength covers the next packet too
        LittleEndianWriter.WriteUInt32(writeBytes, SMB2Header.Length + 4, (uint)(write.Data.Length + nextPacket.Length));
        byte[] bothPackets = [.. ToPacket(writeBytes), .. nextPacket];

        using Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Connect(IPAddress.Loopback, m_serverPort);
        socket.ReceiveTimeout = 5000;
        socket.Send(bothPackets);

        // The server closes the connection without answering either packet
        byte[] reply = new byte[1024];
        Assert.AreEqual(0, socket.Receive(reply));
    }

    private static byte[] ToPacket(byte[] message)
    {
        SessionMessagePacket packet = new SessionMessagePacket();
        packet.Trailer = message;
        return packet.GetBytes();
    }

    private class MemoryFileStore : INTFileStore
    {
        public MemoryFileStore(int size)
        {
            Data = new byte[size];
        }

        public byte[] Data { get; }

        public NTStatus CreateFile(out object handle, out FileStatus fileStatus, string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext)
        {
            handle = new object();
            fileStatus = FileStatus.FILE_OPENED;
            return NTStatus.STATUS_SUCCESS;
        }

        public NTStatus CloseFile(object handle) => NTStatus.STATUS_SUCCESS;

        public NTStatus ReadFile(out int numberOfBytesRead, object handle, long offset, Memory<byte> buffer)
        {
            numberOfBytesRead = Math.Min(buffer.Length, Data.Length - (int)offset);
            Data.AsSpan((int)offset, numberOfBytesRead).CopyTo(buffer.Span);
            return NTStatus.STATUS_SUCCESS;
        }

        public NTStatus WriteFile(out int numberOfBytesWritten, object handle, long offset, ReadOnlyMemory<byte> data)
        {
            data.Span.CopyTo(Data.AsSpan((int)offset));
            numberOfBytesWritten = data.Length;
            return NTStatus.STATUS_SUCCESS;
        }

        public NTStatus FlushFileBuffers(object handle) => NTStatus.STATUS_SUCCESS;

        public NTStatus LockFile(object handle, long byteOffset, long length, bool exclusiveLock) => NTStatus.STATUS_NOT_SUPPORTED;

        public NTStatus UnlockFile(object handle, long byteOffset, long length) => NTStatus.STATUS_NOT_SUPPORTED;

        public NTStatus QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> result, object handle, string fileName, FileInformationClass informationClass)
        {
            result = null;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus GetFileInformation(out FileInformation result, object handle, FileInformationClass informationClass)
        {
            if (informationClass == FileInformationClass.FileNetworkOpenInformation)
            {
                result = new FileNetworkOpenInformation { EndOfFile = Data.Length, AllocationSize = Data.Length };
                return NTStatus.STATUS_SUCCESS;
            }
            result = null;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus SetFileInformation(object handle, FileInformation information) => NTStatus.STATUS_SUCCESS;

        public NTStatus GetFileSystemInformation(out FileSystemInformation result, FileSystemInformationClass informationClass)
        {
            result = null;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus SetFileSystemInformation(FileSystemInformation information) => NTStatus.STATUS_NOT_SUPPORTED;

        public NTStatus GetSecurityInformation(out SecurityDescriptor result, object handle, SecurityInformation securityInformation)
        {
            result = null;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus SetSecurityInformation(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor) => NTStatus.STATUS_NOT_SUPPORTED;

        public NTStatus NotifyChange(out object ioRequest, object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, OnNotifyChangeCompleted onNotifyChangeCompleted, object context)
        {
            ioRequest = null;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus Cancel(object ioRequest) => NTStatus.STATUS_NOT_SUPPORTED;

        public NTStatus DeviceIOControl(object handle, uint ctlCode, byte[] input, out byte[] output, int maxOutputLength)
        {
            output = null;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }
    }
}
