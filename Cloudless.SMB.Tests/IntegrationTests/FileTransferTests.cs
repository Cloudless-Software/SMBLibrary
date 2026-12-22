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
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    /// <summary>
    /// Writes and reads in the largest pieces the server allows (1 MB), larger than the client's first receive buffer,
    /// and in small pieces that share a receive with the next reply; signed, or encrypted.
    /// </summary>
    [TestMethod]
    [DataRow(false, false, false)]
    [DataRow(false, true, false)]
    [DataRow(true, false, false)]
    [DataRow(true, true, false)]
    [DataRow(false, false, true)]
    [DataRow(false, true, true)]
    public async Task WriteAndRead_ReturnsTheSameData(bool signed, bool smallPieces, bool encrypted)
    {
        m_server.EncryptData = encrypted;
        SMB2Client client = new SMB2Client();
        client.RequireSigning = signed;
        ISMBFileStore share = await ConnectAsync(client);
        object handle = await OpenFileAsync(share, AccessMask.GENERIC_READ | AccessMask.GENERIC_WRITE);

        byte[] expected = new byte[FileSize];
        new Random(FileSize).NextBytes(expected);
        int writeSize = smallPieces ? 1000 : (int)client.MaxWriteSize;
        Assert.IsTrue(smallPieces || writeSize == 1024 * 1024);
        for (int offset = 0; offset < FileSize; offset += writeSize)
        {
            byte[] piece = expected.AsSpan(offset, Math.Min(writeSize, FileSize - offset)).ToArray();
            NTResult<int> written = await share.WriteFileAsync(handle, offset, piece, CancellationToken.None);
            Assert.AreEqual(NTStatus.STATUS_SUCCESS, written.Status);
            Assert.AreEqual(piece.Length, written.Value);
        }
        CollectionAssert.AreEqual(expected, m_store.Data);

        int readSize = smallPieces ? 1000 : (int)client.MaxReadSize;
        byte[] actual = new byte[FileSize];
        for (int offset = 0; offset < FileSize; offset += readSize)
        {
            int length = Math.Min(readSize, FileSize - offset);
            NTResult<int> read = await share.ReadFileAsync(handle, offset, actual.AsMemory(offset, length), CancellationToken.None);
            Assert.AreEqual(NTStatus.STATUS_SUCCESS, read.Status);
            Assert.AreEqual(length, read.Value);
        }
        CollectionAssert.AreEqual(expected, actual);

        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    [TestMethod]
    public async Task ReadLongerThanNegotiated_FailsWithInvalidParameter()
    {
        SMB2Client client = new SMB2Client();
        SMB2FileStore share = (SMB2FileStore)await ConnectAsync(client);
        object handle = await OpenFileAsync(share, AccessMask.GENERIC_READ);

        ReadRequest request = new ReadRequest();
        request.Header.TreeID = share.TreeID;
        request.FileId = (FileID)handle;
        request.ReadLength = client.MaxReadSize + 1;
        SMB2Command response = await client.SendRequestAsync(request, CancellationToken.None);

        // [MS-SMB2] 3.3.5.12. Before the fix, the server asked the file store for whatever length the client sent.
        Assert.AreEqual(NTStatus.STATUS_INVALID_PARAMETER, response.Header.Status);
        client.Disconnect();
    }

    /// <summary>
    /// Before, the client threw NotImplementedException for both.
    /// </summary>
    [TestMethod]
    public async Task LockAndUnlock_ReachTheStore()
    {
        SMB2Client client = new SMB2Client();
        ISMBFileStore share = await ConnectAsync(client);
        object handle = await OpenFileAsync(share, AccessMask.GENERIC_READ | AccessMask.GENERIC_WRITE);

        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await share.LockFileAsync(handle, 100, 50, true, CancellationToken.None));
        Assert.AreEqual("Lock 100 50 exclusive", m_store.LastLock);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await share.LockFileAsync(handle, 200, 10, false, CancellationToken.None));
        Assert.AreEqual("Lock 200 10 shared", m_store.LastLock);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await share.UnlockFileAsync(handle, 100, 50, CancellationToken.None));
        Assert.AreEqual("Unlock 100 50", m_store.LastLock);

        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    /// <summary>
    /// Before, a failure reply was reported as STATUS_IO_TIMEOUT.
    /// </summary>
    [TestMethod]
    public async Task FlushFails_ReturnsTheServersStatus()
    {
        m_store.FlushStatus = NTStatus.STATUS_DISK_FULL;
        SMB2Client client = new SMB2Client();
        ISMBFileStore share = await ConnectAsync(client);
        object handle = await OpenFileAsync(share, AccessMask.GENERIC_WRITE);

        Assert.AreEqual(NTStatus.STATUS_DISK_FULL, await share.FlushFileBuffersAsync(handle, CancellationToken.None));

        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    private async Task<ISMBFileStore> ConnectAsync(SMB2Client client)
    {
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("Memory", CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        return share.Value;
    }

    private static async Task<object> OpenFileAsync(ISMBFileStore share, AccessMask desiredAccess)
    {
        NTResult<CreatedFile> file = await share.CreateFileAsync("File.bin", desiredAccess, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN_IF, 0, null, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, file.Status);
        return file.Value.Handle;
    }

    /// <summary>
    /// The server reads each request in place, so a request that claims more data than its packet holds must not read
    /// the packet that follows it in the receive buffer.
    /// </summary>
    [TestMethod]
    public void WriteRequestWithDataPastItsPacket_ConnectionIsDropped()
    {
        NegotiateRequest negotiate = new NegotiateRequest();
        negotiate.Dialects.Add(SMB2Dialect.SMB300);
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

    private class MemoryFileStore : TestFileStore
    {
        public MemoryFileStore(int size)
        {
            Data = new byte[size];
        }

        public byte[] Data { get; }

        public string LastLock { get; private set; }

        public NTStatus FlushStatus { get; set; } = NTStatus.STATUS_SUCCESS;

        public override ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken)
        {
            return Success(new CreatedFile(new object(), FileStatus.FILE_OPENED));
        }

        public override ValueTask<NTResult<int>> ReadFileAsync(object handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            int numberOfBytesRead = Math.Min(buffer.Length, Data.Length - (int)offset);
            Data.AsSpan((int)offset, numberOfBytesRead).CopyTo(buffer.Span);
            return Success(numberOfBytesRead);
        }

        public override ValueTask<NTResult<int>> WriteFileAsync(object handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
        {
            data.Span.CopyTo(Data.AsSpan((int)offset));
            return Success(data.Length);
        }

        public override ValueTask<NTStatus> FlushFileBuffersAsync(object handle, CancellationToken cancellationToken) => Status(FlushStatus);

        public override ValueTask<NTStatus> LockFileAsync(object handle, long byteOffset, long length, bool exclusiveLock, CancellationToken cancellationToken)
        {
            LastLock = "Lock " + byteOffset + " " + length + (exclusiveLock ? " exclusive" : " shared");
            return Status(NTStatus.STATUS_SUCCESS);
        }

        public override ValueTask<NTStatus> UnlockFileAsync(object handle, long byteOffset, long length, CancellationToken cancellationToken)
        {
            LastLock = "Unlock " + byteOffset + " " + length;
            return Status(NTStatus.STATUS_SUCCESS);
        }

        public override ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            if (informationClass == FileInformationClass.FileNetworkOpenInformation)
            {
                return Success<FileInformation>(new FileNetworkOpenInformation { EndOfFile = Data.Length, AllocationSize = Data.Length });
            }
            return NotSupported<FileInformation>();
        }

        public override ValueTask<NTStatus> SetFileInformationAsync(object handle, FileInformation information, CancellationToken cancellationToken) => Status(NTStatus.STATUS_SUCCESS);
    }
}