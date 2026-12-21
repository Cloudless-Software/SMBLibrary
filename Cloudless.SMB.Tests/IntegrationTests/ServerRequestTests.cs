/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Net;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.Server;
using Cloudless.SMB.SMB1;
using Cloudless.SMB.SMB2;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// Requests the server must answer with an error status, without dropping the connection.
/// </summary>
[TestClass]
public class ServerRequestTests
{
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;
    private NoInformationFileStore m_noInformationStore;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        SMBShareCollection shares = new SMBShareCollection();
        m_noInformationStore = new NoInformationFileStore();
        shares.Add(new FileSystemShare("NoInfo", m_noInformationStore));
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider((username) => "password"));
        m_server = new SMBServer(shares, gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, true, true, false, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    [TestMethod]
    public void SMB2_ChangeNotify_OnUnknownFileId_FailsWithFileClosed()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        SMB2FileStore pipes = (SMB2FileStore)client.TreeConnect("IPC$", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        ChangeNotifyRequest request = new ChangeNotifyRequest();
        request.FileId = new FileID { Persistent = 0x1234, Volatile = 0x5678 };
        request.CompletionFilter = NotifyChangeFilter.FileName;
        request.OutputBufferLength = 1024;
        request.Header.TreeID = pipes.TreeID;
        client.TrySendCommand(request);
        SMB2Command response = client.WaitForCommand(request.MessageID);

        // Before the fix, the missing file made the server throw, and it dropped the connection.
        Assert.IsNotNull(response);
        Assert.AreEqual(NTStatus.STATUS_FILE_CLOSED, response.Header.Status);
        // The connection still works
        client.TreeConnect("IPC$", out status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        client.Disconnect();
    }

    [TestMethod]
    public void SMB1_NotifyChange_OnUnknownFID_FailsWithInvalidHandle()
    {
        SMB1Client client = ConnectSMB1();
        SMB1FileStore pipes = (SMB1FileStore)client.TreeConnect("IPC$", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        NTTransactNotifyChangeRequest subcommand = new NTTransactNotifyChangeRequest();
        subcommand.FID = 0x1234;
        subcommand.CompletionFilter = NotifyChangeFilter.FileName;
        NTTransactRequest request = new NTTransactRequest();
        request.Function = subcommand.SubcommandName;
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters(client.Unicode);
        request.TransData = subcommand.GetData();
        request.TotalParameterCount = (uint)request.TransParameters.Length;
        request.TotalDataCount = (uint)request.TransData.Length;
        request.MaxParameterCount = 1024;
        client.TrySendMessage(request, pipes.TreeID);
        SMB1Message reply = client.WaitForMessage(CommandName.SMB_COM_NT_TRANSACT);

        // Before the fix, the missing file made the server throw on the receive thread, which ended the whole process.
        Assert.IsNotNull(reply);
        Assert.AreEqual(NTStatus.STATUS_INVALID_HANDLE, reply.Header.Status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Echo());
        client.Disconnect();
    }

    [TestMethod]
    public void SMB1_WaitNamedPipe_ForExistingPipe_Succeeds()
    {
        // Before the fix, a successful wait had no response to send, and the server threw on the receive thread,
        // which ended the whole process.
        SMB1Message reply = SendWaitNamedPipe(@"\PIPE\srvsvc", out SMB1Client client);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, reply.Header.Status);
        Assert.IsInstanceOfType<TransactionResponse>(reply.Commands[0]);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Echo());
        client.Disconnect();
    }

    [TestMethod]
    public void SMB1_WaitNamedPipe_WithShortName_FailsWithInvalidSMB()
    {
        // Before the fix, the server went on after rejecting the name and cut 6 characters from a 2 character name.
        SMB1Message reply = SendWaitNamedPipe(@"\P", out SMB1Client client);
        Assert.AreEqual(NTStatus.STATUS_INVALID_SMB, reply.Header.Status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Echo());
        client.Disconnect();
    }

    [TestMethod]
    public void SMB2_Create_WhenFileInformationFails_ReturnsThatStatusAndClosesTheFile()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        ISMBFileStore share = client.TreeConnect("NoInfo", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        // Before the fix, the server built the response from missing file information, threw, and dropped the connection.
        status = share.CreateFile(out object handle, out FileStatus fileStatus, "File.txt", AccessMask.GENERIC_READ, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN, 0, null);
        Assert.AreEqual(NTStatus.STATUS_ACCESS_DENIED, status);
        Assert.AreEqual(1, m_noInformationStore.CloseCount);
        client.TreeConnect("IPC$", out status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        client.Disconnect();
    }

    [TestMethod]
    public void SMB1_QueryInformation_WhenFileInformationFails_ReturnsThatStatus()
    {
        SMB1Client client = ConnectSMB1();
        SMB1FileStore share = (SMB1FileStore)client.TreeConnect("NoInfo", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        QueryInformationRequest request = new QueryInformationRequest();
        request.FileName = @"\File.txt";
        client.TrySendMessage(request, share.TreeID);
        SMB1Message reply = client.WaitForMessage(CommandName.SMB_COM_QUERY_INFORMATION);

        // Before the fix, the failed query was reported as success without file information, and the server threw
        // on the receive thread, which ended the whole process.
        Assert.IsNotNull(reply);
        Assert.AreEqual(NTStatus.STATUS_ACCESS_DENIED, reply.Header.Status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Echo());
        client.Disconnect();
    }

    private SMB1Message SendWaitNamedPipe(string name, out SMB1Client client)
    {
        client = ConnectSMB1();
        SMB1FileStore pipes = (SMB1FileStore)client.TreeConnect("IPC$", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        TransactionWaitNamedPipeRequest subcommand = new TransactionWaitNamedPipeRequest();
        TransactionRequest request = new TransactionRequest();
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters();
        request.TransData = subcommand.GetData(client.Unicode);
        request.TotalParameterCount = (ushort)request.TransParameters.Length;
        request.TotalDataCount = (ushort)request.TransData.Length;
        request.Name = name;
        client.TrySendMessage(request, pipes.TreeID);
        SMB1Message reply = client.WaitForMessage(CommandName.SMB_COM_TRANSACTION);
        Assert.IsNotNull(reply);
        return reply;
    }

    private SMB1Client ConnectSMB1()
    {
        SMB1Client client = new SMB1Client();
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, true));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        return client;
    }

    /// <summary>
    /// Opens every file, but refuses to return file information.
    /// </summary>
    private class NoInformationFileStore : INTFileStore
    {
        public int CloseCount;

        public NTStatus CreateFile(out object handle, out FileStatus fileStatus, string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext)
        {
            handle = new object();
            fileStatus = FileStatus.FILE_OPENED;
            return NTStatus.STATUS_SUCCESS;
        }

        public NTStatus CloseFile(object handle) { Interlocked.Increment(ref CloseCount); return NTStatus.STATUS_SUCCESS; }

        public NTStatus ReadFile(out int numberOfBytesRead, object handle, long offset, Memory<byte> buffer) { numberOfBytesRead = 0; return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus WriteFile(out int numberOfBytesWritten, object handle, long offset, ReadOnlyMemory<byte> data) { numberOfBytesWritten = 0; return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus FlushFileBuffers(object handle) { return NTStatus.STATUS_SUCCESS; }

        public NTStatus LockFile(object handle, long byteOffset, long length, bool exclusiveLock) { return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus UnlockFile(object handle, long byteOffset, long length) { return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> result, object handle, string fileName, FileInformationClass informationClass) { result = null; return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus GetFileInformation(out FileInformation result, object handle, FileInformationClass informationClass) { result = null; return NTStatus.STATUS_ACCESS_DENIED; }

        public NTStatus SetFileInformation(object handle, FileInformation information) { return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus GetFileSystemInformation(out FileSystemInformation result, FileSystemInformationClass informationClass) { result = null; return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus SetFileSystemInformation(FileSystemInformation information) { return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus GetSecurityInformation(out SecurityDescriptor result, object handle, SecurityInformation securityInformation) { result = null; return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus SetSecurityInformation(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor) { return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus NotifyChange(out object ioRequest, object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, OnNotifyChangeCompleted onNotifyChangeCompleted, object context) { ioRequest = null; return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus Cancel(object ioRequest) { return NTStatus.STATUS_NOT_SUPPORTED; }

        public NTStatus DeviceIOControl(object handle, uint ctlCode, byte[] input, out byte[] output, int maxOutputLength) { output = null; return NTStatus.STATUS_NOT_SUPPORTED; }
    }}
