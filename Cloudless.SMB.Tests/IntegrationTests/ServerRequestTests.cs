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
    private SlowCloseFileStore m_slowCloseStore;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        SMBShareCollection shares = new SMBShareCollection();
        m_noInformationStore = new NoInformationFileStore();
        shares.Add(new FileSystemShare("NoInfo", m_noInformationStore));
        m_slowCloseStore = new SlowCloseFileStore();
        shares.Add(new FileSystemShare("SlowClose", m_slowCloseStore));
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider((username) => "password"));
        m_server = new SMBServer(shares, gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_slowCloseStore.CloseRelease.TrySetResult();
        m_server.Stop();
    }

    [TestMethod]
    public async Task SMB2_ChangeNotify_OnUnknownFileId_FailsWithFileClosed()
    {
        SMB2Client client = await ConnectAsync();
        SMB2FileStore pipes = (SMB2FileStore)await TreeConnectAsync(client, "IPC$");

        ChangeNotifyRequest request = new ChangeNotifyRequest();
        request.FileId = new FileID { Persistent = 0x1234, Volatile = 0x5678 };
        request.CompletionFilter = NotifyChangeFilter.FileName;
        request.OutputBufferLength = 1024;
        request.Header.TreeID = pipes.TreeID;
        SMB2Command response = await client.SendRequestAsync(request, CancellationToken.None);

        // Before the fix, the missing file made the server throw, and it dropped the connection.
        Assert.AreEqual(NTStatus.STATUS_FILE_CLOSED, response.Header.Status);
        // The connection still works
        await TreeConnectAsync(client, "IPC$");
        client.Disconnect();
    }

    [TestMethod]
    public async Task SMB2_Create_WhenFileInformationFails_ReturnsThatStatusAndClosesTheFile()
    {
        SMB2Client client = await ConnectAsync();
        ISMBFileStore share = await TreeConnectAsync(client, "NoInfo");

        // Before the fix, the server built the response from missing file information, threw, and dropped the connection.
        NTResult<CreatedFile> file = await share.CreateFileAsync("File.txt", AccessMask.GENERIC_READ, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN, 0, null, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_ACCESS_DENIED, file.Status);
        Assert.AreEqual(1, m_noInformationStore.CloseCount);
        await TreeConnectAsync(client, "IPC$");
        client.Disconnect();
    }

    /// <summary>
    /// Before, SMB2Client.ListShares left the server service pipe open when the listing failed.
    /// </summary>
    [TestMethod]
    public async Task ListShares_ReturnsTheDiskShares()
    {
        SMB2Client client = await ConnectAsync();

        NTResult<List<string>> shares = await client.ListSharesAsync(CancellationToken.None);

        Assert.AreEqual(NTStatus.STATUS_SUCCESS, shares.Status);
        CollectionAssert.AreEquivalent(new List<string> { "NoInfo", "SlowClose" }, shares.Value);
        client.Disconnect();
    }

    /// <summary>
    /// The server closes open files in the background when it stops, so a caller that disposes its file stores after
    /// Stop could dispose them while a close is still running.
    /// </summary>
    [TestMethod]
    public async Task StopAsync_CompletesOnceTheOpenFilesAreClosed()
    {
        SMB2Client client = await ConnectAsync();
        ISMBFileStore share = await TreeConnectAsync(client, "SlowClose");
        NTResult<CreatedFile> file = await share.CreateFileAsync("File.txt", AccessMask.GENERIC_READ, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN, 0, null, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, file.Status);

        Task stop = m_server.StopAsync();

        await m_slowCloseStore.CloseEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await Task.Delay(100);
        Assert.IsFalse(stop.IsCompleted);
        m_slowCloseStore.CloseRelease.TrySetResult();
        await stop.WaitAsync(TimeSpan.FromSeconds(10));
        client.Disconnect();
    }

    private async Task<SMB2Client> ConnectAsync()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        return client;
    }

    private static async Task<ISMBFileStore> TreeConnectAsync(SMB2Client client, string shareName)
    {
        NTResult<ISMBFileStore> share = await client.TreeConnectAsync(shareName, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        return share.Value;
    }

    /// <summary>
    /// Opens every file, and closes it once CloseRelease is set.
    /// </summary>
    private class SlowCloseFileStore : TestFileStore
    {
        public TaskCompletionSource CloseEntered { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource CloseRelease { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public override ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken)
        {
            return Success(new CreatedFile(new object(), FileStatus.FILE_OPENED));
        }

        public override ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            if (informationClass == FileInformationClass.FileNetworkOpenInformation)
            {
                return Success<FileInformation>(new FileNetworkOpenInformation());
            }
            return NotSupported<FileInformation>();
        }

        public override async ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken)
        {
            CloseEntered.TrySetResult();
            await CloseRelease.Task;
            return NTStatus.STATUS_SUCCESS;
        }
    }

    /// <summary>
    /// Opens every file, but refuses to return file information.
    /// </summary>
    private class NoInformationFileStore : TestFileStore
    {
        public int CloseCount;

        public override ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken)
        {
            return Success(new CreatedFile(new object(), FileStatus.FILE_OPENED));
        }

        public override ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref CloseCount);
            return Status(NTStatus.STATUS_SUCCESS);
        }

        public override ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            return ValueTask.FromResult<NTResult<FileInformation>>(NTStatus.STATUS_ACCESS_DENIED);
        }
    }
}