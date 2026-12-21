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
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// The server's request lanes: each tree connect's requests are processed in their own lane, and a request waiting
/// for its file store is cancelled by SMB2 CANCEL and when the connection closes.
/// </summary>
[TestClass]
public class ParallelTreeRequestsTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;
    private BlockingFileStore m_slowStore;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        m_slowStore = new BlockingFileStore();
        SMBShareCollection shares = new SMBShareCollection();
        shares.Add(new FileSystemShare("Slow", m_slowStore));
        BlockingFileStore fastStore = new BlockingFileStore();
        fastStore.Release.TrySetResult();
        shares.Add(new FileSystemShare("Fast", fastStore));
        IGSSMechanism gssMechanism = new IndependentNTLMAuthenticationProvider((username) => "password");
        GSSProvider gssProvider = new GSSProvider(gssMechanism);
        m_server = new SMBServer(shares, gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_slowStore.Release.TrySetResult();
        m_server.Stop();
    }

    [TestMethod]
    public async Task When_RequestToOneShareIsBlocked_RequestsToOtherSharesOnTheSameConnectionAreProcessed()
    {
        // Arrange
        SMB2Client client = await ConnectAsync();
        ISMBFileStore slowShare = await TreeConnectAsync(client, "Slow");
        ISMBFileStore fastShare = await TreeConnectAsync(client, "Fast");

        Task<NTStatus> slow = OpenAndCloseAsync(slowShare, CancellationToken.None);
        await m_slowStore.Entered.Task.WaitAsync(Timeout);

        // Act
        NTStatus fastStatus = await OpenAndCloseAsync(fastShare, CancellationToken.None).WaitAsync(Timeout);

        // Assert
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, fastStatus);
        Assert.IsFalse(slow.IsCompleted);

        m_slowStore.Release.TrySetResult();
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await slow.WaitAsync(Timeout));
        client.Disconnect();
    }

    /// <summary>
    /// Before, SMB2 CANCEL only reached a change notification: a request waiting for its file store waited until the
    /// store returned, and held up every request behind it on the share.
    /// </summary>
    [TestMethod]
    public async Task CancelWhileTheStoreWaits_CancelsTheStoreCall()
    {
        SMB2Client client = await ConnectAsync();
        ISMBFileStore slowShare = await TreeConnectAsync(client, "Slow");
        using CancellationTokenSource cancellation = new CancellationTokenSource();
        Task<NTStatus> slow = OpenAndCloseAsync(slowShare, cancellation.Token);
        await m_slowStore.Entered.Task.WaitAsync(Timeout);

        cancellation.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => slow.WaitAsync(Timeout));
        // The CANCEL reached the store's call
        await m_slowStore.Cancelled.Task.WaitAsync(Timeout);
        // The share's lane goes on with the next request
        m_slowStore.Release.TrySetResult();
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await OpenAndCloseAsync(slowShare, CancellationToken.None).WaitAsync(Timeout));
        client.Disconnect();
    }

    [TestMethod]
    public async Task ClientDisconnectsWhileTheStoreWaits_CancelsTheStoreCall()
    {
        SMB2Client client = await ConnectAsync();
        ISMBFileStore slowShare = await TreeConnectAsync(client, "Slow");
        Task<NTStatus> slow = OpenAndCloseAsync(slowShare, CancellationToken.None);
        await m_slowStore.Entered.Task.WaitAsync(Timeout);

        client.Disconnect();

        await m_slowStore.Cancelled.Task.WaitAsync(Timeout);
        Assert.AreEqual(NTStatus.STATUS_CONNECTION_DISCONNECTED, await slow.WaitAsync(Timeout));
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

    private static async Task<NTStatus> OpenAndCloseAsync(ISMBFileStore share, CancellationToken cancellationToken)
    {
        NTResult<CreatedFile> file = await share.CreateFileAsync("File.txt", AccessMask.GENERIC_READ, FileAttributes.Normal, ShareAccess.Read, CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE, null, cancellationToken);
        if (file.IsSuccess)
        {
            await share.CloseFileAsync(file.Value.Handle, CancellationToken.None);
        }
        return file.Status;
    }

    /// <summary>
    /// A file store whose CreateFile waits until Release is set, or its token is cancelled.
    /// </summary>
    private class BlockingFileStore : TestFileStore
    {
        public TaskCompletionSource Entered { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Release { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Cancelled { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken)
        {
            Entered.TrySetResult();
            try
            {
                await Release.Task.WaitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                Cancelled.TrySetResult();
                throw;
            }
            return NTResult<CreatedFile>.Success(new CreatedFile(new object(), FileStatus.FILE_OPENED));
        }

        public override ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            if (informationClass == FileInformationClass.FileNetworkOpenInformation)
            {
                return Success<FileInformation>(new FileNetworkOpenInformation());
            }
            return NotSupported<FileInformation>();
        }
    }
}
