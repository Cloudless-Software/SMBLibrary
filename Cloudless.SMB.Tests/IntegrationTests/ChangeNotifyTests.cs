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
/// A change notification over SMB: the server answers with an interim response, then with the store's answer, or ends
/// the watch when the client cancels it, closes the folder or disconnects.
/// </summary>
[TestClass]
public class ChangeNotifyTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private static readonly NotifyChangeFilter Filter = NotifyChangeFilter.FileName | NotifyChangeFilter.DirName;
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;
    private WatchFileStore m_watchStore;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        m_watchStore = new WatchFileStore();
        SMBShareCollection shares = new SMBShareCollection();
        shares.Add(new FileSystemShare("Watch", m_watchStore));
        shares.Add(new FileSystemShare("NoWatch", new FolderFileStore()));
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider((username) => "password"));
        m_server = new SMBServer(shares, gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    /// <param name="encrypted">The interim and the final response go encrypted</param>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task StoreReportsAChange_ClientGetsTheStoresBuffer(bool encrypted)
    {
        m_server.EncryptData = encrypted;
        SMB2Client client = await ConnectAsync();
        (ISMBFileStore share, object folder) = await OpenFolderAsync(client, "Watch");
        Task<NTResult<byte[]>> notify = share.NotifyChangeAsync(folder, Filter, false, 1024, CancellationToken.None).AsTask();
        await m_watchStore.Entered.Task.WaitAsync(Timeout);

        byte[] change = new byte[] { 1, 2, 3, 4 };
        m_watchStore.Change.TrySetResult(change);

        NTResult<byte[]> result = await notify.WaitAsync(Timeout);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, result.Status);
        CollectionAssert.AreEqual(change, result.Value);
        client.Disconnect();
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.4 Closing the folder ends its watch with STATUS_NOTIFY_CLEANUP.
    /// </summary>
    [TestMethod]
    public async Task ClientClosesTheFolder_WatchEndsWithNotifyCleanup()
    {
        SMB2Client client = await ConnectAsync();
        (ISMBFileStore share, object folder) = await OpenFolderAsync(client, "Watch");
        Task<NTResult<byte[]>> notify = share.NotifyChangeAsync(folder, Filter, false, 1024, CancellationToken.None).AsTask();
        await m_watchStore.Entered.Task.WaitAsync(Timeout);

        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await share.CloseFileAsync(folder, CancellationToken.None));

        NTResult<byte[]> result = await notify.WaitAsync(Timeout);
        Assert.AreEqual(NTStatus.STATUS_NOTIFY_CLEANUP, result.Status);
        await m_watchStore.Cancelled.Task.WaitAsync(Timeout);
        client.Disconnect();
    }

    /// <summary>
    /// Before, cancelling a watch needed a separate Cancel call on the store with the request object it handed out.
    /// </summary>
    /// <param name="encrypted">The CANCEL goes encrypted</param>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ClientCancelsTheWatch_StoresWatchIsCancelled(bool encrypted)
    {
        m_server.EncryptData = encrypted;
        SMB2Client client = await ConnectAsync();
        (ISMBFileStore share, object folder) = await OpenFolderAsync(client, "Watch");
        using CancellationTokenSource cancellation = new CancellationTokenSource();
        Task<NTResult<byte[]>> notify = share.NotifyChangeAsync(folder, Filter, false, 1024, cancellation.Token).AsTask();
        await m_watchStore.Entered.Task.WaitAsync(Timeout);

        cancellation.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => notify.WaitAsync(Timeout));
        await m_watchStore.Cancelled.Task.WaitAsync(Timeout);
        // The connection still works
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await share.CloseFileAsync(folder, CancellationToken.None));
        client.Disconnect();
    }

    [TestMethod]
    public async Task ClientDisconnects_StoresWatchIsCancelled()
    {
        SMB2Client client = await ConnectAsync();
        (ISMBFileStore share, object folder) = await OpenFolderAsync(client, "Watch");
        Task<NTResult<byte[]>> notify = share.NotifyChangeAsync(folder, Filter, false, 1024, CancellationToken.None).AsTask();
        await m_watchStore.Entered.Task.WaitAsync(Timeout);

        client.Disconnect();

        await m_watchStore.Cancelled.Task.WaitAsync(Timeout);
        Assert.AreEqual(NTStatus.STATUS_CONNECTION_DISCONNECTED, (await notify.WaitAsync(Timeout)).Status);
    }

    /// <summary>
    /// Windows asks again at once when a watch fails with STATUS_NOT_SUPPORTED, so the server keeps the watch open
    /// instead until it is cancelled.
    /// </summary>
    [TestMethod]
    public async Task StoreDoesNotSupportWatching_WatchStaysOpenUntilCancelled()
    {
        SMB2Client client = await ConnectAsync();
        (ISMBFileStore share, object folder) = await OpenFolderAsync(client, "NoWatch");
        using CancellationTokenSource cancellation = new CancellationTokenSource();
        Task<NTResult<byte[]>> notify = share.NotifyChangeAsync(folder, Filter, false, 1024, cancellation.Token).AsTask();

        await Task.Delay(300);
        Assert.IsFalse(notify.IsCompleted);

        cancellation.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => notify.WaitAsync(Timeout));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await share.CloseFileAsync(folder, CancellationToken.None));
        client.Disconnect();
    }

    private async Task<SMB2Client> ConnectAsync()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        return client;
    }

    private static async Task<(ISMBFileStore, object)> OpenFolderAsync(SMB2Client client, string shareName)
    {
        NTResult<ISMBFileStore> share = await client.TreeConnectAsync(shareName, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        NTResult<CreatedFile> folder = await share.Value.CreateFileAsync(String.Empty, AccessMask.GENERIC_READ, FileAttributes.Directory, ShareAccess.Read | ShareAccess.Write, CreateDisposition.FILE_OPEN, CreateOptions.FILE_DIRECTORY_FILE, null, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, folder.Status);
        return (share.Value, folder.Value.Handle);
    }

    /// <summary>
    /// Opens every path as a folder, and does not support watching it.
    /// </summary>
    private class FolderFileStore : TestFileStore
    {
        public override ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken)
        {
            return Success(new CreatedFile(new object(), FileStatus.FILE_OPENED));
        }

        public override ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            return FolderInformation(informationClass);
        }
    }

    /// <summary>
    /// A watch that reports the change the test sets, or ends when its token is cancelled.
    /// </summary>
    private class WatchFileStore : FolderFileStore
    {
        public TaskCompletionSource Entered { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<byte[]> Change { get; } = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Cancelled { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask<NTResult<byte[]>> NotifyChangeAsync(object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, CancellationToken cancellationToken)
        {
            Entered.TrySetResult();
            try
            {
                return NTResult<byte[]>.Success(await Change.Task.WaitAsync(cancellationToken));
            }
            catch (OperationCanceledException)
            {
                Cancelled.TrySetResult();
                throw;
            }
        }
    }
}
