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
using FileAttributes = Cloudless.SMB.FileAttributes;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// Directory listings through the client and the server, which read the file store's entries as they send them.
/// </summary>
[TestClass]
public class DirectoryListingTests
{
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;
    private ListingFileStore m_store;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        SMBShareCollection shares = new SMBShareCollection();
        m_store = new ListingFileStore();
        shares.Add(new FileSystemShare("Folder", m_store));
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
    /// Before, the server held every entry of the folder from the first request to the end of the listing, and the
    /// client held every entry until it returned them: about 300 bytes for each file, in each.
    /// </summary>
    [TestMethod]
    public async Task HugeFolder_MemoryStaysFlat()
    {
        const int FileCount = 300000;
        const long AllowedGrowth = 16 * 1024 * 1024;
        m_store.FileCount = FileCount;
        (SMB2Client client, ISMBFileStore share) = await ConnectSMB2Async();
        object handle = await OpenFolderAsync(share);
        long baseline = GC.GetTotalMemory(true);

        NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> entries = await share.QueryDirectoryAsync(handle, "*", FileInformationClass.FileDirectoryInformation, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, entries.Status);
        int count = 0;
        long largest = 0;
        await foreach (QueryDirectoryFileInformation entry in entries.Value)
        {
            Assert.AreEqual(ListingFileStore.GetFileName(count), ((FileDirectoryInformation)entry).FileName);
            count++;
            if (count % 50000 == 0)
            {
                largest = Math.Max(largest, GC.GetTotalMemory(true));
            }
        }

        Assert.AreEqual(FileCount, count);
        Assert.IsLessThan(AllowedGrowth, largest - baseline, "Memory grew with the number of files listed");
        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    [TestMethod]
    public async Task ListAgainOnTheSameHandle_StartsFromTheFirstEntry()
    {
        // More than fits in one page, so the first listing is still open on the server
        m_store.FileCount = 50000;
        (SMB2Client client, ISMBFileStore share) = await ConnectSMB2Async();
        object handle = await OpenFolderAsync(share);

        NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> entries = await share.QueryDirectoryAsync(handle, "*", FileInformationClass.FileDirectoryInformation, CancellationToken.None);
        Assert.AreEqual(10, await CountAsync(entries.Value.Take(10)));
        entries = await share.QueryDirectoryAsync(handle, "*", FileInformationClass.FileDirectoryInformation, CancellationToken.None);

        Assert.AreEqual(NTStatus.STATUS_SUCCESS, entries.Status);
        Assert.AreEqual(50000, await CountAsync(entries.Value));
        // The server ended the first listing when the second started
        Assert.AreEqual(2, m_store.EndedListings);
        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    [TestMethod]
    public async Task CloseDuringListing_EndsTheServerListing()
    {
        m_store.FileCount = 50000;
        (SMB2Client client, ISMBFileStore share) = await ConnectSMB2Async();
        object handle = await OpenFolderAsync(share);

        NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> entries = await share.QueryDirectoryAsync(handle, "*", FileInformationClass.FileDirectoryInformation, CancellationToken.None);
        Assert.AreEqual(10, await CountAsync(entries.Value.Take(10)));
        Assert.AreEqual(0, m_store.EndedListings);
        await share.CloseFileAsync(handle, CancellationToken.None);

        Assert.AreEqual(1, m_store.EndedListings);
        client.Disconnect();
    }

    [TestMethod]
    public async Task StoreFailsPartWay_EnumerationThrowsTheStatus()
    {
        // The failure comes after the first page
        m_store.FileCount = 50000;
        m_store.FailAfter = 30000;
        (SMB2Client client, ISMBFileStore share) = await ConnectSMB2Async();
        object handle = await OpenFolderAsync(share);

        NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> entries = await share.QueryDirectoryAsync(handle, "*", FileInformationClass.FileDirectoryInformation, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, entries.Status);
        int count = 0;
        NTStatusException exception = await Assert.ThrowsExactlyAsync<NTStatusException>(async () =>
        {
            await foreach (QueryDirectoryFileInformation entry in entries.Value)
            {
                count++;
            }
        });

        Assert.AreEqual(NTStatus.STATUS_DATA_ERROR, exception.Status);
        Assert.IsLessThanOrEqualTo(30000, count);
        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    [TestMethod]
    public async Task NothingMatches_ReturnsNoSuchFile()
    {
        m_store.FileCount = 0;
        (SMB2Client client, ISMBFileStore share) = await ConnectSMB2Async();
        object handle = await OpenFolderAsync(share);

        NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> entries = await share.QueryDirectoryAsync(handle, "*", FileInformationClass.FileDirectoryInformation, CancellationToken.None);

        Assert.AreEqual(NTStatus.STATUS_NO_SUCH_FILE, entries.Status);
        Assert.IsNull(entries.Value);
        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    /// <summary>
    /// A listing that waits for its file store is cancelled by SMB2 CANCEL: the client's token ends it, and the server
    /// ends the store's listing.
    /// </summary>
    [TestMethod]
    public async Task CancelWhileTheStoreReads_EndsTheListing()
    {
        m_store.FileCount = 50000;
        m_store.BlockAfter = 20000;
        (SMB2Client client, ISMBFileStore share) = await ConnectSMB2Async();
        object handle = await OpenFolderAsync(share);
        NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> entries = await share.QueryDirectoryAsync(handle, "*", FileInformationClass.FileDirectoryInformation, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, entries.Status);

        using CancellationTokenSource cancellation = new CancellationTokenSource();
        Task<int> listing = CountAsync(entries.Value, cancellation.Token);
        Assert.IsTrue(await m_store.Blocked.WaitAsync(TimeSpan.FromSeconds(10)), "The store was not asked for the blocked entry");
        cancellation.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => listing);
        // The server cancels the store's wait and ends the listing
        await WaitUntilAsync(() => m_store.EndedListings == 1);
        await share.CloseFileAsync(handle, CancellationToken.None);
        client.Disconnect();
    }

    private static async Task<int> CountAsync(IAsyncEnumerable<QueryDirectoryFileInformation> entries, CancellationToken cancellationToken = default)
    {
        int count = 0;
        await foreach (QueryDirectoryFileInformation entry in entries.WithCancellation(cancellationToken))
        {
            count++;
        }
        return count;
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition())
        {
            Assert.IsLessThan(deadline, DateTime.UtcNow, "Timed out");
            await Task.Delay(10);
        }
    }

    private async Task<(SMB2Client, ISMBFileStore)> ConnectSMB2Async()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("Folder", CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        return (client, share.Value);
    }

    private static async Task<object> OpenFolderAsync(ISMBFileStore share)
    {
        NTResult<CreatedFile> folder = await share.CreateFileAsync("", AccessMask.GENERIC_READ, FileAttributes.Directory, ShareAccess.Read | ShareAccess.Write, CreateDisposition.FILE_OPEN, CreateOptions.FILE_DIRECTORY_FILE, null, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, folder.Status);
        return folder.Value.Handle;
    }

    /// <summary>
    /// A folder of FileCount files, made as they are listed.
    /// </summary>
    private class ListingFileStore : TestFileStore
    {
        private static readonly DateTime s_fileTime = new DateTime(2026, 12, 21, 0, 0, 0, DateTimeKind.Utc);
        private int m_endedListings;
        private int m_openHandles;

        public int FileCount { get; set; }

        /// <summary>
        /// The listing fails with STATUS_DATA_ERROR after this many entries.
        /// </summary>
        public int? FailAfter { get; set; }

        /// <summary>
        /// The listing waits after this many entries until it is cancelled.
        /// </summary>
        public int? BlockAfter { get; set; }

        /// <summary>
        /// Released when the listing starts to wait.
        /// </summary>
        public SemaphoreSlim Blocked { get; } = new SemaphoreSlim(0);

        public int EndedListings => Volatile.Read(ref m_endedListings);

        public int OpenHandles => Volatile.Read(ref m_openHandles);

        public static string GetFileName(int index) => "File" + index.ToString("D7") + ".txt";

        public override ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref m_openHandles);
            return Success(new CreatedFile(new object(), FileStatus.FILE_OPENED));
        }

        public override ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken)
        {
            Interlocked.Decrement(ref m_openHandles);
            return Status(NTStatus.STATUS_SUCCESS);
        }

        public override ValueTask<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>> QueryDirectoryAsync(object handle, string fileName, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            if (informationClass != FileInformationClass.FileDirectoryInformation)
            {
                return ValueTask.FromResult<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>>(NTStatus.STATUS_INVALID_INFO_CLASS);
            }
            return Success(ReadEntriesAsync(FileCount, FailAfter, BlockAfter, CancellationToken.None));
        }

        private async IAsyncEnumerable<QueryDirectoryFileInformation> ReadEntriesAsync(int fileCount, int? failAfter, int? blockAfter, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            try
            {
                for (int index = 0; index < fileCount; index++)
                {
                    if (index == failAfter)
                    {
                        throw new NTStatusException(NTStatus.STATUS_DATA_ERROR, "Test failure");
                    }
                    if (index == blockAfter)
                    {
                        Blocked.Release();
                        await Task.Delay(Timeout.Infinite, cancellationToken);
                    }
                    FileDirectoryInformation entry = new FileDirectoryInformation();
                    entry.FileName = GetFileName(index);
                    entry.FileAttributes = FileAttributes.Normal;
                    entry.EndOfFile = index;
                    entry.CreationTime = s_fileTime;
                    entry.LastAccessTime = s_fileTime;
                    entry.LastWriteTime = s_fileTime;
                    entry.ChangeTime = s_fileTime;
                    yield return entry;
                }
            }
            finally
            {
                Interlocked.Increment(ref m_endedListings);
            }
        }

        public override ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            return FolderInformation(informationClass);
        }
    }
}