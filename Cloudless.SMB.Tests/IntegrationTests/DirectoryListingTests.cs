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
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, true, true, false, null);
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
    public void HugeFolder_MemoryStaysFlat()
    {
        const int FileCount = 300000;
        const long AllowedGrowth = 16 * 1024 * 1024;
        m_store.FileCount = FileCount;
        SMB2Client client = ConnectSMB2(out ISMBFileStore share);
        object handle = OpenFolder(share);
        long baseline = GC.GetTotalMemory(true);

        NTStatus status = share.QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> entries, handle, "*", FileInformationClass.FileDirectoryInformation);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        int count = 0;
        long largest = 0;
        foreach (QueryDirectoryFileInformation entry in entries)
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
        share.CloseFile(handle);
        client.Disconnect();
    }

    [TestMethod]
    public void ListAgainOnTheSameHandle_StartsFromTheFirstEntry()
    {
        // More than fits in one page, so the first listing is still open on the server
        m_store.FileCount = 50000;
        SMB2Client client = ConnectSMB2(out ISMBFileStore share);
        object handle = OpenFolder(share);

        share.QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> entries, handle, "*", FileInformationClass.FileDirectoryInformation);
        Assert.AreEqual(10, entries.Take(10).Count());
        NTStatus status = share.QueryDirectory(out entries, handle, "*", FileInformationClass.FileDirectoryInformation);

        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        Assert.AreEqual(50000, entries.Count());
        // The server ended the first listing when the second started
        Assert.AreEqual(2, m_store.EndedListings);
        share.CloseFile(handle);
        client.Disconnect();
    }

    [TestMethod]
    public void CloseDuringListing_EndsTheServerListing()
    {
        m_store.FileCount = 50000;
        SMB2Client client = ConnectSMB2(out ISMBFileStore share);
        object handle = OpenFolder(share);

        share.QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> entries, handle, "*", FileInformationClass.FileDirectoryInformation);
        Assert.AreEqual(10, entries.Take(10).Count());
        Assert.AreEqual(0, m_store.EndedListings);
        share.CloseFile(handle);

        Assert.AreEqual(1, m_store.EndedListings);
        client.Disconnect();
    }

    [TestMethod]
    public void StoreFailsPartWay_EnumerationThrowsTheStatus()
    {
        // The failure comes after the first page
        m_store.FileCount = 50000;
        m_store.FailAfter = 30000;
        SMB2Client client = ConnectSMB2(out ISMBFileStore share);
        object handle = OpenFolder(share);

        NTStatus status = share.QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> entries, handle, "*", FileInformationClass.FileDirectoryInformation);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        int count = 0;
        NTStatusException exception = Assert.ThrowsExactly<NTStatusException>(() =>
        {
            foreach (QueryDirectoryFileInformation entry in entries)
            {
                count++;
            }
        });

        Assert.AreEqual(NTStatus.STATUS_DATA_ERROR, exception.Status);
        Assert.IsLessThanOrEqualTo(30000, count);
        share.CloseFile(handle);
        client.Disconnect();
    }

    [TestMethod]
    public void NothingMatches_ReturnsNoSuchFile()
    {
        m_store.FileCount = 0;
        SMB2Client client = ConnectSMB2(out ISMBFileStore share);
        object handle = OpenFolder(share);

        NTStatus status = share.QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> entries, handle, "*", FileInformationClass.FileDirectoryInformation);

        Assert.AreEqual(NTStatus.STATUS_NO_SUCH_FILE, status);
        Assert.IsNull(entries);
        share.CloseFile(handle);
        client.Disconnect();
    }

    [TestMethod]
    public void SMB1_ListsEveryEntry()
    {
        m_store.FileCount = 5000;
        SMB1Client client = ConnectSMB1(out SMB1FileStore share);

        NTStatus status = share.QueryDirectory(out IEnumerable<FindInformation> entries, @"\*", FindInformationLevel.SMB_FIND_FILE_DIRECTORY_INFO);

        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        int count = 0;
        foreach (FindInformation entry in entries)
        {
            Assert.AreEqual(ListingFileStore.GetFileName(count), ((FindFileDirectoryInfo)entry).FileName);
            count++;
        }
        Assert.AreEqual(5000, count);
        // The server closed the search, and the folder it had open, at the end
        Assert.AreEqual(1, m_store.EndedListings);
        Assert.AreEqual(0, m_store.OpenHandles);
        client.Disconnect();
    }

    [TestMethod]
    public void SMB1_LeavingTheListing_ClosesTheServerSearch()
    {
        m_store.FileCount = 5000;
        SMB1Client client = ConnectSMB1(out SMB1FileStore share);

        share.QueryDirectory(out IEnumerable<FindInformation> entries, @"\*", FindInformationLevel.SMB_FIND_FILE_DIRECTORY_INFO);
        // More than the first page, so the search is still open on the server
        Assert.AreEqual(1000, entries.Take(1000).Count());

        Assert.AreEqual(1, m_store.EndedListings);
        Assert.AreEqual(0, m_store.OpenHandles);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Echo());
        client.Disconnect();
    }

    private SMB2Client ConnectSMB2(out ISMBFileStore share)
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        share = client.TreeConnect("Folder", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        return client;
    }

    private SMB1Client ConnectSMB1(out SMB1FileStore share)
    {
        SMB1Client client = new SMB1Client();
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, true));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        share = (SMB1FileStore)client.TreeConnect("Folder", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        return client;
    }

    private static object OpenFolder(ISMBFileStore share)
    {
        NTStatus status = share.CreateFile(out object handle, out FileStatus fileStatus, "", AccessMask.GENERIC_READ, FileAttributes.Directory, ShareAccess.Read | ShareAccess.Write, CreateDisposition.FILE_OPEN, CreateOptions.FILE_DIRECTORY_FILE, null);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        return handle;
    }

    /// <summary>
    /// A folder of FileCount files, made as they are listed.
    /// </summary>
    private class ListingFileStore : INTFileStore
    {
        private static readonly DateTime s_fileTime = new DateTime(2026, 12, 21, 0, 0, 0, DateTimeKind.Utc);
        private int m_endedListings;
        private int m_openHandles;

        public int FileCount { get; set; }

        /// <summary>
        /// The listing fails with STATUS_DATA_ERROR after this many entries.
        /// </summary>
        public int? FailAfter { get; set; }

        public int EndedListings => Volatile.Read(ref m_endedListings);

        public int OpenHandles => Volatile.Read(ref m_openHandles);

        public static string GetFileName(int index) => "File" + index.ToString("D7") + ".txt";

        public NTStatus CreateFile(out object handle, out FileStatus fileStatus, string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext)
        {
            Interlocked.Increment(ref m_openHandles);
            handle = new object();
            fileStatus = FileStatus.FILE_OPENED;
            return NTStatus.STATUS_SUCCESS;
        }

        public NTStatus CloseFile(object handle)
        {
            Interlocked.Decrement(ref m_openHandles);
            return NTStatus.STATUS_SUCCESS;
        }

        public NTStatus QueryDirectory(out IEnumerable<QueryDirectoryFileInformation> result, object handle, string fileName, FileInformationClass informationClass)
        {
            if (informationClass != FileInformationClass.FileDirectoryInformation)
            {
                result = null;
                return NTStatus.STATUS_INVALID_INFO_CLASS;
            }
            result = ReadEntries(FileCount, FailAfter);
            return NTStatus.STATUS_SUCCESS;
        }

        private IEnumerable<QueryDirectoryFileInformation> ReadEntries(int fileCount, int? failAfter)
        {
            try
            {
                for (int index = 0; index < fileCount; index++)
                {
                    if (index == failAfter)
                    {
                        throw new NTStatusException(NTStatus.STATUS_DATA_ERROR, "Test failure");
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

        public NTStatus ReadFile(out int numberOfBytesRead, object handle, long offset, Memory<byte> buffer)
        {
            numberOfBytesRead = 0;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus WriteFile(out int numberOfBytesWritten, object handle, long offset, ReadOnlyMemory<byte> data)
        {
            numberOfBytesWritten = 0;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus FlushFileBuffers(object handle) => NTStatus.STATUS_SUCCESS;

        public NTStatus LockFile(object handle, long byteOffset, long length, bool exclusiveLock) => NTStatus.STATUS_NOT_SUPPORTED;

        public NTStatus UnlockFile(object handle, long byteOffset, long length) => NTStatus.STATUS_NOT_SUPPORTED;

        public NTStatus GetFileInformation(out FileInformation result, object handle, FileInformationClass informationClass)
        {
            if (informationClass == FileInformationClass.FileNetworkOpenInformation)
            {
                result = new FileNetworkOpenInformation { FileAttributes = FileAttributes.Directory };
                return NTStatus.STATUS_SUCCESS;
            }
            result = null;
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        public NTStatus SetFileInformation(object handle, FileInformation information) => NTStatus.STATUS_NOT_SUPPORTED;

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
