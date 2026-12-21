/* Copyright (C) 2019-2025 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests;

[TestClass]
public abstract class NTFileStoreTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private static readonly NotifyChangeFilter Filter = NotifyChangeFilter.FileName | NotifyChangeFilter.LastWrite | NotifyChangeFilter.DirName;

    private INTFileStore m_fileStore;

    public NTFileStoreTests(INTFileStore fileStore)
    {
        m_fileStore = fileStore;
    }

    [TestMethod]
    public async Task NotifyChange_TokenCancelledWhileWaiting_ThrowsOperationCanceled()
    {
        object handle = await OpenTestDirectoryAsync("Cancel");
        using CancellationTokenSource cancellation = new CancellationTokenSource();
        ValueTask<NTResult<byte[]>> notify = m_fileStore.NotifyChangeAsync(handle, Filter, false, 8192, cancellation.Token);

        await Task.Delay(50);
        cancellation.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => notify.AsTask().WaitAsync(Timeout));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await m_fileStore.CloseFileAsync(handle, CancellationToken.None));
    }

    /// <summary>
    /// Before, a cancel that came before the store started to wait was lost, and the wait went on.
    /// </summary>
    [TestMethod]
    public async Task NotifyChange_TokenAlreadyCancelled_ThrowsOperationCanceled()
    {
        object handle = await OpenTestDirectoryAsync("CancelFirst");
        using CancellationTokenSource cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        ValueTask<NTResult<byte[]>> notify = m_fileStore.NotifyChangeAsync(handle, Filter, false, 8192, cancellation.Token);

        await Assert.ThrowsAsync<OperationCanceledException>(() => notify.AsTask().WaitAsync(Timeout));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await m_fileStore.CloseFileAsync(handle, CancellationToken.None));
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.4 Closing the handle ends the wait with STATUS_NOTIFY_CLEANUP.
    /// </summary>
    [TestMethod]
    public async Task NotifyChange_HandleClosed_ReturnsNotifyCleanup()
    {
        object handle = await OpenTestDirectoryAsync("Close");
        ValueTask<NTResult<byte[]>> notify = m_fileStore.NotifyChangeAsync(handle, Filter, false, 8192, CancellationToken.None);
        await Task.Delay(50);

        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await m_fileStore.CloseFileAsync(handle, CancellationToken.None));

        NTResult<byte[]> result = await notify.AsTask().WaitAsync(Timeout);
        Assert.AreEqual(NTStatus.STATUS_NOTIFY_CLEANUP, result.Status);
    }

    [TestMethod]
    public async Task NotifyChange_FileCreated_ReturnsTheChange()
    {
        object handle = await OpenTestDirectoryAsync("Change");
        ValueTask<NTResult<byte[]>> notify = m_fileStore.NotifyChangeAsync(handle, Filter, false, 8192, CancellationToken.None);
        await Task.Delay(50);

        string fileName = "File" + Guid.NewGuid().ToString("N") + ".txt";
        NTResult<CreatedFile> file = await m_fileStore.CreateFileAsync(Path.Combine("Change", fileName), AccessMask.GENERIC_WRITE | AccessMask.DELETE, FileAttributes.Normal, ShareAccess.Read, CreateDisposition.FILE_CREATE, CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_DELETE_ON_CLOSE, null, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, file.Status);

        NTResult<byte[]> result = await notify.AsTask().WaitAsync(Timeout);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, result.Status);
        string changes = System.Text.Encoding.Unicode.GetString(result.Value);
        Assert.Contains(fileName, changes);
        await m_fileStore.CloseFileAsync(file.Value.Handle, CancellationToken.None);
        await m_fileStore.CloseFileAsync(handle, CancellationToken.None);
    }

    private async Task<object> OpenTestDirectoryAsync(string name)
    {
        NTResult<CreatedFile> directory = await m_fileStore.CreateFileAsync(name, AccessMask.GENERIC_ALL, FileAttributes.Directory, ShareAccess.Read | ShareAccess.Write | ShareAccess.Delete, CreateDisposition.FILE_OPEN_IF, CreateOptions.FILE_DIRECTORY_FILE, null, CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, directory.Status);
        return directory.Value.Handle;
    }
}