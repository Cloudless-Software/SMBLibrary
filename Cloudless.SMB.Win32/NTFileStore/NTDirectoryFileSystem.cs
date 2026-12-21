/* Copyright (C) 2017-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.ComponentModel;
using System.Runtime.InteropServices;
using Cloudless.SMB.Utilities;
using Microsoft.Win32.SafeHandles;

namespace Cloudless.SMB.Win32;

[StructLayout(LayoutKind.Sequential)]
public struct UNICODE_STRING : IDisposable
{
    public ushort Length;
    public ushort MaximumLength;
    private IntPtr Buffer;

    public UNICODE_STRING(string value)
    {
        Length = (ushort)(value.Length * 2);
        MaximumLength = (ushort)(value.Length + 2);
        Buffer = Marshal.StringToHGlobalUni(value);
    }

    public void Dispose()
    {
        Marshal.FreeHGlobal(Buffer);
        Buffer = IntPtr.Zero;
    }

    public override string ToString()
    {
        return Marshal.PtrToStringUni(Buffer);
    }
}

[StructLayoutAttribute(LayoutKind.Sequential)]
public struct OBJECT_ATTRIBUTES
{
    public int Length;
    public IntPtr RootDirectory;
    public IntPtr ObjectName;
    public uint Attributes;
    public IntPtr SecurityDescriptor;
    public IntPtr SecurityQualityOfService;
}

[StructLayoutAttribute(LayoutKind.Sequential)]
public struct IO_STATUS_BLOCK
{
    public UInt32 Status;
    public IntPtr Information;
}

/// <summary>
/// A change notification waiting on its own thread
/// </summary>
internal class PendingRequest
{
    private readonly object m_lock = new object();
    private IntPtr m_threadHandle;
    private volatile bool m_cleanup;

    /// <param name="threadHandle">The waiting thread, opened with THREAD_ALERT. Closed by <see cref="Complete"/>.</param>
    public PendingRequest(IntPtr fileHandle, IntPtr threadHandle)
    {
        FileHandle = fileHandle;
        m_threadHandle = threadHandle;
    }

    public IntPtr FileHandle { get; }

    /// <summary>
    /// Set when the handle is closing: the request ends with STATUS_NOTIFY_CLEANUP.
    /// </summary>
    public bool Cleanup
    {
        get
        {
            return m_cleanup;
        }
    }

    /// <summary>
    /// Stops the wait. The handle is opened with FILE_SYNCHRONOUS_IO_ALERT, so the thread waits alertably: an alert
    /// ends the wait with STATUS_ALERTED, and one sent before the wait starts ends it as soon as it does.
    /// </summary>
    public void Alert(bool cleanup)
    {
        lock (m_lock)
        {
            if (cleanup)
            {
                m_cleanup = true;
            }
            if (m_threadHandle != IntPtr.Zero)
            {
                NTDirectoryFileSystem.AlertThread(m_threadHandle);
            }
        }
    }

    /// <summary>
    /// The wait has ended: the thread is not alerted after this.
    /// </summary>
    public void Complete()
    {
        lock (m_lock)
        {
            ThreadingHelper.CloseHandle(m_threadHandle);
            m_threadHandle = IntPtr.Zero;
        }
    }
}
public class NTDirectoryFileSystem : INTFileStore
{
    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtCreateFile(out IntPtr handle, uint desiredAccess, ref OBJECT_ATTRIBUTES objectAttributes, out IO_STATUS_BLOCK ioStatusBlock, ref long allocationSize, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, IntPtr eaBuffer, uint eaLength);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtClose(IntPtr handle);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtReadFile(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext, out IO_STATUS_BLOCK ioStatusBlock, ref byte buffer, uint length, ref long byteOffset, IntPtr key);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtWriteFile(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext, out IO_STATUS_BLOCK ioStatusBlock, in byte buffer, uint length, ref long byteOffset, IntPtr key);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtFlushBuffersFile(IntPtr handle, out IO_STATUS_BLOCK ioStatusBlock);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtLockFile(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext, out IO_STATUS_BLOCK ioStatusBlock, ref long byteOffset, ref long length, uint key, bool failImmediately, bool exclusiveLock);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtUnlockFile(IntPtr handle, out IO_STATUS_BLOCK ioStatusBlock, ref long byteOffset, ref long length, uint key);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtQueryDirectoryFile(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext, out IO_STATUS_BLOCK ioStatusBlock, byte[] fileInformation, uint length, uint fileInformationClass, bool returnSingleEntry, ref UNICODE_STRING fileName, bool restartScan);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtQueryInformationFile(IntPtr handle, out IO_STATUS_BLOCK ioStatusBlock, byte[] fileInformation, uint length, uint fileInformationClass);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtSetInformationFile(IntPtr handle, out IO_STATUS_BLOCK ioStatusBlock, byte[] fileInformation, uint length, uint fileInformationClass);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtQueryVolumeInformationFile(IntPtr handle, out IO_STATUS_BLOCK ioStatusBlock, byte[] fsInformation, uint length, uint fsInformationClass);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtSetVolumeInformationFile(IntPtr handle, out IO_STATUS_BLOCK ioStatusBlock, byte[] fsInformation, uint length, uint fsInformationClass);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtQuerySecurityObject(IntPtr handle, SecurityInformation securityInformation, byte[] securityDescriptor, uint length, out uint lengthNeeded);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtSetSecurityObject(IntPtr handle, SecurityInformation securityInformation, byte[] securityDescriptor);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtNotifyChangeDirectoryFile(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext, out IO_STATUS_BLOCK ioStatusBlock, byte[] buffer, uint bufferSize, NotifyChangeFilter completionFilter, bool watchTree);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtFsControlFile(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext, out IO_STATUS_BLOCK ioStatusBlock, uint ioControlCode, byte[] inputBuffer, uint inputBufferLength, byte[] outputBuffer, uint outputBufferLength);

    [DllImport("ntdll.dll", ExactSpelling = true, SetLastError = false)]
    private static extern NTStatus NtAlertThread(IntPtr threadHandle);

    private static readonly int QueryDirectoryBufferSize = 4096;
    private static readonly int FileInformationBufferSize = 8192;
    private static readonly int FileSystemInformationBufferSize = 4096;

    private DirectoryInfo m_directory;
    private PendingRequestCollection m_pendingRequests = new PendingRequestCollection();

    public NTDirectoryFileSystem(string path) : this(new DirectoryInfo(path))
    {
    }

    public NTDirectoryFileSystem(DirectoryInfo directory)
    {
        m_directory = directory;
    }

    private OBJECT_ATTRIBUTES InitializeObjectAttributes(UNICODE_STRING objectName)
    {
        OBJECT_ATTRIBUTES objectAttributes = new OBJECT_ATTRIBUTES();
        objectAttributes.RootDirectory = IntPtr.Zero;
        objectAttributes.ObjectName = Marshal.AllocHGlobal(Marshal.SizeOf(objectName));
        Marshal.StructureToPtr(objectName, objectAttributes.ObjectName, false);
        objectAttributes.SecurityDescriptor = IntPtr.Zero;
        objectAttributes.SecurityQualityOfService = IntPtr.Zero;

        objectAttributes.Length = Marshal.SizeOf(objectAttributes);
        return objectAttributes;
    }

    private NTStatus CreateFile(out IntPtr handle, out FileStatus fileStatus, string nativePath, AccessMask desiredAccess, long allocationSize, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions)
    {
        UNICODE_STRING objectName = new UNICODE_STRING(nativePath);
        OBJECT_ATTRIBUTES objectAttributes = InitializeObjectAttributes(objectName);
        IO_STATUS_BLOCK ioStatusBlock;
        NTStatus status = NtCreateFile(out handle, (uint)desiredAccess, ref objectAttributes, out ioStatusBlock, ref allocationSize, fileAttributes, shareAccess, createDisposition, createOptions, IntPtr.Zero, 0);
        fileStatus = (FileStatus)ioStatusBlock.Information;
        return status;
    }

    private string ToNativePath(string path)
    {
        if (!path.StartsWith(@"\"))
        {
            path = @"\" + path;
        }
        return @"\??\" + m_directory.FullName + path;
    }

    public ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken)
    {
        IntPtr fileHandle;
        FileStatus fileStatus;
        string nativePath = ToNativePath(path);
        // NtQueryDirectoryFile will return STATUS_PENDING if the directory handle was not opened with SYNCHRONIZE and FILE_SYNCHRONOUS_IO_ALERT or FILE_SYNCHRONOUS_IO_NONALERT.
        // NotifyChangeAsync needs FILE_SYNCHRONOUS_IO_ALERT, so that its wait can be stopped (see PendingRequest.Alert).
        // Note: Sometimes a directory will be opened without specifying FILE_DIRECTORY_FILE.
        desiredAccess |= AccessMask.SYNCHRONIZE;
        createOptions &= ~CreateOptions.FILE_SYNCHRONOUS_IO_NONALERT;
        createOptions |= CreateOptions.FILE_SYNCHRONOUS_IO_ALERT;

        if ((createOptions & CreateOptions.FILE_NO_INTERMEDIATE_BUFFERING) > 0 &&
            ((FileAccessMask)desiredAccess & FileAccessMask.FILE_APPEND_DATA) > 0)
        {
            // FILE_NO_INTERMEDIATE_BUFFERING is incompatible with FILE_APPEND_DATA
            // [MS-SMB2] 3.3.5.9 suggests setting FILE_APPEND_DATA to zero in this case.
            desiredAccess = (AccessMask)((uint)desiredAccess & (uint)~FileAccessMask.FILE_APPEND_DATA);
        }

        NTStatus status = CreateFile(out fileHandle, out fileStatus, nativePath, desiredAccess, 0, fileAttributes, shareAccess, createDisposition, createOptions);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return ValueTask.FromResult<NTResult<CreatedFile>>(status);
        }
        return ValueTask.FromResult(NTResult<CreatedFile>.Success(new CreatedFile(fileHandle, fileStatus)));
    }

    public ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(CloseFile((IntPtr)handle));
    }

    private NTStatus CloseFile(IntPtr handle)
    {
        // [MS-FSA] 2.1.5.4 The close operation has to complete any pending ChangeNotify request with STATUS_NOTIFY_CLEANUP.
        // The handle is synchronous, so a ChangeNotify request still waiting on it must be stopped first, or NtClose would
        // wait for it.
        List<PendingRequest> pendingRequests = m_pendingRequests.GetRequestsByHandle(handle);
        foreach (PendingRequest request in pendingRequests)
        {
            request.Alert(true);
        }
        return NtClose(handle);
    }

    public ValueTask<NTResult<int>> ReadFileAsync(object handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        Span<byte> span = buffer.Span;
        // The buffer is pinned for the call, and NtReadFile reads into it directly
        NTStatus status = NtReadFile((IntPtr)handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ioStatusBlock, ref MemoryMarshal.GetReference(span), (uint)span.Length, ref offset, IntPtr.Zero);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return ValueTask.FromResult<NTResult<int>>(status);
        }
        return ValueTask.FromResult(NTResult<int>.Success((int)ioStatusBlock.Information));
    }

    public ValueTask<NTResult<int>> WriteFileAsync(object handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        ReadOnlySpan<byte> span = data.Span;
        NTStatus status = NtWriteFile((IntPtr)handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ioStatusBlock, in MemoryMarshal.GetReference(span), (uint)span.Length, ref offset, IntPtr.Zero);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return ValueTask.FromResult<NTResult<int>>(status);
        }
        return ValueTask.FromResult(NTResult<int>.Success((int)ioStatusBlock.Information));
    }

    public ValueTask<NTStatus> FlushFileBuffersAsync(object handle, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        return ValueTask.FromResult(NtFlushBuffersFile((IntPtr)handle, out ioStatusBlock));
    }

    public ValueTask<NTStatus> LockFileAsync(object handle, long byteOffset, long length, bool exclusiveLock, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        return ValueTask.FromResult(NtLockFile((IntPtr)handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ioStatusBlock, ref byteOffset, ref length, 0, true, exclusiveLock));
    }

    public ValueTask<NTStatus> UnlockFileAsync(object handle, long byteOffset, long length, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        return ValueTask.FromResult(NtUnlockFile((IntPtr)handle, out ioStatusBlock, ref byteOffset, ref length, 0));
    }

    public ValueTask<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>> QueryDirectoryAsync(object handle, string fileName, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[QueryDirectoryBufferSize];
        // The first page is read now, so that a listing that cannot start returns its status
        NTStatus status = QueryDirectoryPage(out List<QueryDirectoryFileInformation> firstPage, (IntPtr)handle, buffer, fileName, informationClass, true);
        if (status == NTStatus.STATUS_NO_MORE_FILES)
        {
            firstPage = new List<QueryDirectoryFileInformation>();
        }
        else if (status != NTStatus.STATUS_SUCCESS)
        {
            return ValueTask.FromResult<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>>(status);
        }
        // Each further page is read on the thread that enumerates, which waits for the disk
        IAsyncEnumerable<QueryDirectoryFileInformation> entries = ReadDirectory(firstPage, status == NTStatus.STATUS_NO_MORE_FILES, (IntPtr)handle, buffer, fileName, informationClass).ToAsyncEnumerable();
        return ValueTask.FromResult(NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>.Success(entries));
    }

    private static IEnumerable<QueryDirectoryFileInformation> ReadDirectory(List<QueryDirectoryFileInformation> firstPage, bool isAtEnd, IntPtr handle, byte[] buffer, string fileName, FileInformationClass informationClass)
    {
        List<QueryDirectoryFileInformation> page = firstPage;
        while (true)
        {
            foreach (QueryDirectoryFileInformation entry in page)
            {
                yield return entry;
            }
            if (isAtEnd)
            {
                yield break;
            }
            NTStatus status = QueryDirectoryPage(out page, handle, buffer, fileName, informationClass, false);
            if (status == NTStatus.STATUS_NO_MORE_FILES)
            {
                yield break;
            }
            else if (status != NTStatus.STATUS_SUCCESS)
            {
                throw new NTStatusException(status, "NtQueryDirectoryFile failed");
            }
        }
    }

    /// <param name="restartScan">The directory handle keeps the place in the listing; this starts it again from the first entry.</param>
    private static NTStatus QueryDirectoryPage(out List<QueryDirectoryFileInformation> page, IntPtr handle, byte[] buffer, string fileName, FileInformationClass informationClass, bool restartScan)
    {
        page = null;
        IO_STATUS_BLOCK ioStatusBlock;
        UNICODE_STRING fileNameStructure = new UNICODE_STRING(fileName);
        try
        {
            NTStatus status = NtQueryDirectoryFile(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ioStatusBlock, buffer, (uint)buffer.Length, (byte)informationClass, false, ref fileNameStructure, restartScan);
            if (status == NTStatus.STATUS_SUCCESS)
            {
                page = QueryDirectoryFileInformation.ReadFileInformationList(buffer, 0, informationClass);
            }
            return status;
        }
        finally
        {
            fileNameStructure.Dispose();
        }
    }

    public ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        byte[] buffer = new byte[FileInformationBufferSize];
        NTStatus status = NtQueryInformationFile((IntPtr)handle, out ioStatusBlock, buffer, (uint)buffer.Length, (uint)informationClass);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return ValueTask.FromResult<NTResult<FileInformation>>(status);
        }
        int numberOfBytesWritten = (int)ioStatusBlock.Information;
        buffer = ByteReader.ReadBytes(buffer, 0, numberOfBytesWritten);
        return ValueTask.FromResult(NTResult<FileInformation>.Success(FileInformation.GetFileInformation(buffer, 0, informationClass)));
    }

    public ValueTask<NTStatus> SetFileInformationAsync(object handle, FileInformation information, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        if (information is FileRenameInformationType2)
        {
            FileRenameInformationType2 fileRenameInformationRemote = (FileRenameInformationType2)information;
            if (ProcessHelper.Is64BitProcess)
            {
                // We should not modify the FileRenameInformationType2 instance we received - the caller may use it later.
                FileRenameInformationType2 fileRenameInformationLocal = new FileRenameInformationType2();
                fileRenameInformationLocal.ReplaceIfExists = fileRenameInformationRemote.ReplaceIfExists;
                fileRenameInformationLocal.FileName = ToNativePath(fileRenameInformationRemote.FileName);
                information = fileRenameInformationLocal;
            }
            else
            {
                // Note: WOW64 process should use FILE_RENAME_INFORMATION_TYPE_1.
                // Note: Server 2003 x64 has issues with using FILE_RENAME_INFORMATION under WOW64.
                FileRenameInformationType1 fileRenameInformationLocal = new FileRenameInformationType1();
                fileRenameInformationLocal.ReplaceIfExists = fileRenameInformationRemote.ReplaceIfExists;
                fileRenameInformationLocal.FileName = ToNativePath(fileRenameInformationRemote.FileName);
                information = fileRenameInformationLocal;
            }
        }
        else if (information is FileLinkInformationType2)
        {
            FileLinkInformationType2 fileLinkInformationRemote = (FileLinkInformationType2)information;
            if (ProcessHelper.Is64BitProcess)
            {
                FileRenameInformationType2 fileLinkInformationLocal = new FileRenameInformationType2();
                fileLinkInformationLocal.ReplaceIfExists = fileLinkInformationRemote.ReplaceIfExists;
                fileLinkInformationLocal.FileName = ToNativePath(fileLinkInformationRemote.FileName);
                information = fileLinkInformationRemote;
            }
            else
            {
                FileLinkInformationType1 fileLinkInformationLocal = new FileLinkInformationType1();
                fileLinkInformationLocal.ReplaceIfExists = fileLinkInformationRemote.ReplaceIfExists;
                fileLinkInformationLocal.FileName = ToNativePath(fileLinkInformationRemote.FileName);
                information = fileLinkInformationRemote;
            }
        }
        byte[] buffer = information.GetBytes();
        return ValueTask.FromResult(NtSetInformationFile((IntPtr)handle, out ioStatusBlock, buffer, (uint)buffer.Length, (uint)information.FileInformationClass));
    }

    public ValueTask<NTResult<FileSystemInformation>> GetFileSystemInformationAsync(FileSystemInformationClass informationClass, CancellationToken cancellationToken)
    {
        IO_STATUS_BLOCK ioStatusBlock;
        byte[] buffer = new byte[FileSystemInformationBufferSize];
        IntPtr volumeHandle;
        FileStatus fileStatus;
        string nativePath = @"\??\" + m_directory.FullName.Substring(0, 3);
        NTStatus status = CreateFile(out volumeHandle, out fileStatus, nativePath, AccessMask.GENERIC_READ, 0, (FileAttributes)0, ShareAccess.Read, CreateDisposition.FILE_OPEN, (CreateOptions)0);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return ValueTask.FromResult<NTResult<FileSystemInformation>>(status);
        }
        status = NtQueryVolumeInformationFile(volumeHandle, out ioStatusBlock, buffer, (uint)buffer.Length, (uint)informationClass);
        CloseFile(volumeHandle);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return ValueTask.FromResult<NTResult<FileSystemInformation>>(status);
        }
        int numberOfBytesWritten = (int)ioStatusBlock.Information;
        buffer = ByteReader.ReadBytes(buffer, 0, numberOfBytesWritten);
        return ValueTask.FromResult(NTResult<FileSystemInformation>.Success(FileSystemInformation.GetFileSystemInformation(buffer, 0, informationClass)));
    }

    public ValueTask<NTStatus> SetFileSystemInformationAsync(FileSystemInformation information, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTResult<SecurityDescriptor>> GetSecurityInformationAsync(object handle, SecurityInformation securityInformation, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult<NTResult<SecurityDescriptor>>(NTStatus.STATUS_INVALID_DEVICE_REQUEST);
    }

    public ValueTask<NTStatus> SetSecurityInformationAsync(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor, CancellationToken cancellationToken)
    {
        // [MS-FSA] If the object store does not implement security, the operation MUST be failed with STATUS_INVALID_DEVICE_REQUEST.
        return ValueTask.FromResult(NTStatus.STATUS_INVALID_DEVICE_REQUEST);
    }

    /// <remarks>
    /// The handle is synchronous, so the wait holds a thread of its own until a change, the token or a close ends it.
    /// </remarks>
    public ValueTask<NTResult<byte[]>> NotifyChangeAsync(object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, CancellationToken cancellationToken)
    {
        IntPtr fileHandle = (IntPtr)handle;
        TaskCompletionSource<NTResult<byte[]>> completion = new TaskCompletionSource<NTResult<byte[]>>(TaskCreationOptions.RunContinuationsAsynchronously);
        Thread thread = new Thread(() => WaitForChange(fileHandle, completionFilter, watchTree, outputBufferSize, completion, cancellationToken));
        thread.IsBackground = true;
        thread.Name = "NotifyChange";
        thread.Start();
        return new ValueTask<NTResult<byte[]>>(completion.Task);
    }

    private void WaitForChange(IntPtr fileHandle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, TaskCompletionSource<NTResult<byte[]>> completion, CancellationToken cancellationToken)
    {
        try
        {
            const uint THREAD_ALERT = 0x00000004;
            // A handle to this thread, rather than its ID: an ID can be reused once the thread ends
            IntPtr threadHandle = ThreadingHelper.OpenThread(THREAD_ALERT, false, ThreadingHelper.GetCurrentThreadId());
            if (threadHandle == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenThread failed");
            }
            PendingRequest request = new PendingRequest(fileHandle, threadHandle);
            NTStatus status;
            IO_STATUS_BLOCK ioStatusBlock;
            byte[] buffer = new byte[outputBufferSize];
            m_pendingRequests.Add(request);
            try
            {
                // Registered on this thread, so a token already cancelled alerts it before the wait starts, which then
                // ends at once
                using (cancellationToken.Register(() => request.Alert(false)))
                {
                    status = NtNotifyChangeDirectoryFile(fileHandle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ioStatusBlock, buffer, (uint)buffer.Length, completionFilter, watchTree);
                }
            }
            finally
            {
                m_pendingRequests.Remove(request);
                request.Complete();
            }

            const NTStatus STATUS_ALERTED = (NTStatus)0x00000101;
            const NTStatus STATUS_OBJECT_TYPE_MISMATCH = (NTStatus)0xC0000024;
            if (status == NTStatus.STATUS_SUCCESS)
            {
                int length = (int)ioStatusBlock.Information;
                completion.SetResult(NTResult<byte[]>.Success(ByteReader.ReadBytes(buffer, 0, length)));
            }
            else if (status == STATUS_ALERTED || status == NTStatus.STATUS_CANCELLED)
            {
                if (request.Cleanup)
                {
                    // [MS-FSA] 2.1.5.4 The handle is closing
                    completion.SetResult(NTStatus.STATUS_NOTIFY_CLEANUP);
                }
                else
                {
                    completion.SetCanceled(cancellationToken);
                }
            }
            else if (status == STATUS_OBJECT_TYPE_MISMATCH)
            {
                completion.SetResult(NTStatus.STATUS_INVALID_HANDLE);
            }
            else
            {
                completion.SetResult(status);
            }
        }
        catch (Exception ex)
        {
            // This runs on its own thread, where an exception would end the whole process
            completion.TrySetException(ex);
        }
    }

    internal static void AlertThread(IntPtr threadHandle)
    {
        NTStatus status = NtAlertThread(threadHandle);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            throw new NTStatusException(status, "NtAlertThread failed");
        }
    }

    public ValueTask<NTResult<byte[]>> DeviceIOControlAsync(object handle, uint ctlCode, byte[] input, int maxOutputLength, CancellationToken cancellationToken)
    {
        switch ((IoControlCode)ctlCode)
        {
            case IoControlCode.FSCTL_IS_PATHNAME_VALID:
            case IoControlCode.FSCTL_GET_COMPRESSION:
            case IoControlCode.FSCTL_GET_RETRIEVAL_POINTERS:
            case IoControlCode.FSCTL_SET_OBJECT_ID:
            case IoControlCode.FSCTL_GET_OBJECT_ID:
            case IoControlCode.FSCTL_DELETE_OBJECT_ID:
            case IoControlCode.FSCTL_SET_OBJECT_ID_EXTENDED:
            case IoControlCode.FSCTL_CREATE_OR_GET_OBJECT_ID:
            case IoControlCode.FSCTL_SET_SPARSE:
            case IoControlCode.FSCTL_READ_FILE_USN_DATA:
            case IoControlCode.FSCTL_SET_DEFECT_MANAGEMENT:
            case IoControlCode.FSCTL_SET_COMPRESSION:
            case IoControlCode.FSCTL_QUERY_SPARING_INFO:
            case IoControlCode.FSCTL_QUERY_ON_DISK_VOLUME_INFO:
            case IoControlCode.FSCTL_SET_ZERO_ON_DEALLOCATION:
            case IoControlCode.FSCTL_QUERY_FILE_REGIONS:
            case IoControlCode.FSCTL_QUERY_ALLOCATED_RANGES:
            case IoControlCode.FSCTL_SET_ZERO_DATA:
                {
                    IO_STATUS_BLOCK ioStatusBlock;
                    byte[] output = new byte[maxOutputLength];
                    NTStatus status = NtFsControlFile((IntPtr)handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ioStatusBlock, ctlCode, input, (uint)input.Length, output, (uint)maxOutputLength);
                    if (status != NTStatus.STATUS_SUCCESS)
                    {
                        return ValueTask.FromResult<NTResult<byte[]>>(status);
                    }
                    int numberOfBytesWritten = (int)ioStatusBlock.Information;
                    return ValueTask.FromResult(NTResult<byte[]>.Success(ByteReader.ReadBytes(output, 0, numberOfBytesWritten)));
                }
            default:
                {
                    return ValueTask.FromResult<NTResult<byte[]>>(NTStatus.STATUS_NOT_SUPPORTED);
                }
        }
    }
}