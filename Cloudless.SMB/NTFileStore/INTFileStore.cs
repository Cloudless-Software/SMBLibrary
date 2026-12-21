/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB;

public delegate void OnNotifyChangeCompleted(NTStatus status, byte[]? buffer, object context);

/// <summary>
/// A file store (a.k.a. object store) interface to allow access to a file system or a named pipe in an NT-like manner dictated by the SMB protocol.
/// </summary>
/// <remarks>
/// An out value is set when the method returns STATUS_SUCCESS (DeviceIOControl: also STATUS_BUFFER_OVERFLOW).
/// For any other status it is null, and callers must not use it.
/// </remarks>
public interface INTFileStore
{
    NTStatus CreateFile(out object? handle, out FileStatus fileStatus, string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext? securityContext);

    NTStatus CloseFile(object handle);

    /// <summary>
    /// Reads into the start of the buffer.
    /// </summary>
    /// <param name="numberOfBytesRead">The number of bytes read. Fewer than the buffer holds at the end of the file.</param>
    /// <param name="buffer">Receives the data. Its length is the most to read. It may be a pooled buffer, so it must not be kept after the call.</param>
    NTStatus ReadFile(out int numberOfBytesRead, object handle, long offset, Memory<byte> buffer);

    /// <param name="data">The data to write. It may be a pooled buffer, so it must not be kept after the call: copy what is kept.</param>
    NTStatus WriteFile(out int numberOfBytesWritten, object handle, long offset, ReadOnlyMemory<byte> data);

    NTStatus FlushFileBuffers(object handle);

    NTStatus LockFile(object handle, long byteOffset, long length, bool exclusiveLock);

    NTStatus UnlockFile(object handle, long byteOffset, long length);

    /// <summary>
    /// Starts listing a directory, from its first entry. The entries are read as the result is enumerated, so a large
    /// directory is never held in memory whole.
    /// </summary>
    /// <param name="result">The matching entries. Enumerate it while the handle is open, once. Starting another
    /// listing on the same handle ends this one.</param>
    /// <param name="fileName">The name to match. It may contain wildcards.</param>
    /// <returns>STATUS_SUCCESS with the entries, which may be none, or why the listing could not start.</returns>
    /// <exception cref="NTStatusException">Thrown by the enumeration when a later part of the listing cannot be read.</exception>
    NTStatus QueryDirectory(out IEnumerable<QueryDirectoryFileInformation>? result, object handle, string fileName, FileInformationClass informationClass);

    NTStatus GetFileInformation(out FileInformation? result, object handle, FileInformationClass informationClass);

    NTStatus SetFileInformation(object handle, FileInformation information);

    NTStatus GetFileSystemInformation(out FileSystemInformation? result, FileSystemInformationClass informationClass);

    NTStatus SetFileSystemInformation(FileSystemInformation information);

    NTStatus GetSecurityInformation(out SecurityDescriptor? result, object handle, SecurityInformation securityInformation);

    NTStatus SetSecurityInformation(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor);

    /// <summary>
    /// Monitor the contents of a directory (and its subdirectories) by using change notifications.
    /// When something changes within the directory being watched this operation is completed.
    /// </summary>
    /// <returns>
    /// STATUS_PENDING - The directory is being watched, change notification will be provided using callback method.
    /// STATUS_NOT_SUPPORTED - The underlying object store does not support change notifications.
    /// STATUS_INVALID_HANDLE - The handle supplied is invalid.
    /// </returns>
    NTStatus NotifyChange(out object? ioRequest, object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, OnNotifyChangeCompleted onNotifyChangeCompleted, object context);

    NTStatus Cancel(object ioRequest);

    NTStatus DeviceIOControl(object? handle, uint ctlCode, byte[] input, out byte[]? output, int maxOutputLength);
}
