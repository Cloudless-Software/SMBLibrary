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

/// <summary>
/// A file store (a.k.a. object store) interface to allow access to a file system or a named pipe in an NT-like manner dictated by the SMB protocol.
/// </summary>
/// <remarks>
/// <para>Every call is asynchronous: a store that waits for a disk, a network or another process returns its thread
/// while it waits. A store whose work is already done returns a completed ValueTask, which costs no allocation.</para>
/// <para>A result's value is set when its status is STATUS_SUCCESS (see <see cref="NTResult{T}"/>).</para>
/// <para>When the token is cancelled, a call that has not finished throws OperationCanceledException. The server
/// cancels a call when the client sends SMB2 CANCEL for its request, or the connection closes.</para>
/// </remarks>
public interface INTFileStore
{
    ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext? securityContext, CancellationToken cancellationToken);

    /// <remarks>
    /// [MS-FSA] 2.1.5.4 A change notification still waiting on the handle ends with STATUS_NOTIFY_CLEANUP.
    /// </remarks>
    ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken);

    /// <summary>
    /// Reads into the start of the buffer.
    /// </summary>
    /// <param name="buffer">Receives the data. Its length is the most to read. It may be a pooled buffer, so it must not be kept after the call.</param>
    /// <returns>The number of bytes read. Fewer than the buffer holds at the end of the file.</returns>
    ValueTask<NTResult<int>> ReadFileAsync(object handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken);

    /// <param name="data">The data to write. It may be a pooled buffer, so it must not be kept after the call: copy what is kept.</param>
    /// <returns>The number of bytes written.</returns>
    ValueTask<NTResult<int>> WriteFileAsync(object handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken);

    ValueTask<NTStatus> FlushFileBuffersAsync(object handle, CancellationToken cancellationToken);

    /// <summary>
    /// Locks a byte range, or fails at once if another lock holds part of it.
    /// </summary>
    ValueTask<NTStatus> LockFileAsync(object handle, long byteOffset, long length, bool exclusiveLock, CancellationToken cancellationToken);

    ValueTask<NTStatus> UnlockFileAsync(object handle, long byteOffset, long length, CancellationToken cancellationToken);

    /// <summary>
    /// Starts listing a directory, from its first entry. The entries are read as the result is enumerated, so a large
    /// directory is never held in memory whole.
    /// </summary>
    /// <param name="fileName">The name to match. It may contain wildcards.</param>
    /// <returns>STATUS_SUCCESS with the matching entries, which may be none, or why the listing could not start.
    /// Enumerate the entries while the handle is open, once. Starting another listing on the same handle ends this one.
    /// The token given to the enumeration cancels it.</returns>
    /// <exception cref="NTStatusException">Thrown by the enumeration when a later part of the listing cannot be read.</exception>
    ValueTask<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>> QueryDirectoryAsync(object handle, string fileName, FileInformationClass informationClass, CancellationToken cancellationToken);

    ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken);

    ValueTask<NTStatus> SetFileInformationAsync(object handle, FileInformation information, CancellationToken cancellationToken);

    ValueTask<NTResult<FileSystemInformation>> GetFileSystemInformationAsync(FileSystemInformationClass informationClass, CancellationToken cancellationToken);

    ValueTask<NTStatus> SetFileSystemInformationAsync(FileSystemInformation information, CancellationToken cancellationToken);

    ValueTask<NTResult<SecurityDescriptor>> GetSecurityInformationAsync(object handle, SecurityInformation securityInformation, CancellationToken cancellationToken);

    ValueTask<NTStatus> SetSecurityInformationAsync(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor, CancellationToken cancellationToken);

    /// <summary>
    /// Waits until something in the directory (and, with <paramref name="watchTree"/>, its subdirectories) changes.
    /// It may wait for as long as the handle is open.
    /// </summary>
    /// <returns>
    /// STATUS_SUCCESS with the changes, as FILE_NOTIFY_INFORMATION entries that fit in <paramref name="outputBufferSize"/>.
    /// STATUS_NOTIFY_ENUM_DIR - Something changed, but the changes are not listed: the directory must be read again.
    /// STATUS_NOTIFY_CLEANUP - The handle was closed.
    /// STATUS_NOT_SUPPORTED - The store does not report changes. It returns at once.
    /// STATUS_INVALID_HANDLE / STATUS_INVALID_PARAMETER - The handle is not an open directory.
    /// </returns>
    ValueTask<NTResult<byte[]>> NotifyChangeAsync(object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, CancellationToken cancellationToken);

    /// <param name="handle">Null for a control code that names no file, such as FSCTL_PIPE_WAIT.</param>
    /// <returns>The output. It is also set for STATUS_BUFFER_OVERFLOW, when the output did not fit in
    /// <paramref name="maxOutputLength"/>: what fitted is returned.</returns>
    ValueTask<NTResult<byte[]>> DeviceIOControlAsync(object? handle, uint ctlCode, byte[] input, int maxOutputLength, CancellationToken cancellationToken);
}
