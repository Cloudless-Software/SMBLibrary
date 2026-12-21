/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */

namespace Cloudless.SMB.Tests;

/// <summary>
/// A file store that supports nothing: a test store overrides only what its test uses.
/// </summary>
internal abstract class TestFileStore : INTFileStore
{
    public virtual ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext, CancellationToken cancellationToken) => NotSupported<CreatedFile>();

    public virtual ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken) => Status(NTStatus.STATUS_SUCCESS);

    public virtual ValueTask<NTResult<int>> ReadFileAsync(object handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken) => NotSupported<int>();

    public virtual ValueTask<NTResult<int>> WriteFileAsync(object handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken) => NotSupported<int>();

    public virtual ValueTask<NTStatus> FlushFileBuffersAsync(object handle, CancellationToken cancellationToken) => Status(NTStatus.STATUS_SUCCESS);

    public virtual ValueTask<NTStatus> LockFileAsync(object handle, long byteOffset, long length, bool exclusiveLock, CancellationToken cancellationToken) => Status(NTStatus.STATUS_NOT_SUPPORTED);

    public virtual ValueTask<NTStatus> UnlockFileAsync(object handle, long byteOffset, long length, CancellationToken cancellationToken) => Status(NTStatus.STATUS_NOT_SUPPORTED);

    public virtual ValueTask<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>> QueryDirectoryAsync(object handle, string fileName, FileInformationClass informationClass, CancellationToken cancellationToken) => NotSupported<IAsyncEnumerable<QueryDirectoryFileInformation>>();

    public virtual ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken) => NotSupported<FileInformation>();

    public virtual ValueTask<NTStatus> SetFileInformationAsync(object handle, FileInformation information, CancellationToken cancellationToken) => Status(NTStatus.STATUS_NOT_SUPPORTED);

    public virtual ValueTask<NTResult<FileSystemInformation>> GetFileSystemInformationAsync(FileSystemInformationClass informationClass, CancellationToken cancellationToken) => NotSupported<FileSystemInformation>();

    public virtual ValueTask<NTStatus> SetFileSystemInformationAsync(FileSystemInformation information, CancellationToken cancellationToken) => Status(NTStatus.STATUS_NOT_SUPPORTED);

    public virtual ValueTask<NTResult<SecurityDescriptor>> GetSecurityInformationAsync(object handle, SecurityInformation securityInformation, CancellationToken cancellationToken) => NotSupported<SecurityDescriptor>();

    public virtual ValueTask<NTStatus> SetSecurityInformationAsync(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor, CancellationToken cancellationToken) => Status(NTStatus.STATUS_NOT_SUPPORTED);

    public virtual ValueTask<NTResult<byte[]>> NotifyChangeAsync(object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, CancellationToken cancellationToken) => NotSupported<byte[]>();

    public virtual ValueTask<NTResult<byte[]>> DeviceIOControlAsync(object handle, uint ctlCode, byte[] input, int maxOutputLength, CancellationToken cancellationToken) => NotSupported<byte[]>();

    protected static ValueTask<NTResult<T>> NotSupported<T>()
    {
        return ValueTask.FromResult<NTResult<T>>(NTStatus.STATUS_NOT_SUPPORTED);
    }

    protected static ValueTask<NTStatus> Status(NTStatus status)
    {
        return ValueTask.FromResult(status);
    }

    protected static ValueTask<NTResult<T>> Success<T>(T value)
    {
        return ValueTask.FromResult(NTResult<T>.Success(value));
    }

    /// <summary>
    /// What a folder answers when the server asks for its attributes after opening it
    /// </summary>
    protected static ValueTask<NTResult<FileInformation>> FolderInformation(FileInformationClass informationClass)
    {
        if (informationClass == FileInformationClass.FileNetworkOpenInformation)
        {
            return Success<FileInformation>(new FileNetworkOpenInformation { FileAttributes = FileAttributes.Directory });
        }
        return NotSupported<FileInformation>();
    }
}
