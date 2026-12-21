/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.RPC;
using Cloudless.SMB.Services;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB;

/// <remarks>
/// The pipes are served in memory by the RPC services, so every call completes at once.
/// </remarks>
public class NamedPipeStore : INTFileStore
{
    private List<RemoteService> m_services;

    public NamedPipeStore(List<RemoteService> services)
    {
        m_services = services;
    }

    public ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext? securityContext, CancellationToken cancellationToken)
    {
        // It is possible to have a named pipe that does not use RPC (e.g. MS-WSP),
        // However this is not currently needed by our implementation.
        RemoteService? service = GetService(path);
        if (service != null)
        {
            // All instances of a named pipe share the same pipe name, but each instance has its own buffers and handles,
            // and provides a separate conduit for client/server communication.
            RPCPipeStream stream = new RPCPipeStream(service);
            FileHandle handle = new FileHandle(path, false, stream, false);
            return ValueTask.FromResult(NTResult<CreatedFile>.Success(new CreatedFile(handle, FileStatus.FILE_OPENED)));
        }
        return ValueTask.FromResult<NTResult<CreatedFile>>(NTStatus.STATUS_OBJECT_PATH_NOT_FOUND);
    }

    public ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken)
    {
        FileHandle fileHandle = (FileHandle)handle;
        if (fileHandle.Stream != null)
        {
            fileHandle.Stream.Close();
        }
        return ValueTask.FromResult(NTStatus.STATUS_SUCCESS);
    }

    private RemoteService? GetService(string path)
    {
        if (path.StartsWith(@"\"))
        {
            path = path.Substring(1);
        }

        foreach (RemoteService service in m_services)
        {
            if (String.Equals(path, service.PipeName, StringComparison.OrdinalIgnoreCase))
            {
                return service;
            }
        }
        return null;
    }

    public ValueTask<NTResult<int>> ReadFileAsync(object handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(Read(handle, buffer.Span));
    }

    private static NTResult<int> Read(object handle, Span<byte> buffer)
    {
        Stream stream = ((FileHandle)handle).Stream;
        return NTResult<int>.Success(stream.Read(buffer));
    }

    public ValueTask<NTResult<int>> WriteFileAsync(object handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(Write(handle, data.Span));
    }

    private static NTResult<int> Write(object handle, ReadOnlySpan<byte> data)
    {
        Stream stream = ((FileHandle)handle).Stream;
        stream.Write(data);
        return NTResult<int>.Success(data.Length);
    }

    public ValueTask<NTStatus> FlushFileBuffersAsync(object handle, CancellationToken cancellationToken)
    {
        FileHandle fileHandle = (FileHandle)handle;
        if (fileHandle.Stream != null)
        {
            fileHandle.Stream.Flush();
        }
        return ValueTask.FromResult(NTStatus.STATUS_SUCCESS);
    }

    public ValueTask<NTStatus> LockFileAsync(object handle, long byteOffset, long length, bool exclusiveLock, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTStatus> UnlockFileAsync(object handle, long byteOffset, long length, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTResult<byte[]>> DeviceIOControlAsync(object? handle, uint ctlCode, byte[] input, int maxOutputLength, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(DeviceIOControl(handle, ctlCode, input, maxOutputLength));
    }

    private NTResult<byte[]> DeviceIOControl(object? handle, uint ctlCode, byte[] input, int maxOutputLength)
    {
        if (ctlCode == (uint)IoControlCode.FSCTL_PIPE_WAIT)
        {
            PipeWaitRequest request;
            try
            {
                request = new PipeWaitRequest(input, 0);
            }
            catch
            {
                return NTStatus.STATUS_INVALID_PARAMETER;
            }

            RemoteService? service = GetService(request.Name);
            if (service == null)
            {
                return NTStatus.STATUS_OBJECT_NAME_NOT_FOUND;
            }

            return NTResult<byte[]>.Success([]);
        }
        else if (ctlCode == (uint)IoControlCode.FSCTL_PIPE_TRANSCEIVE)
        {
            if (handle == null)
            {
                return NTStatus.STATUS_INVALID_HANDLE;
            }
            Write(handle, input);
            int messageLength = ((RPCPipeStream)((FileHandle)handle).Stream).MessageLength;
            byte[] buffer = new byte[maxOutputLength];
            int numberOfBytesRead = Read(handle, buffer).Value;
            byte[] output = numberOfBytesRead == buffer.Length ? buffer : buffer.AsSpan(0, numberOfBytesRead).ToArray();

            if (output.Length < messageLength)
            {
                return new NTResult<byte[]>(NTStatus.STATUS_BUFFER_OVERFLOW, output);
            }
            else
            {
                return NTResult<byte[]>.Success(output);
            }
        }

        return NTStatus.STATUS_NOT_SUPPORTED;
    }

    public ValueTask<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>> QueryDirectoryAsync(object handle, string fileName, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>>(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(GetFileInformation(informationClass));
    }

    private static NTResult<FileInformation> GetFileInformation(FileInformationClass informationClass)
    {
        switch (informationClass)
        {
            case FileInformationClass.FileBasicInformation:
                {
                    FileBasicInformation information = new FileBasicInformation();
                    information.FileAttributes = FileAttributes.Temporary;
                    return NTResult<FileInformation>.Success(information);
                }
            case FileInformationClass.FileStandardInformation:
                {
                    FileStandardInformation information = new FileStandardInformation();
                    information.DeletePending = false;
                    return NTResult<FileInformation>.Success(information);
                }
            case FileInformationClass.FileNetworkOpenInformation:
                {
                    FileNetworkOpenInformation information = new FileNetworkOpenInformation();
                    information.FileAttributes = FileAttributes.Temporary;
                    return NTResult<FileInformation>.Success(information);
                }
            default:
                return NTStatus.STATUS_INVALID_INFO_CLASS;
        }
    }

    public ValueTask<NTStatus> SetFileInformationAsync(object handle, FileInformation information, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTResult<FileSystemInformation>> GetFileSystemInformationAsync(FileSystemInformationClass informationClass, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult<NTResult<FileSystemInformation>>(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTStatus> SetFileSystemInformationAsync(FileSystemInformation information, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTResult<SecurityDescriptor>> GetSecurityInformationAsync(object handle, SecurityInformation securityInformation, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult<NTResult<SecurityDescriptor>>(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTStatus> SetSecurityInformationAsync(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(NTStatus.STATUS_NOT_SUPPORTED);
    }

    public ValueTask<NTResult<byte[]>> NotifyChangeAsync(object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, CancellationToken cancellationToken)
    {
        return ValueTask.FromResult<NTResult<byte[]>>(NTStatus.STATUS_NOT_SUPPORTED);
    }
}
