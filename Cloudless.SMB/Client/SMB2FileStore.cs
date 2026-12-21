/* Copyright (C) 2017-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Client;

public class SMB2FileStore : ISMBFileStore
{
    private const int BytesPerCredit = 65536;

    private SMB2Client m_client;
    private uint m_treeID;
    private bool m_encryptShareData;
    private bool m_isDfsOperation;

    internal uint TreeID => m_treeID;

    public SMB2FileStore(SMB2Client client, uint treeID, bool encryptShareData)
    {
        m_client = client;
        m_treeID = treeID;
        m_encryptShareData = encryptShareData;
    }

    public async ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext? securityContext, CancellationToken cancellationToken)
    {
        CreateRequest request = new CreateRequest();
        if (m_isDfsOperation)
        {
            // [MS-SMB2] 3.2.4.1.4 - The client MUST set SMB2_FLAGS_DFS_OPERATIONS when sending a DFS operation,
            // otherwise the server will not return STATUS_PATH_NOT_COVERED and no DFS referral will be requested.
            request.Header.Flags |= SMB2PacketHeaderFlags.DfsOperations;
        }
        request.Name = path;
        request.DesiredAccess = desiredAccess;
        request.FileAttributes = fileAttributes;
        request.ShareAccess = shareAccess;
        request.CreateDisposition = createDisposition;
        request.CreateOptions = createOptions;
        request.ImpersonationLevel = ImpersonationLevel.Impersonation;

        // When the caller stops waiting (cancelled, or no reply in time), the server may still open the file: the handle
        // it then sends is closed, as nobody else will ever close it
        SMB2Command response = await SendRequestAsync(request, CloseAbandonedHandle, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not CreateResponse createResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        return NTResult<CreatedFile>.Success(new CreatedFile(createResponse.FileId, ToFileStatus(createResponse.CreateAction)));
    }

    private void CloseAbandonedHandle(SMB2Command reply)
    {
        if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply is CreateResponse createResponse)
        {
            _ = CloseAbandonedHandleAsync(createResponse.FileId);
        }
    }

    private async Task CloseAbandonedHandleAsync(FileID fileID)
    {
        try
        {
            await CloseFileAsync(fileID, CancellationToken.None).ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            // The connection is gone, and the handle with it
        }
    }

    public async ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken)
    {
        CloseRequest request = new CloseRequest();
        request.FileId = (FileID)handle;
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        return response.Header.Status;
    }

    public async ValueTask<NTResult<int>> ReadFileAsync(object handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        ReadRequest request = new ReadRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)buffer.Length / BytesPerCredit);
        request.FileId = (FileID)handle;
        request.Offset = (ulong)offset;
        request.ReadLength = (uint)buffer.Length;

        SMB2Command response = await SendRequestAsync(request, ReturnAbandonedReadBuffer, cancellationToken).ConfigureAwait(false);
        if (response is ReadResponse readResponse)
        {
            // The response holds its data in a pooled buffer, which goes back to the pool once copied
            try
            {
                if (response.Header.Status != NTStatus.STATUS_SUCCESS)
                {
                    return response.Header.Status;
                }
                if (readResponse.Data.Length > buffer.Length)
                {
                    // The server sent more than was asked for
                    return NTStatus.STATUS_INVALID_SMB;
                }
                readResponse.Data.Span.CopyTo(buffer.Span);
                return NTResult<int>.Success(readResponse.Data.Length);
            }
            finally
            {
                readResponse.ReturnPooledBuffer();
            }
        }
        if (response.Header.Status == NTStatus.STATUS_SUCCESS)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        return response.Header.Status;
    }

    private static void ReturnAbandonedReadBuffer(SMB2Command reply)
    {
        if (reply is ReadResponse readResponse)
        {
            readResponse.ReturnPooledBuffer();
        }
    }

    public async ValueTask<NTResult<int>> WriteFileAsync(object handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        WriteRequest request = new WriteRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)data.Length / BytesPerCredit);
        request.FileId = (FileID)handle;
        request.Offset = (ulong)offset;
        request.Data = data;

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not WriteResponse writeResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        return NTResult<int>.Success((int)writeResponse.Count);
    }

    public async ValueTask<NTStatus> FlushFileBuffersAsync(object handle, CancellationToken cancellationToken)
    {
        FlushRequest request = new FlushRequest();
        request.FileId = (FileID)handle;

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        // Before, a failure reply from the server was reported as STATUS_IO_TIMEOUT
        if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is not FlushResponse)
        {
            // A success reply of another type
            return NTStatus.STATUS_INVALID_SMB;
        }
        return response.Header.Status;
    }

    /// <summary>
    /// Locks a byte range, or fails at once with STATUS_LOCK_NOT_GRANTED if another lock holds part of it.
    /// </summary>
    public ValueTask<NTStatus> LockFileAsync(object handle, long byteOffset, long length, bool exclusiveLock, CancellationToken cancellationToken)
    {
        LockElement lockElement = new LockElement();
        lockElement.Offset = (ulong)byteOffset;
        lockElement.Length = (ulong)length;
        lockElement.Flags = (exclusiveLock ? LockFlags.ExclusiveLock : LockFlags.SharedLock) | LockFlags.FailImmediately;
        return SendLockRequestAsync(handle, lockElement, cancellationToken);
    }

    public ValueTask<NTStatus> UnlockFileAsync(object handle, long byteOffset, long length, CancellationToken cancellationToken)
    {
        LockElement lockElement = new LockElement();
        lockElement.Offset = (ulong)byteOffset;
        lockElement.Length = (ulong)length;
        lockElement.Flags = LockFlags.Unlock;
        return SendLockRequestAsync(handle, lockElement, cancellationToken);
    }

    private async ValueTask<NTStatus> SendLockRequestAsync(object handle, LockElement lockElement, CancellationToken cancellationToken)
    {
        LockRequest request = new LockRequest();
        request.FileId = (FileID)handle;
        request.Locks.Add(lockElement);
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is not LockResponse)
        {
            // A success reply of another type
            return NTStatus.STATUS_INVALID_SMB;
        }
        return response.Header.Status;
    }

    /// <summary>
    /// Asks the server for the first page of the listing now, and for each further page only when the entries before it
    /// have been read, so only one page is held at a time.
    /// </summary>
    /// <returns>STATUS_SUCCESS with the entries, or the server's reply to the first request, such as STATUS_NO_SUCH_FILE
    /// when nothing matches.</returns>
    /// <exception cref="NTStatusException">Thrown by the enumeration when a later page fails.</exception>
    public async ValueTask<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>> QueryDirectoryAsync(object handle, string fileName, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        NTResult<List<QueryDirectoryFileInformation>> firstPage = await QueryDirectoryPageAsync((FileID)handle, fileName, informationClass, true, cancellationToken).ConfigureAwait(false);
        if (!firstPage.IsSuccess)
        {
            return firstPage.Status;
        }
        return NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>.Success(ReadDirectoryAsync(firstPage.Value!, (FileID)handle, fileName, informationClass, CancellationToken.None));
    }

    private async IAsyncEnumerable<QueryDirectoryFileInformation> ReadDirectoryAsync(List<QueryDirectoryFileInformation> firstPage, FileID handle, string fileName, FileInformationClass informationClass, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        List<QueryDirectoryFileInformation> page = firstPage;
        while (true)
        {
            foreach (QueryDirectoryFileInformation entry in page)
            {
                yield return entry;
            }
            NTResult<List<QueryDirectoryFileInformation>> nextPage = await QueryDirectoryPageAsync(handle, fileName, informationClass, false, cancellationToken).ConfigureAwait(false);
            if (nextPage.Status == NTStatus.STATUS_NO_MORE_FILES)
            {
                yield break;
            }
            else if (!nextPage.IsSuccess)
            {
                throw new NTStatusException(nextPage.Status, "QUERY_DIRECTORY failed");
            }
            page = nextPage.Value!;
        }
    }

    /// <param name="reopen">Starts the listing again from the first entry. Otherwise the server continues where the
    /// last page ended.</param>
    private async ValueTask<NTResult<List<QueryDirectoryFileInformation>>> QueryDirectoryPageAsync(FileID handle, string fileName, FileInformationClass informationClass, bool reopen, CancellationToken cancellationToken)
    {
        QueryDirectoryRequest request = new QueryDirectoryRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)m_client.MaxTransactSize / BytesPerCredit);
        request.FileInformationClass = informationClass;
        request.Reopen = reopen;
        request.FileId = handle;
        request.OutputBufferLength = m_client.MaxTransactSize;
        request.FileName = fileName;

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not QueryDirectoryResponse queryDirectoryResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        List<QueryDirectoryFileInformation> page = queryDirectoryResponse.GetFileInformationList(informationClass);
        if (page.Count == 0)
        {
            // A success reply with no entries makes no progress: asking again would never end
            return NTStatus.STATUS_INVALID_SMB;
        }
        return NTResult<List<QueryDirectoryFileInformation>>.Success(page);
    }

    public async ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        QueryInfoRequest request = new QueryInfoRequest();
        request.InfoType = InfoType.File;
        request.FileInformationClass = informationClass;
        request.OutputBufferLength = 4096;
        request.FileId = (FileID)handle;

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not QueryInfoResponse queryInfoResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        return NTResult<FileInformation>.Success(queryInfoResponse.GetFileInformation(informationClass));
    }

    public async ValueTask<NTStatus> SetFileInformationAsync(object handle, FileInformation information, CancellationToken cancellationToken)
    {
        SetInfoRequest request = new SetInfoRequest();
        request.InfoType = InfoType.File;
        request.FileInformationClass = information.FileInformationClass;
        request.FileId = (FileID)handle;
        request.SetFileInformation(information);

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        return response.Header.Status;
    }

    /// <summary>
    /// Opens the root of the share, queries it, and closes it.
    /// </summary>
    public async ValueTask<NTResult<FileSystemInformation>> GetFileSystemInformationAsync(FileSystemInformationClass informationClass, CancellationToken cancellationToken)
    {
        NTResult<CreatedFile> root = await OpenRootAsync((AccessMask)DirectoryAccessMask.FILE_LIST_DIRECTORY | (AccessMask)DirectoryAccessMask.FILE_READ_ATTRIBUTES, cancellationToken).ConfigureAwait(false);
        if (!root.IsSuccess)
        {
            return root.Status;
        }
        try
        {
            return await GetFileSystemInformationAsync(root.Value.Handle, informationClass, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await CloseFileAsync(root.Value.Handle, CancellationToken.None).ConfigureAwait(false);
        }
    }

    public async ValueTask<NTResult<FileSystemInformation>> GetFileSystemInformationAsync(object handle, FileSystemInformationClass informationClass, CancellationToken cancellationToken)
    {
        QueryInfoRequest request = new QueryInfoRequest();
        request.InfoType = InfoType.FileSystem;
        request.FileSystemInformationClass = informationClass;
        request.OutputBufferLength = 4096;
        request.FileId = (FileID)handle;

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not QueryInfoResponse queryInfoResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        return NTResult<FileSystemInformation>.Success(queryInfoResponse.GetFileSystemInformation(informationClass));
    }

    /// <summary>
    /// Opens the root of the share, sets the information on it, and closes it.
    /// </summary>
    public async ValueTask<NTStatus> SetFileSystemInformationAsync(FileSystemInformation information, CancellationToken cancellationToken)
    {
        // Changing the volume's settings needs write access to it
        NTResult<CreatedFile> root = await OpenRootAsync((AccessMask)DirectoryAccessMask.FILE_READ_ATTRIBUTES | (AccessMask)DirectoryAccessMask.FILE_WRITE_ATTRIBUTES | (AccessMask)DirectoryAccessMask.FILE_ADD_FILE, cancellationToken).ConfigureAwait(false);
        if (!root.IsSuccess)
        {
            return root.Status;
        }
        try
        {
            SetInfoRequest request = new SetInfoRequest();
            request.InfoType = InfoType.FileSystem;
            request.FileSystemInformationClass = information.FileSystemInformationClass;
            request.FileId = (FileID)root.Value.Handle;
            request.SetFileSystemInformation(information);

            SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
            return response.Header.Status;
        }
        finally
        {
            await CloseFileAsync(root.Value.Handle, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private ValueTask<NTResult<CreatedFile>> OpenRootAsync(AccessMask desiredAccess, CancellationToken cancellationToken)
    {
        return CreateFileAsync(String.Empty, desiredAccess | AccessMask.SYNCHRONIZE, 0, ShareAccess.Read | ShareAccess.Write | ShareAccess.Delete, CreateDisposition.FILE_OPEN, CreateOptions.FILE_SYNCHRONOUS_IO_NONALERT | CreateOptions.FILE_DIRECTORY_FILE, null, cancellationToken);
    }

    public async ValueTask<NTResult<SecurityDescriptor>> GetSecurityInformationAsync(object handle, SecurityInformation securityInformation, CancellationToken cancellationToken)
    {
        QueryInfoRequest request = new QueryInfoRequest();
        request.InfoType = InfoType.Security;
        request.SecurityInformation = securityInformation;
        request.OutputBufferLength = 4096;
        request.FileId = (FileID)handle;

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not QueryInfoResponse queryInfoResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        return NTResult<SecurityDescriptor>.Success(queryInfoResponse.GetSecurityInformation());
    }

    public async ValueTask<NTStatus> SetSecurityInformationAsync(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor, CancellationToken cancellationToken)
    {
        SetInfoRequest request = new SetInfoRequest();
        request.InfoType = InfoType.Security;
        request.SecurityInformation = securityInformation;
        request.FileId = (FileID)handle;
        request.SetSecurityInformation(securityDescriptor);

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        return response.Header.Status;
    }

    /// <summary>
    /// Waits for the server's final reply, after its interim (STATUS_PENDING) one. Cancelling the token sends SMB2 CANCEL.
    /// </summary>
    public async ValueTask<NTResult<byte[]>> NotifyChangeAsync(object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, CancellationToken cancellationToken)
    {
        ChangeNotifyRequest request = new ChangeNotifyRequest();
        request.FileId = (FileID)handle;
        request.WatchTree = watchTree;
        request.CompletionFilter = completionFilter;
        request.OutputBufferLength = (uint)outputBufferSize;

        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response is ChangeNotifyResponse changeNotifyResponse)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                return NTResult<byte[]>.Success(changeNotifyResponse.OutputBuffer);
            }
            return response.Header.Status;
        }
        if (response.Header.Status == NTStatus.STATUS_SUCCESS)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        return response.Header.Status;
    }

    /// <param name="handle">The client always sends a FileId. FSCTL_DFS_GET_REFERRALS and FSCTL_PIPE_WAIT use
    /// 0xFFFFFFFFFFFFFFFF in both parts.</param>
    public async ValueTask<NTResult<byte[]>> DeviceIOControlAsync(object? handle, uint ctlCode, byte[] input, int maxOutputLength, CancellationToken cancellationToken)
    {
        if (handle == null)
        {
            throw new ArgumentNullException(nameof(handle));
        }

        IOCtlRequest request = new IOCtlRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)maxOutputLength / BytesPerCredit);
        request.CtlCode = ctlCode;
        request.IsFSCtl = true;
        request.FileId = (FileID)handle;
        request.Input = input;
        request.MaxOutputResponse = (uint)maxOutputLength;
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        NTStatus status = response.Header.Status;
        if (status == NTStatus.STATUS_SUCCESS || status == NTStatus.STATUS_BUFFER_OVERFLOW)
        {
            if (response is not IOCtlResponse ioCtlResponse)
            {
                // A reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return new NTResult<byte[]>(status, ioCtlResponse.Output);
        }
        return status;
    }

    public async ValueTask<NTStatus> DisconnectAsync(CancellationToken cancellationToken)
    {
        TreeDisconnectRequest request = new TreeDisconnectRequest();
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        return response.Header.Status;
    }

    private Task<SMB2Command> SendRequestAsync(SMB2Command request, CancellationToken cancellationToken)
    {
        return SendRequestAsync(request, null, cancellationToken);
    }

    /// <param name="abandonedReplyHandler">Given the reply when it comes after the caller stopped waiting for it</param>
    private Task<SMB2Command> SendRequestAsync(SMB2Command request, Action<SMB2Command>? abandonedReplyHandler, CancellationToken cancellationToken)
    {
        request.Header.TreeID = m_treeID;
        if (!m_client.IsConnected)
        {
            throw new InvalidOperationException("The client is no longer connected");
        }
        return m_client.SendRequestAsync(request, m_encryptShareData, false, abandonedReplyHandler, cancellationToken);
    }
    public uint MaxReadSize
    {
        get
        {
            return m_client.MaxReadSize;
        }
    }

    public uint MaxWriteSize
    {
        get
        {
            return m_client.MaxWriteSize;
        }
    }

    /// <summary>
    /// When set, requests are marked with SMB2_FLAGS_DFS_OPERATIONS.
    /// Set by SMB2DfsFileStore for a DFS namespace root; the name passed to CreateFile is then expected
    /// to already be in the form required by [MS-SMB2] 2.2.13.
    /// </summary>
    internal bool IsDfsOperation
    {
        get
        {
            return m_isDfsOperation;
        }
        set
        {
            m_isDfsOperation = value;
        }
    }

    private static FileStatus ToFileStatus(CreateAction createAction)
    {
        switch (createAction)
        {
            case CreateAction.FILE_SUPERSEDED:
                return FileStatus.FILE_SUPERSEDED;
            case CreateAction.FILE_OPENED:
                return FileStatus.FILE_OPENED;
            case CreateAction.FILE_CREATED:
                return FileStatus.FILE_CREATED;
            case CreateAction.FILE_OVERWRITTEN:
                return FileStatus.FILE_OVERWRITTEN;
            default:
                return FileStatus.FILE_OPENED;
        }
    }
}
