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

    public NTStatus CreateFile(out object? handle, out FileStatus fileStatus, string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext? securityContext)
    {
        handle = null;
        fileStatus = FileStatus.FILE_DOES_NOT_EXIST;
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
        TrySendCommand(request);

        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is CreateResponse)
            {
                CreateResponse createResponse = ((CreateResponse)response);
                handle = createResponse.FileId;
                fileStatus = ToFileStatus(createResponse.CreateAction);
            }
            else if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus CloseFile(object handle)
    {
        CloseRequest request = new CloseRequest();
        request.FileId = (FileID)handle;
        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus ReadFile(out int numberOfBytesRead, object handle, long offset, Memory<byte> buffer)
    {
        numberOfBytesRead = 0;
        ReadRequest request = new ReadRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)buffer.Length / BytesPerCredit);
        request.FileId = (FileID)handle;
        request.Offset = (ulong)offset;
        request.ReadLength = (uint)buffer.Length;
        
        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if (response is ReadResponse readResponse)
            {
                // The response holds its data in a pooled buffer, which goes back to the pool once copied
                try
                {
                    if (response.Header.Status == NTStatus.STATUS_SUCCESS)
                    {
                        if (readResponse.Data.Length > buffer.Length)
                        {
                            // The server sent more than was asked for
                            return NTStatus.STATUS_INVALID_SMB;
                        }
                        readResponse.Data.Span.CopyTo(buffer.Span);
                        numberOfBytesRead = readResponse.Data.Length;
                    }
                }
                finally
                {
                    readResponse.ReturnPooledBuffer();
                }
            }
            else if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus WriteFile(out int numberOfBytesWritten, object handle, long offset, ReadOnlyMemory<byte> data)
    {
        numberOfBytesWritten = 0;
        WriteRequest request = new WriteRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)data.Length / BytesPerCredit);
        request.FileId = (FileID)handle;
        request.Offset = (ulong)offset;
        request.Data = data;

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is WriteResponse)
            {
                numberOfBytesWritten = (int)((WriteResponse)response).Count;
            }
            else if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus FlushFileBuffers(object handle)
    {
        FlushRequest request = new FlushRequest();
        request.FileId = (FileID) handle;

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is FlushResponse)
            {
                return response.Header.Status;
            }
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus LockFile(object handle, long byteOffset, long length, bool exclusiveLock)
    {
        throw new NotImplementedException();
    }

    public NTStatus UnlockFile(object handle, long byteOffset, long length)
    {
        throw new NotImplementedException();
    }

    /// <summary>
    /// Asks the server for the first page of the listing now, and for each further page only when the entries before it
    /// have been read, so only one page is held at a time.
    /// </summary>
    /// <returns>STATUS_SUCCESS with the entries, or the server's reply to the first request, such as STATUS_NO_SUCH_FILE
    /// when nothing matches.</returns>
    /// <exception cref="NTStatusException">Thrown by the enumeration when a later page fails.</exception>
    public NTStatus QueryDirectory(out IEnumerable<QueryDirectoryFileInformation>? result, object handle, string fileName, FileInformationClass informationClass)
    {
        result = null;
        NTStatus status = QueryDirectoryPage(out List<QueryDirectoryFileInformation>? firstPage, (FileID)handle, fileName, informationClass, true);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return status;
        }
        result = ReadDirectory(firstPage!, (FileID)handle, fileName, informationClass);
        return NTStatus.STATUS_SUCCESS;
    }

    private IEnumerable<QueryDirectoryFileInformation> ReadDirectory(List<QueryDirectoryFileInformation> firstPage, FileID handle, string fileName, FileInformationClass informationClass)
    {
        List<QueryDirectoryFileInformation>? page = firstPage;
        while (true)
        {
            foreach (QueryDirectoryFileInformation entry in page!)
            {
                yield return entry;
            }
            NTStatus status = QueryDirectoryPage(out page, handle, fileName, informationClass, false);
            if (status == NTStatus.STATUS_NO_MORE_FILES)
            {
                yield break;
            }
            else if (status != NTStatus.STATUS_SUCCESS)
            {
                throw new NTStatusException(status, "QUERY_DIRECTORY failed");
            }
        }
    }

    /// <param name="reopen">Starts the listing again from the first entry. Otherwise the server continues where the
    /// last page ended.</param>
    private NTStatus QueryDirectoryPage(out List<QueryDirectoryFileInformation>? page, FileID handle, string fileName, FileInformationClass informationClass, bool reopen)
    {
        page = null;
        QueryDirectoryRequest request = new QueryDirectoryRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)m_client.MaxTransactSize / BytesPerCredit);
        request.FileInformationClass = informationClass;
        request.Reopen = reopen;
        request.FileId = handle;
        request.OutputBufferLength = m_client.MaxTransactSize;
        request.FileName = fileName;

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response == null)
        {
            return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
        }
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not QueryDirectoryResponse queryDirectoryResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        page = queryDirectoryResponse.GetFileInformationList(informationClass);
        if (page.Count == 0)
        {
            // A success reply with no entries makes no progress: asking again would never end
            return NTStatus.STATUS_INVALID_SMB;
        }
        return NTStatus.STATUS_SUCCESS;
    }
    public NTStatus GetFileInformation(out FileInformation? result, object handle, FileInformationClass informationClass)
    {
        result = null;
        QueryInfoRequest request = new QueryInfoRequest();
        request.InfoType = InfoType.File;
        request.FileInformationClass = informationClass;
        request.OutputBufferLength = 4096;
        request.FileId = (FileID)handle;

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is QueryInfoResponse)
            {
                result = ((QueryInfoResponse)response).GetFileInformation(informationClass);
            }
            else if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus SetFileInformation(object handle, FileInformation information)
    {
        SetInfoRequest request = new SetInfoRequest();
        request.InfoType = InfoType.File;
        request.FileInformationClass = information.FileInformationClass;
        request.FileId = (FileID)handle;
        request.SetFileInformation(information);

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus GetFileSystemInformation(out FileSystemInformation? result, FileSystemInformationClass informationClass)
    {
        result = null;
        object? fileHandle;
        FileStatus fileStatus;
        NTStatus status = CreateFile(out fileHandle, out fileStatus, String.Empty, (AccessMask)DirectoryAccessMask.FILE_LIST_DIRECTORY | (AccessMask)DirectoryAccessMask.FILE_READ_ATTRIBUTES | AccessMask.SYNCHRONIZE, 0, ShareAccess.Read | ShareAccess.Write | ShareAccess.Delete, CreateDisposition.FILE_OPEN, CreateOptions.FILE_SYNCHRONOUS_IO_NONALERT | CreateOptions.FILE_DIRECTORY_FILE, null);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            return status;
        }

        status = GetFileSystemInformation(out result, fileHandle!, informationClass);
        CloseFile(fileHandle!);
        return status;
    }

    public NTStatus GetFileSystemInformation(out FileSystemInformation? result, object handle, FileSystemInformationClass informationClass)
    {
        result = null;
        QueryInfoRequest request = new QueryInfoRequest();
        request.InfoType = InfoType.FileSystem;
        request.FileSystemInformationClass = informationClass;
        request.OutputBufferLength = 4096;
        request.FileId = (FileID)handle;

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is QueryInfoResponse)
            {
                result = ((QueryInfoResponse)response).GetFileSystemInformation(informationClass);
            }
            else if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus SetFileSystemInformation(FileSystemInformation information)
    {
        throw new NotImplementedException();
    }

    public NTStatus GetSecurityInformation(out SecurityDescriptor? result, object handle, SecurityInformation securityInformation)
    {
        result = null;
        QueryInfoRequest request = new QueryInfoRequest();
        request.InfoType = InfoType.Security;
        request.SecurityInformation = securityInformation;
        request.OutputBufferLength = 4096;
        request.FileId = (FileID)handle;

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is QueryInfoResponse)
            {
                result = ((QueryInfoResponse)response).GetSecurityInformation();
            }
            else if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus SetSecurityInformation(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor)
    {
        SetInfoRequest request = new SetInfoRequest();
        request.InfoType = InfoType.Security;
        request.SecurityInformation = securityInformation;
        request.FileId = (FileID)handle;
        request.SetSecurityInformation(securityDescriptor);

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus NotifyChange(out object? ioRequest, object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, OnNotifyChangeCompleted onNotifyChangeCompleted, object context)
    {
        ChangeNotifyRequest request = new ChangeNotifyRequest();
        request.FileId = (FileID)handle;
        request.WatchTree = watchTree;
        request.CompletionFilter = completionFilter;
        request.OutputBufferLength = (uint)outputBufferSize;
        request.Header.TreeID = m_treeID;

        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, true, out bool connectionTerminated);
        ioRequest = null;
        if (response != null)
        {
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is ChangeNotifyResponse changeNotifyResponse)
            {
                onNotifyChangeCompleted(response.Header.Status, changeNotifyResponse.OutputBuffer, context);
            }
            else if (response.Header.IsAsync && response.Header.Status == NTStatus.STATUS_PENDING)
            {
                ioRequest = response.Header.AsyncID;
                m_client.RegisterNotifyChange(response.Header.AsyncID, onNotifyChangeCompleted, context);
            }
            else
            {
                return NTStatus.STATUS_INVALID_SMB;
            }

            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus Cancel(object ioRequest)
    {
        ulong asyncID = (ulong)ioRequest;

        m_client.RemoveNotifyChangeRegistration(asyncID);

        CancelRequest request = new CancelRequest();
        request.Header.IsAsync = true;
        request.Header.AsyncID = asyncID;
        m_client.TrySendCommand(request);

        return NTStatus.STATUS_CANCELLED;
    }

    public NTStatus DeviceIOControl(object? handle, uint ctlCode, byte[] input, out byte[]? output, int maxOutputLength)
    {
        if (handle == null)
        {
            // The client always sends a FileId. FSCTL_DFS_GET_REFERRALS and FSCTL_PIPE_WAIT use 0xFFFFFFFFFFFFFFFF in both parts.
            throw new ArgumentNullException(nameof(handle));
        }

        output = null;
        IOCtlRequest request = new IOCtlRequest();
        request.Header.CreditCharge = (ushort)Math.Ceiling((double)maxOutputLength / BytesPerCredit);
        request.CtlCode = ctlCode;
        request.IsFSCtl = true;
        request.FileId = (FileID)handle;
        request.Input = input;
        request.MaxOutputResponse = (uint)maxOutputLength;
        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID, out bool connectionTerminated);
        if (response != null)
        {
            if ((response.Header.Status == NTStatus.STATUS_SUCCESS || response.Header.Status == NTStatus.STATUS_BUFFER_OVERFLOW) && response is IOCtlResponse)
            {
                output = ((IOCtlResponse)response).Output;
            }
            else if (response.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return response.Header.Status;
        }

        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus Disconnect()
    {
        TreeDisconnectRequest request = new TreeDisconnectRequest();
        TrySendCommand(request);
        SMB2Command? response = m_client.WaitForCommand(request.MessageID);
        if (response != null)
        {
            return response.Header.Status;
        }

        return NTStatus.STATUS_INVALID_SMB;
    }

    private void TrySendCommand(SMB2Command request)
    {
        request.Header.TreeID = m_treeID;
        if (!m_client.IsConnected)
        {
            throw new InvalidOperationException("The client is no longer connected");
        }
        m_client.TrySendCommand(request, m_encryptShareData);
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
