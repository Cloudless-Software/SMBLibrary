/* Copyright (C) 2014-2024 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB1;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Client;

public class SMB1FileStore : ISMBFileStore
{
    private SMB1Client m_client;
    private ushort m_treeID;

    internal ushort TreeID => m_treeID;

    public SMB1FileStore(SMB1Client client, ushort treeID)
    {
        m_client = client;
        m_treeID = treeID;
    }

    public NTStatus CreateFile(out object? handle, out FileStatus fileStatus, string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext? securityContext)
    {
        handle = null;
        fileStatus = FileStatus.FILE_DOES_NOT_EXIST;
        NTCreateAndXRequest request = new NTCreateAndXRequest();
        request.FileName = path;
        request.DesiredAccess = desiredAccess;
        request.ExtFileAttributes = ToExtendedFileAttributes(fileAttributes);
        request.ShareAccess = shareAccess;
        request.CreateDisposition = createDisposition;
        request.CreateOptions = createOptions;
        request.ImpersonationLevel = ImpersonationLevel.Impersonation;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_NT_CREATE_ANDX, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Commands[0] is NTCreateAndXResponse response)
            {
                handle = response.FID;
                fileStatus = ToFileStatus(response.CreateDisposition);
                return reply.Header.Status;
            }
            else if (reply.Commands[0] is ErrorResponse)
            {
                // A success reply without the create response carries no file handle
                return reply.Header.Status == NTStatus.STATUS_SUCCESS ? NTStatus.STATUS_INVALID_SMB : reply.Header.Status;
            }
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus CloseFile(object handle)
    {
        CloseRequest request = new CloseRequest();
        request.FID = (ushort)handle;
        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_CLOSE, out bool connectionTerminated);
        if (reply != null)
        {
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus ReadFile(out int numberOfBytesRead, object handle, long offset, Memory<byte> buffer)
    {
        numberOfBytesRead = 0;
        ReadAndXRequest request = new ReadAndXRequest();
        request.FID = (ushort)handle;
        request.Offset = (ulong)offset;
        request.MaxCountLarge = (uint)buffer.Length;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_READ_ANDX, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is ReadAndXResponse readResponse)
            {
                if (readResponse.Data.Length > buffer.Length)
                {
                    // The server sent more than was asked for
                    return NTStatus.STATUS_INVALID_SMB;
                }
                readResponse.Data.CopyTo(buffer);
                numberOfBytesRead = readResponse.Data.Length;
            }
            else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus WriteFile(out int numberOfBytesWritten, object handle, long offset, ReadOnlyMemory<byte> data)
    {
        numberOfBytesWritten = 0;
        WriteAndXRequest request = new WriteAndXRequest();
        request.FID = (ushort)handle;
        request.Offset = (ulong)offset;
        request.Data = data.ToArray();

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_WRITE_ANDX, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is WriteAndXResponse)
            {
                numberOfBytesWritten = (int)((WriteAndXResponse)reply.Commands[0]).Count;
            }
            else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus FlushFileBuffers(object handle)
    {
        throw new NotImplementedException();
    }

    public NTStatus LockFile(object handle, long byteOffset, long length, bool exclusiveLock)
    {
        throw new NotImplementedException();
    }

    public NTStatus UnlockFile(object handle, long byteOffset, long length)
    {
        throw new NotImplementedException();
    }

    public NTStatus QueryDirectory(out IEnumerable<QueryDirectoryFileInformation>? result, object handle, string fileName, FileInformationClass informationClass)
    {
        throw new NotImplementedException();
    }

    /// <summary>
    /// Asks the server for the first page of the listing now (TRANS2_FIND_FIRST2), and for each further page
    /// (TRANS2_FIND_NEXT2) only when the entries before it have been read, so only one page is held at a time.
    /// </summary>
    /// <returns>STATUS_SUCCESS with the entries, or the server's reply to the first request, such as STATUS_NO_SUCH_FILE
    /// when nothing matches.</returns>
    /// <exception cref="NTStatusException">Thrown by the enumeration when a later page fails.</exception>
    public NTStatus QueryDirectory(out IEnumerable<FindInformation>? result, string fileName, FindInformationLevel informationLevel)
    {
        result = null;
        Transaction2FindFirst2Request subcommand = new Transaction2FindFirst2Request();
        subcommand.SearchAttributes = SMBFileAttributes.Hidden | SMBFileAttributes.System | SMBFileAttributes.Directory;
        subcommand.SearchCount = UInt16.MaxValue;
        subcommand.Flags = FindFlags.SMB_FIND_CLOSE_AT_EOS;
        subcommand.InformationLevel = informationLevel;
        subcommand.FileName = fileName;

        Transaction2Request request = new Transaction2Request();
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters(m_client.Unicode);
        request.TransData = subcommand.GetData(m_client.Unicode);
        request.TotalDataCount = (ushort)request.TransData.Length;
        request.TotalParameterCount = (ushort)request.TransParameters.Length;
        request.MaxParameterCount = Transaction2FindFirst2Response.ParametersLength;
        request.MaxDataCount = FindMaxDataCount;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
        if (reply == null)
        {
            return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
        }
        if (reply.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return reply.Header.Status;
        }
        if (reply.Commands[0] is not Transaction2Response response)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        Transaction2FindFirst2Response subcommandResponse = new Transaction2FindFirst2Response(response.TransParameters, response.TransData, reply.Header.UnicodeFlag);
        FindInformationList firstPage = subcommandResponse.GetFindInformationList(informationLevel, reply.Header.UnicodeFlag);
        if (subcommandResponse.EndOfSearch)
        {
            // SMB_FIND_CLOSE_AT_EOS: the server has closed the search
            result = firstPage;
        }
        else
        {
            result = ReadFindNextPages(firstPage, subcommandResponse.SID, fileName, informationLevel);
        }
        return NTStatus.STATUS_SUCCESS;
    }

    private const ushort FindMaxDataCount = 4096;

    /// <summary>
    /// Reads the search's further pages. A search left before its end is closed (SMB_COM_FIND_CLOSE2), so the server
    /// does not keep it until logoff.
    /// </summary>
    private IEnumerable<FindInformation> ReadFindNextPages(FindInformationList firstPage, ushort searchHandle, string fileName, FindInformationLevel informationLevel)
    {
        bool isSearchOpen = true;
        try
        {
            FindInformationList page = firstPage;
            while (true)
            {
                foreach (FindInformation entry in page)
                {
                    yield return entry;
                }
                if (!isSearchOpen)
                {
                    yield break;
                }

                Transaction2FindNext2Request subcommand = new Transaction2FindNext2Request();
                subcommand.SID = searchHandle;
                subcommand.SearchCount = UInt16.MaxValue;
                subcommand.Flags = FindFlags.SMB_FIND_CLOSE_AT_EOS | FindFlags.SMB_FIND_CONTINUE_FROM_LAST;
                subcommand.InformationLevel = informationLevel;
                subcommand.FileName = fileName;

                Transaction2Request request = new Transaction2Request();
                request.Setup = subcommand.GetSetup();
                request.TransParameters = subcommand.GetParameters(m_client.Unicode);
                request.TransData = subcommand.GetData(m_client.Unicode);
                request.TotalDataCount = (ushort)request.TransData.Length;
                request.TotalParameterCount = (ushort)request.TransParameters.Length;
                request.MaxParameterCount = Transaction2FindNext2Response.ParametersLength;
                request.MaxDataCount = FindMaxDataCount;

                TrySendMessage(request);
                SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
                if (reply == null)
                {
                    isSearchOpen = false;
                    throw new NTStatusException(connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT, "TRANS2_FIND_NEXT2 got no reply");
                }
                if (reply.Header.Status != NTStatus.STATUS_SUCCESS)
                {
                    throw new NTStatusException(reply.Header.Status, "TRANS2_FIND_NEXT2 failed");
                }
                if (reply.Commands[0] is not Transaction2Response response)
                {
                    throw new NTStatusException(NTStatus.STATUS_INVALID_SMB, "TRANS2_FIND_NEXT2 got a reply of another type");
                }
                Transaction2FindNext2Response subcommandResponse = new Transaction2FindNext2Response(response.TransParameters, response.TransData, reply.Header.UnicodeFlag);
                page = subcommandResponse.GetFindInformationList(informationLevel, reply.Header.UnicodeFlag);
                // SMB_FIND_CLOSE_AT_EOS: the server closes the search at its end
                isSearchOpen = !subcommandResponse.EndOfSearch;
                if (isSearchOpen && page.Count == 0)
                {
                    // A page with no entries that is not the end makes no progress: asking again would never end
                    throw new NTStatusException(NTStatus.STATUS_INVALID_SMB, "TRANS2_FIND_NEXT2 returned no entries before the end of the search");
                }
            }
        }
        finally
        {
            if (isSearchOpen)
            {
                FindClose2Request closeRequest = new FindClose2Request();
                closeRequest.SearchHandle = searchHandle;
                TrySendMessage(closeRequest);
                // Its status is not reported: this runs as the enumeration ends, perhaps because of an earlier failure
                m_client.WaitForMessage(CommandName.SMB_COM_FIND_CLOSE2, out _);
            }
        }
    }
    public NTStatus GetFileInformation(out FileInformation? result, object handle, FileInformationClass informationClass)
    {
        result = null;
        if (m_client.InfoLevelPassthrough)
        {
            int maxOutputLength = 4096;
            Transaction2QueryFileInformationRequest subcommand = new Transaction2QueryFileInformationRequest();
            subcommand.FID = (ushort)handle;
            subcommand.FileInformationClass = informationClass;

            Transaction2Request request = new Transaction2Request();
            request.Setup = subcommand.GetSetup();
            request.TransParameters = subcommand.GetParameters(m_client.Unicode);
            request.TransData = subcommand.GetData(m_client.Unicode);
            request.TotalDataCount = (ushort)request.TransData.Length;
            request.TotalParameterCount = (ushort)request.TransParameters.Length;
            request.MaxParameterCount = Transaction2QueryFileInformationResponse.ParametersLength;
            request.MaxDataCount = (ushort)maxOutputLength;

            TrySendMessage(request);
            SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
            if (reply != null)
            {
                if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is Transaction2Response)
                {
                    Transaction2Response response = (Transaction2Response)reply.Commands[0];
                    Transaction2QueryFileInformationResponse subcommandResponse = new Transaction2QueryFileInformationResponse(response.TransParameters, response.TransData, reply.Header.UnicodeFlag);
                    if (informationClass == FileInformationClass.FileAllInformation)
                    {
                        // Windows implementations return SMB_QUERY_FILE_ALL_INFO when a client specifies native NT passthrough level "FileAllInformation".
                        QueryInformation queryFileAllInfo = subcommandResponse.GetQueryInformation(QueryInformationLevel.SMB_QUERY_FILE_ALL_INFO);
                        result = QueryInformationHelper.ToFileInformation(queryFileAllInfo);
                    }
                    else
                    {
                        result = subcommandResponse.GetFileInformation(informationClass);
                    }
                }
                else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
                {
                    // A success reply of another type carries none of the results
                    return NTStatus.STATUS_INVALID_SMB;
                }
                return reply.Header.Status;
            }
            return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
        }
        else
        {
            QueryInformationLevel informationLevel = QueryInformationHelper.ToFileInformationLevel(informationClass);
            QueryInformation? queryInformation;
            NTStatus status = GetFileInformation(out queryInformation, handle, informationLevel);
            if (status == NTStatus.STATUS_SUCCESS)
            {
                result = QueryInformationHelper.ToFileInformation(queryInformation!);
            }
            return status;
        }
    }

    public NTStatus GetFileInformation(out QueryInformation? result, object handle, QueryInformationLevel informationLevel)
    {
        result = null;
        int maxOutputLength = 4096;
        Transaction2QueryFileInformationRequest subcommand = new Transaction2QueryFileInformationRequest();
        subcommand.FID = (ushort)handle;
        subcommand.QueryInformationLevel = informationLevel;

        Transaction2Request request = new Transaction2Request();
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters(m_client.Unicode);
        request.TransData = subcommand.GetData(m_client.Unicode);
        request.TotalDataCount = (ushort)request.TransData.Length;
        request.TotalParameterCount = (ushort)request.TransParameters.Length;
        request.MaxParameterCount = Transaction2QueryFileInformationResponse.ParametersLength;
        request.MaxDataCount = (ushort)maxOutputLength;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is Transaction2Response)
            {
                Transaction2Response response = (Transaction2Response)reply.Commands[0];
                Transaction2QueryFileInformationResponse subcommandResponse = new Transaction2QueryFileInformationResponse(response.TransParameters, response.TransData, reply.Header.UnicodeFlag);
                result = subcommandResponse.GetQueryInformation(informationLevel);
            }
            else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus SetFileInformation(object handle, FileInformation information)
    {
        if (m_client.InfoLevelPassthrough)
        {
	            if (information is FileRenameInformationType2)
	            {
	                FileRenameInformationType1 informationType1 = new FileRenameInformationType1();
	                informationType1.FileName = ((FileRenameInformationType2)information).FileName;
	                informationType1.ReplaceIfExists = ((FileRenameInformationType2)information).ReplaceIfExists;
	                informationType1.RootDirectory = (uint)((FileRenameInformationType2)information).RootDirectory;
	                information = informationType1;
	            }
	
	            int maxOutputLength = 4096;
	            Transaction2SetFileInformationRequest subcommand = new Transaction2SetFileInformationRequest();
	            subcommand.FID = (ushort)handle;
	            subcommand.SetInformation(information);
	
	            Transaction2Request request = new Transaction2Request();
	            request.Setup = subcommand.GetSetup();
	            request.TransParameters = subcommand.GetParameters(m_client.Unicode);
	            request.TransData = subcommand.GetData(m_client.Unicode);
	            request.TotalDataCount = (ushort)request.TransData.Length;
	            request.TotalParameterCount = (ushort)request.TransParameters.Length;
	            request.MaxParameterCount = Transaction2SetFileInformationResponse.ParametersLength;
	            request.MaxDataCount = (ushort)maxOutputLength;
	
	            TrySendMessage(request);
	            SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
	            if (reply != null)
	            {
	                return reply.Header.Status;
	            }
            return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
        }
			else
			{
				throw new NotSupportedException("Server does not support InfoLevelPassthrough");
			}
    }

    public NTStatus SetFileInformation(object handle, SetInformation information)
    {
        int maxOutputLength = 4096;
        Transaction2SetFileInformationRequest subcommand = new Transaction2SetFileInformationRequest();
        subcommand.FID = (ushort)handle;
        subcommand.SetInformation(information);

        Transaction2Request request = new Transaction2Request();
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters(m_client.Unicode);
        request.TransData = subcommand.GetData(m_client.Unicode);
        request.TotalDataCount = (ushort)request.TransData.Length;
        request.TotalParameterCount = (ushort)request.TransParameters.Length;
        request.MaxParameterCount = Transaction2SetFileInformationResponse.ParametersLength;
        request.MaxDataCount = (ushort)maxOutputLength;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
        if (reply != null)
        {
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus GetFileSystemInformation(out FileSystemInformation? result, FileSystemInformationClass informationClass)
    {
        if (m_client.InfoLevelPassthrough)
        {
            result = null;
            int maxOutputLength = 4096;
            Transaction2QueryFSInformationRequest subcommand = new Transaction2QueryFSInformationRequest();
            subcommand.FileSystemInformationClass = informationClass;

            Transaction2Request request = new Transaction2Request();
            request.Setup = subcommand.GetSetup();
            request.TransParameters = subcommand.GetParameters(m_client.Unicode);
            request.TransData = subcommand.GetData(m_client.Unicode);
            request.TotalDataCount = (ushort)request.TransData.Length;
            request.TotalParameterCount = (ushort)request.TransParameters.Length;
            request.MaxParameterCount = Transaction2QueryFSInformationResponse.ParametersLength;
            request.MaxDataCount = (ushort)maxOutputLength;

            TrySendMessage(request);
            SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
            if (reply != null)
            {
                if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is Transaction2Response)
                {
                    Transaction2Response response = (Transaction2Response)reply.Commands[0];
                    Transaction2QueryFSInformationResponse subcommandResponse = new Transaction2QueryFSInformationResponse(response.TransParameters, response.TransData, reply.Header.UnicodeFlag);
                    result = subcommandResponse.GetFileSystemInformation(informationClass);
                }
                else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
                {
                    // A success reply of another type carries none of the results
                    return NTStatus.STATUS_INVALID_SMB;
                }
                return reply.Header.Status;
            }
            return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
        }
        else
        {
            throw new NotSupportedException("Server does not support InfoLevelPassthrough");
        }
    }

    public NTStatus GetFileSystemInformation(out QueryFSInformation? result, QueryFSInformationLevel informationLevel)
    {
        result = null;
        int maxOutputLength = 4096;
        Transaction2QueryFSInformationRequest subcommand = new Transaction2QueryFSInformationRequest();
        subcommand.QueryFSInformationLevel = informationLevel;

        Transaction2Request request = new Transaction2Request();
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters(m_client.Unicode);
        request.TransData = subcommand.GetData(m_client.Unicode);
        request.TotalDataCount = (ushort)request.TransData.Length;
        request.TotalParameterCount = (ushort)request.TransParameters.Length;
        request.MaxParameterCount = Transaction2QueryFSInformationResponse.ParametersLength;
        request.MaxDataCount = (ushort)maxOutputLength;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION2, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is Transaction2Response)
            {
                Transaction2Response response = (Transaction2Response)reply.Commands[0];
                Transaction2QueryFSInformationResponse subcommandResponse = new Transaction2QueryFSInformationResponse(response.TransParameters, response.TransData, reply.Header.UnicodeFlag);
                result = subcommandResponse.GetQueryFSInformation(informationLevel, reply.Header.UnicodeFlag);
            }
            else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return reply.Header.Status;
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
        int maxOutputLength = 4096;
        NTTransactQuerySecurityDescriptorRequest subcommand = new NTTransactQuerySecurityDescriptorRequest();
        subcommand.FID = (ushort)handle;
        subcommand.SecurityInfoFields = securityInformation;

        NTTransactRequest request = new NTTransactRequest();
        request.Function = subcommand.SubcommandName;
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters(m_client.Unicode);
        request.TransData = subcommand.GetData();
        request.TotalDataCount = (uint)request.TransData.Length;
        request.TotalParameterCount = (uint)request.TransParameters.Length;
        request.MaxParameterCount = NTTransactQuerySecurityDescriptorResponse.ParametersLength;
        request.MaxDataCount = (uint)maxOutputLength;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_NT_TRANSACT, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is NTTransactResponse)
            {
                NTTransactResponse response = (NTTransactResponse)reply.Commands[0];
                NTTransactQuerySecurityDescriptorResponse subcommandResponse = new NTTransactQuerySecurityDescriptorResponse(response.TransParameters, response.TransData);
                result = subcommandResponse.SecurityDescriptor;
            }
            else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus SetSecurityInformation(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor)
    {
        return NTStatus.STATUS_NOT_SUPPORTED;
    }

    public NTStatus NotifyChange(out object? ioRequest, object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, OnNotifyChangeCompleted onNotifyChangeCompleted, object context)
    {
        throw new NotImplementedException();
    }

    public NTStatus Cancel(object ioRequest)
    {
        throw new NotImplementedException();
    }

    public NTStatus DeviceIOControl(object? handle, uint ctlCode, byte[] input, out byte[]? output, int maxOutputLength)
    {
        if (handle == null)
        {
            throw new ArgumentNullException(nameof(handle));
        }

        if ((IoControlCode)ctlCode == IoControlCode.FSCTL_PIPE_TRANSCEIVE)
        {
            return FsCtlPipeTranscieve(handle, input, out output, maxOutputLength);
        }

        output = null;
        NTTransactIOCTLRequest subcommand = new NTTransactIOCTLRequest();
        subcommand.FID = (ushort)handle;
        subcommand.FunctionCode = ctlCode;
        subcommand.IsFsctl = true;
        subcommand.Data = input;

        NTTransactRequest request = new NTTransactRequest();
        request.Function = subcommand.SubcommandName;
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters(m_client.Unicode);
        request.TransData = subcommand.GetData();
        request.TotalDataCount = (uint)request.TransData.Length;
        request.TotalParameterCount = (uint)request.TransParameters.Length;
        request.MaxParameterCount = NTTransactIOCTLResponse.ParametersLength;
        request.MaxDataCount = (uint)maxOutputLength;

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_NT_TRANSACT, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is NTTransactResponse)
            {
                NTTransactResponse response = (NTTransactResponse)reply.Commands[0];
                NTTransactIOCTLResponse subcommandResponse = new NTTransactIOCTLResponse(response.Setup, response.TransData);
                output = subcommandResponse.Data;
            }
            else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus FsCtlPipeTranscieve(object handle, byte[] input, out byte[]? output, int maxOutputLength)
    {
        output = null;
        TransactionTransactNamedPipeRequest subcommand = new TransactionTransactNamedPipeRequest();
        subcommand.FID = (ushort)handle;
        subcommand.WriteData = input;

        TransactionRequest request = new TransactionRequest();
        request.Setup = subcommand.GetSetup();
        request.TransParameters = subcommand.GetParameters();
        request.TransData = subcommand.GetData(m_client.Unicode);
        request.TotalDataCount = (ushort)request.TransData.Length;
        request.TotalParameterCount = (ushort)request.TransParameters.Length;
        request.MaxParameterCount = TransactionTransactNamedPipeResponse.ParametersLength;
        request.MaxDataCount = (ushort)maxOutputLength;
        request.Name = @"\PIPE\";

        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TRANSACTION, out bool connectionTerminated);
        if (reply != null)
        {
            if (reply.Header.Status == NTStatus.STATUS_SUCCESS && reply.Commands[0] is TransactionResponse)
            {
                TransactionResponse response = (TransactionResponse)reply.Commands[0];
                TransactionTransactNamedPipeResponse subcommandResponse = new TransactionTransactNamedPipeResponse(response.TransData);
                output = subcommandResponse.ReadData;
            }
            else if (reply.Header.Status == NTStatus.STATUS_SUCCESS)
            {
                // A success reply of another type carries none of the results
                return NTStatus.STATUS_INVALID_SMB;
            }
            return reply.Header.Status;
        }
        return connectionTerminated ? NTStatus.STATUS_INVALID_SMB : NTStatus.STATUS_IO_TIMEOUT;
    }

    public NTStatus Disconnect()
    {
        TreeDisconnectRequest request = new TreeDisconnectRequest();
        TrySendMessage(request);
        SMB1Message? reply = m_client.WaitForMessage(CommandName.SMB_COM_TREE_DISCONNECT);
        if (reply != null)
        {
            return reply.Header.Status;
        }
        return NTStatus.STATUS_INVALID_SMB;
    }

    private void TrySendMessage(SMB1Command request)
    {
        if (!m_client.IsConnected)
        {
            throw new InvalidOperationException("The client is no longer connected");
        }
        m_client.TrySendMessage(request, m_treeID);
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

    private static ExtendedFileAttributes ToExtendedFileAttributes(FileAttributes fileAttributes)
    {
        // We only return flags that can be used with NtCreateFile
        ExtendedFileAttributes extendedFileAttributes = ExtendedFileAttributes.ReadOnly |
                                                        ExtendedFileAttributes.Hidden |
                                                        ExtendedFileAttributes.System |
                                                        ExtendedFileAttributes.Archive |
                                                        ExtendedFileAttributes.Normal |
                                                        ExtendedFileAttributes.Temporary |
                                                        ExtendedFileAttributes.Offline |
                                                        ExtendedFileAttributes.Encrypted;
        return (extendedFileAttributes & (ExtendedFileAttributes)fileAttributes);
    }

    private static FileStatus ToFileStatus(CreateDisposition createDisposition)
    {
        switch (createDisposition)
        {
            case CreateDisposition.FILE_SUPERSEDE:
                return FileStatus.FILE_SUPERSEDED;
            case CreateDisposition.FILE_OPEN:
                return FileStatus.FILE_OPENED;
            case CreateDisposition.FILE_CREATE:
                return FileStatus.FILE_CREATED;
            case CreateDisposition.FILE_OPEN_IF:
                return FileStatus.FILE_OVERWRITTEN;
            case CreateDisposition.FILE_OVERWRITE:
                return FileStatus.FILE_EXISTS;
            case CreateDisposition.FILE_OVERWRITE_IF:
                return FileStatus.FILE_DOES_NOT_EXIST;
            default:
                return FileStatus.FILE_OPENED;
        }
    }
}
