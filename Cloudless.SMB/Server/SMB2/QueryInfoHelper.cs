/* Copyright (C) 2017-2024 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.Authentication;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server.SMB2;

internal class QueryInfoHelper
{
    internal static async ValueTask<SMB2Command> GetQueryInfoResponseAsync(QueryInfoRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session, CancellationToken cancellationToken)
    {
        if (request.InfoType == InfoType.File)
        {
            OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
            if (openFile == null)
            {
                state.LogToServer(Severity.Verbose, "GetFileInformation failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
            }

            if (share is FileSystemShare)
            {
                if (!((FileSystemShare)share).HasReadAccess(session.SecurityContext, openFile.Path))
                {
                    state.LogToServer(Severity.Verbose, "GetFileInformation on '{0}{1}' failed. User '{2}' was denied access.", share.Name, openFile.Path, session.UserName);
                    return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
                }
            }

            NTResult<FileInformation> queryResult;
            try
            {
                queryResult = await share.FileStore.GetFileInformationAsync(openFile.Handle, request.FileInformationClass, cancellationToken).ConfigureAwait(false);
            }
            catch (UnsupportedInformationLevelException)
            {
                state.LogToServer(Severity.Verbose, $"GetFileInformation on '{share.Name}{openFile.Path}' failed. Information class: {request.FileInformationClass}, NTStatus: STATUS_INVALID_INFO_CLASS. (FileId: {request.FileId.Volatile})");
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_INVALID_INFO_CLASS);
            }
            catch (NotImplementedException)
            {
                state.LogToServer(Severity.Verbose, $"GetFileInformation on '{share.Name}{openFile.Path}' failed. Information class: {request.FileInformationClass}, NTStatus: STATUS_NOT_IMPLEMENTED. (FileId: {request.FileId.Volatile})");
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_NOT_IMPLEMENTED);
            }

            if (!queryResult.IsSuccess)
            {
                state.LogToServer(Severity.Verbose, "GetFileInformation on '{0}{1}' failed. Information class: {2}, NTStatus: {3}. (FileId: {4})", share.Name, openFile.Path, request.FileInformationClass, queryResult.Status, request.FileId.Volatile);
                return new ErrorResponse(request.CommandName, queryResult.Status);
            }

            state.LogToServer(Severity.Information, "GetFileInformation on '{0}{1}' succeeded. Information class: {2}. (FileId: {3})", share.Name, openFile.Path, request.FileInformationClass, request.FileId.Volatile);
            QueryInfoResponse response = new QueryInfoResponse();
            response.SetFileInformation(queryResult.Value!);
            if (response.OutputBuffer.Length > request.OutputBufferLength)
            {
                response.Header.Status = NTStatus.STATUS_BUFFER_OVERFLOW;
                response.OutputBuffer = ByteReader.ReadBytes(response.OutputBuffer, 0, (int)request.OutputBufferLength);
            }
            return response;
        }
        else if (request.InfoType == InfoType.FileSystem)
        {
            if (share is FileSystemShare)
            {
                if (!((FileSystemShare)share).HasReadAccess(session.SecurityContext, @"\"))
                {
                    state.LogToServer(Severity.Verbose, "GetFileSystemInformation on '{0}' failed. User '{1}' was denied access.", share.Name, session.UserName);
                    return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
                }

                NTResult<FileSystemInformation> queryResult = await share.FileStore.GetFileSystemInformationAsync(request.FileSystemInformationClass, cancellationToken).ConfigureAwait(false);
                if (!queryResult.IsSuccess)
                {
                    state.LogToServer(Severity.Verbose, "GetFileSystemInformation on '{0}' failed. Information class: {1}, NTStatus: {2}", share.Name, request.FileSystemInformationClass, queryResult.Status);
                    return new ErrorResponse(request.CommandName, queryResult.Status);
                }

                state.LogToServer(Severity.Information, "GetFileSystemInformation on '{0}' succeeded. Information class: {1}", share.Name, request.FileSystemInformationClass);
                QueryInfoResponse response = new QueryInfoResponse();
                response.SetFileSystemInformation(queryResult.Value!);
                if (response.OutputBuffer.Length > request.OutputBufferLength)
                {
                    response.Header.Status = NTStatus.STATUS_BUFFER_OVERFLOW;
                    response.OutputBuffer = ByteReader.ReadBytes(response.OutputBuffer, 0, (int)request.OutputBufferLength);
                }

                return response;
            }
        }
        else if (request.InfoType == InfoType.Security)
        {
            OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
            if (openFile == null)
            {
                state.LogToServer(Severity.Verbose, "GetSecurityInformation failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
            }

            if (share is FileSystemShare)
            {
                if (!((FileSystemShare)share).HasReadAccess(session.SecurityContext, openFile.Path))
                {
                    state.LogToServer(Severity.Verbose, "GetSecurityInformation on '{0}{1}' failed. User '{2}' was denied access.", share.Name, openFile.Path, session.UserName);
                    return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
                }
            }

            NTResult<SecurityDescriptor> queryResult = await share.FileStore.GetSecurityInformationAsync(openFile.Handle, request.SecurityInformation, cancellationToken).ConfigureAwait(false);
            if (!queryResult.IsSuccess)
            {
                state.LogToServer(Severity.Verbose, "GetSecurityInformation on '{0}{1}' failed. Security information: 0x{2}, NTStatus: {3}. (FileId: {4})", share.Name, openFile.Path, request.SecurityInformation.ToString("X"), queryResult.Status, request.FileId.Volatile);
                return new ErrorResponse(request.CommandName, queryResult.Status);
            }

            SecurityDescriptor securityDescriptor = queryResult.Value!;
            if (securityDescriptor.Length > request.OutputBufferLength)
            {
                state.LogToServer(Severity.Information, "GetSecurityInformation on '{0}{1}' failed. Security information: 0x{2}, NTStatus: STATUS_BUFFER_TOO_SMALL. (FileId: {3})", share.Name, openFile.Path, request.SecurityInformation.ToString("X"), request.FileId.Volatile);
                byte[] errorData = LittleEndianConverter.GetBytes((uint)securityDescriptor.Length);
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_BUFFER_TOO_SMALL, errorData);
            }

            state.LogToServer(Severity.Information, "GetSecurityInformation on '{0}{1}' succeeded. Security information: 0x{2}. (FileId: {3})", share.Name, openFile.Path, request.SecurityInformation.ToString("X"), request.FileId.Volatile);
            QueryInfoResponse response = new QueryInfoResponse();
            response.SetSecurityInformation(securityDescriptor);
            return response;
        }
        return new ErrorResponse(request.CommandName, NTStatus.STATUS_NOT_SUPPORTED);
    }
}
