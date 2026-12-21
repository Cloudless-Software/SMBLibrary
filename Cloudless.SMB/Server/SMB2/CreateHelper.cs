/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server.SMB2;

internal class CreateHelper
{
    internal static async ValueTask<SMB2Command> GetCreateResponseAsync(CreateRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session, CancellationToken cancellationToken)
    {
        string path = request.Name;
        if (!path.StartsWith(@"\"))
        {
            path = @"\" + path;
        }

        FileAccess createAccess = NTFileStoreHelper.ToCreateFileAccess(request.DesiredAccess, request.CreateDisposition);
        if (share is FileSystemShare)
        {
            if (!((FileSystemShare)share).HasAccess(session.SecurityContext, path, createAccess))
            {
                state.LogToServer(Severity.Verbose, "Create: Opening '{0}{1}' failed. User '{2}' was denied access.", share.Name, path, session.UserName);
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
            }
        }

        // GetFileInformation/FileNetworkOpenInformation requires FILE_READ_ATTRIBUTES
        AccessMask desiredAccess = request.DesiredAccess | (AccessMask)FileAccessMask.FILE_READ_ATTRIBUTES;
        NTResult<CreatedFile> createResult = await share.FileStore.CreateFileAsync(path, desiredAccess, request.FileAttributes, request.ShareAccess, request.CreateDisposition, request.CreateOptions, session.SecurityContext, cancellationToken).ConfigureAwait(false);
        if (!createResult.IsSuccess)
        {
            state.LogToServer(Severity.Verbose, "Create: Opening '{0}{1}' failed. NTStatus: {2}.", share.Name, path, createResult.Status);
            return new ErrorResponse(request.CommandName, createResult.Status);
        }
        object handle = createResult.Value.Handle;
        FileStatus fileStatus = createResult.Value.FileStatus;

        FileAccess fileAccess = NTFileStoreHelper.ToFileAccess(desiredAccess);
        FileID? fileID = session.AddOpenFile(request.Header.TreeID, share.Name, path, handle, fileAccess);
        if (fileID == null)
        {
            // The client is not told about this handle, so it is closed even when the request was cancelled
            await share.FileStore.CloseFileAsync(handle, CancellationToken.None).ConfigureAwait(false);
            state.LogToServer(Severity.Verbose, "Create: Opening '{0}{1}' failed. Too many open files.", share.Name, path);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_TOO_MANY_OPENED_FILES);
        }

        string fileAccessString = fileAccess.ToString().Replace(", ", "|");
        string shareAccessString = request.ShareAccess.ToString().Replace(", ", "|");
        state.LogToServer(Severity.Verbose, "Create: Opened '{0}{1}', FileAccess: {2}, ShareAccess: {3}. (SessionID: {4}, TreeID: {5}, FileId: {6})", share.Name, path, fileAccessString, shareAccessString, request.Header.SessionID, request.Header.TreeID, fileID.Value.Volatile);
        if (share is NamedPipeShare)
        {
            return CreateResponseForNamedPipe(fileID.Value, FileStatus.FILE_OPENED);
        }
        else
        {
            NTResult<FileNetworkOpenInformation> queryResult;
            try
            {
                queryResult = await NTFileStoreHelper.GetNetworkOpenInformationAsync(share.FileStore, handle, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // The client is never told about this handle
                session.RemoveOpenFile(fileID.Value);
                await share.FileStore.CloseFileAsync(handle, CancellationToken.None).ConfigureAwait(false);
                throw;
            }
            if (!queryResult.IsSuccess)
            {
                // Before, the response was built from missing file information, which threw
                state.LogToServer(Severity.Verbose, "Create: Querying '{0}{1}' failed. NTStatus: {2}.", share.Name, path, queryResult.Status);
                session.RemoveOpenFile(fileID.Value);
                await share.FileStore.CloseFileAsync(handle, CancellationToken.None).ConfigureAwait(false);
                return new ErrorResponse(request.CommandName, queryResult.Status);
            }
            CreateResponse response = CreateResponseFromFileSystemEntry(queryResult.Value!, fileID.Value, fileStatus);
            return response;
        }
    }

    private static CreateResponse CreateResponseForNamedPipe(FileID fileID, FileStatus fileStatus)
    {
        CreateResponse response = new CreateResponse();
        response.CreateAction = (CreateAction)fileStatus;
        response.FileAttributes = FileAttributes.Normal;
        response.FileId = fileID;
        return response;
    }

    private static CreateResponse CreateResponseFromFileSystemEntry(FileNetworkOpenInformation fileInfo, FileID fileID, FileStatus fileStatus)
    {
        CreateResponse response = new CreateResponse();
        response.CreateAction = (CreateAction)fileStatus;
        response.CreationTime = fileInfo.CreationTime;
        response.LastWriteTime = fileInfo.LastWriteTime;
        response.ChangeTime = fileInfo.LastWriteTime;
        response.LastAccessTime = fileInfo.LastAccessTime;
        response.AllocationSize = fileInfo.AllocationSize;
        response.EndofFile = fileInfo.EndOfFile;
        response.FileAttributes = fileInfo.FileAttributes;
        response.FileId = fileID;
        return response;
    }
}
