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

internal class CloseHelper
{
    /// <remarks>
    /// A close is not cancelled: once it has started, the file is closed in its store, and the response reports that.
    /// </remarks>
    internal static async ValueTask<SMB2Command> GetCloseResponseAsync(CloseRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session)
    {
        OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
        if (openFile == null)
        {
            state.LogToServer(Severity.Verbose, "Close failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
        }

        await session.EndOpenFileActivityAsync(request.FileId).ConfigureAwait(false);
        NTStatus closeStatus = await share.FileStore.CloseFileAsync(openFile.Handle, CancellationToken.None).ConfigureAwait(false);
        if (closeStatus != NTStatus.STATUS_SUCCESS)
        {
            state.LogToServer(Severity.Information, "Close: Closing '{0}{1}' failed. NTStatus: {2}. (SessionID: {3}, TreeID: {4}, FileId: {5})", share.Name, openFile.Path, closeStatus, request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, closeStatus);
        }

        state.LogToServer(Severity.Information, "Close: Closed '{0}{1}'. (SessionID: {2}, TreeID: {3}, FileId: {4})", share.Name, openFile.Path, request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
        session.RemoveOpenFile(request.FileId);
        CloseResponse response = new CloseResponse();
        if (request.PostQueryAttributes)
        {
            NTResult<FileNetworkOpenInformation> queryResult = await NTFileStoreHelper.GetNetworkOpenInformationAsync(share.FileStore, openFile.Path, session.SecurityContext, CancellationToken.None).ConfigureAwait(false);
            if (queryResult.IsSuccess)
            {
                FileNetworkOpenInformation fileInfo = queryResult.Value!;
                response.CreationTime = fileInfo.CreationTime;
                response.LastAccessTime = fileInfo.LastAccessTime;
                response.LastWriteTime = fileInfo.LastWriteTime;
                response.ChangeTime = fileInfo.ChangeTime;
                response.AllocationSize = fileInfo.AllocationSize;
                response.EndofFile = fileInfo.EndOfFile;
                response.FileAttributes = fileInfo.FileAttributes;
            }
        }
        return response;
    }
}
