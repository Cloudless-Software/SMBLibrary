/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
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

internal class ReadWriteResponseHelper
{
    internal static async ValueTask<SMB2Command> GetReadResponseAsync(ReadRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session, CancellationToken cancellationToken)
    {
        OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
        if (openFile == null)
        {
            state.LogToServer(Severity.Verbose, "Read failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
        }

        if (share is FileSystemShare)
        {
            if (!((FileSystemShare)share).HasReadAccess(session.SecurityContext, openFile.Path))
            {
                state.LogToServer(Severity.Verbose, "Read from '{0}{1}' failed. User '{2}' was denied access.", share.Name, openFile.Path, session.UserName);
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
            }
        }

        // [MS-SMB2] 3.3.5.12 If Length is greater than Connection.MaxReadSize, the server MUST fail the request with STATUS_INVALID_PARAMETER.
        if (request.ReadLength > state.MaxReadSize)
        {
            state.LogToServer(Severity.Verbose, "Read from '{0}{1}' failed. {2} bytes is more than the negotiated maximum. (FileId: {3})", share.Name, openFile.Path, request.ReadLength, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_INVALID_PARAMETER);
        }

        // The file store reads into a pooled buffer, which goes back to the pool once the response is serialized
        int readLength = (int)request.ReadLength;
        byte[] buffer = BufferPool.Shared.Rent(readLength);
        NTResult<int> readResult;
        try
        {
            readResult = await share.FileStore.ReadFileAsync(openFile.Handle, (long)request.Offset, buffer.AsMemory(0, readLength), cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            BufferPool.Shared.Return(buffer);
            throw;
        }
        if (!readResult.IsSuccess)
        {
            BufferPool.Shared.Return(buffer);
            state.LogToServer(Severity.Verbose, "Read from '{0}{1}' failed. NTStatus: {2}. (FileId: {3})", share.Name, openFile.Path, readResult.Status, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, readResult.Status);
        }
        int numberOfBytesRead = readResult.Value;
        if (numberOfBytesRead < 0 || numberOfBytesRead > readLength)
        {
            BufferPool.Shared.Return(buffer);
            throw new InvalidOperationException(String.Format("The file store reported reading {0} bytes into a {1} byte buffer", numberOfBytesRead, readLength));
        }
        ReadResponse response = new ReadResponse();
        response.SetPooledData(buffer, numberOfBytesRead);
        return response;
    }

    internal static async ValueTask<SMB2Command> GetWriteResponseAsync(WriteRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session, CancellationToken cancellationToken)
    {
        OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
        if (openFile == null)
        {
            state.LogToServer(Severity.Verbose, "Write failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
        }

        if (share is FileSystemShare)
        {
            if (!((FileSystemShare)share).HasWriteAccess(session.SecurityContext, openFile.Path))
            {
                state.LogToServer(Severity.Verbose, "Write to '{0}{1}' failed. User '{2}' was denied access.", share.Name, openFile.Path, session.UserName);
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
            }
        }

        // [MS-SMB2] 3.3.5.13 If Length is greater than Connection.MaxWriteSize, the server MUST fail the request with STATUS_INVALID_PARAMETER.
        if (request.Data.Length > state.MaxWriteSize)
        {
            state.LogToServer(Severity.Verbose, "Write to '{0}{1}' failed. {2} bytes is more than the negotiated maximum. (FileId: {3})", share.Name, openFile.Path, request.Data.Length, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_INVALID_PARAMETER);
        }

        NTResult<int> writeResult = await share.FileStore.WriteFileAsync(openFile.Handle, (long)request.Offset, request.Data, cancellationToken).ConfigureAwait(false);
        if (!writeResult.IsSuccess)
        {
            state.LogToServer(Severity.Verbose, "Write to '{0}{1}' failed. NTStatus: {2}. (FileId: {3})", share.Name, openFile.Path, writeResult.Status, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, writeResult.Status);
        }
        WriteResponse response = new WriteResponse();
        response.Count = (uint)writeResult.Value;
        return response;
    }

    internal static async ValueTask<SMB2Command> GetFlushResponseAsync(FlushRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session, CancellationToken cancellationToken)
    {
        OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
        if (openFile == null)
        {
            state.LogToServer(Severity.Verbose, "Flush failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
        }
        NTStatus status = await share.FileStore.FlushFileBuffersAsync(openFile.Handle, cancellationToken).ConfigureAwait(false);
        if (status != NTStatus.STATUS_SUCCESS)
        {
            state.LogToServer(Severity.Verbose, "Flush '{0}{1}' failed. NTStatus: {2}. (FileId: {3})", share.Name, openFile.Path, status, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, status);
        }
        return new FlushResponse();
    }
}
