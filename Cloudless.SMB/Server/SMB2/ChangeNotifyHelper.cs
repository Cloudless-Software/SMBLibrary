/* Copyright (C) 2017-2019 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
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

internal class ChangeNotifyHelper
{
    /// <summary>
    /// Starts watching the directory. The store's answer goes back at once when it has one; otherwise the client gets
    /// an interim response, and the final response follows when the store completes, the request is cancelled or the
    /// file is closed.
    /// </summary>
    /// <remarks>
    /// 'NoRemoteChangeNotify' can be set in the registry to prevent the client from sending ChangeNotify requests altogether.
    /// </remarks>
    /// <param name="cancellationToken">Cancelled by an SMB2 CANCEL that names the request by its MessageID</param>
    internal static async ValueTask<SMB2Command> GetChangeNotifyResponseAsync(ChangeNotifyRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session, CancellationToken cancellationToken)
    {
        OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
        if (openFile == null)
        {
            state.LogToServer(Severity.Verbose, "NotifyChange failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
        }
        bool watchTree = (request.Flags & ChangeNotifyFlags.WatchTree) > 0;
        SMB2AsyncContext? asyncContext = state.CreateAsyncContext(request.Header.MessageID, request.FileId, request.Header.SessionID, request.Header.TreeID, request.IsEncrypted, cancellationToken);
        if (asyncContext == null)
        {
            // Every async ID is in use
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_INSUFFICIENT_RESOURCES);
        }

        // The watch is cancelled by SMB2 CANCEL, by closing the file and by the connection closing. A CANCEL that
        // arrives while the request is still in its lane cancels it through the lane's token, which the context is
        // linked to; one that arrives later finds the context by MessageID or async ID.
        Task<NTResult<byte[]>> notify = share.FileStore.NotifyChangeAsync(openFile.Handle, request.CompletionFilter, watchTree, (int)request.OutputBufferLength, asyncContext.CancellationToken).AsTask();
        if (notify.IsCompleted)
        {
            NTResult<byte[]> result;
            try
            {
                result = await notify.ConfigureAwait(false);
            }
            catch
            {
                state.RemoveAsyncContext(asyncContext);
                asyncContext.Dispose();
                throw;
            }
            if (result.Status != NTStatus.STATUS_NOT_SUPPORTED)
            {
                state.RemoveAsyncContext(asyncContext);
                asyncContext.Dispose();
                state.LogToServer(Severity.Verbose, "NotifyChange: Monitoring of '{0}{1}' completed at once. NTStatus: {2}.", share.Name, openFile.Path, result.Status);
                return CreateResponse(request.CommandName, result.Status, result.Value);
            }
            // [MS-SMB2] If the underlying object store does not support change notifications, the server MUST fail this request with STATUS_NOT_SUPPORTED.
            // Unfortunately, Windows 7 / 8 / 10 will immediately retry sending another ChangeNotify request upon getting STATUS_NOT_SUPPORTED,
            // To prevent flooding, we must return a valid interim response (Status set to STATUS_PENDING and SMB2_FLAGS_ASYNC_COMMAND bit is set in Flags).
            // The request then waits until it is cancelled or its file is closed.
            notify = WaitUntilCancelledAsync(asyncContext.CancellationToken);
        }

        state.LogToServer(Severity.Verbose, "NotifyChange: Monitoring of '{0}{1}' started. AsyncID: {2}.", share.Name, openFile.Path, asyncContext.AsyncID);
        _ = CompleteAsync(notify, asyncContext, share.Name, openFile.Path);
        ErrorResponse interimResponse = new ErrorResponse(request.CommandName, NTStatus.STATUS_PENDING);
        interimResponse.Header.IsAsync = true;
        interimResponse.Header.AsyncID = asyncContext.AsyncID;
        return interimResponse;
    }

    private static async Task<NTResult<byte[]>> WaitUntilCancelledAsync(CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
        throw new InvalidOperationException("An infinite wait ended without being cancelled");
    }

    /// <summary>
    /// Sends the final response once the store completes the watch, after the interim response.
    /// </summary>
    private static async Task CompleteAsync(Task<NTResult<byte[]>> notify, SMB2AsyncContext asyncContext, string shareName, string path)
    {
        SMB2ConnectionState connection = asyncContext.Connection;
        try
        {
            NTStatus status;
            byte[]? buffer = null;
            try
            {
                NTResult<byte[]> result = await notify.ConfigureAwait(false);
                status = result.Status;
                buffer = result.Value;
            }
            catch (OperationCanceledException) when (asyncContext.CancellationToken.IsCancellationRequested)
            {
                status = NTStatus.STATUS_CANCELLED;
            }
            if (asyncContext.IsCleanup && status == NTStatus.STATUS_CANCELLED)
            {
                // [MS-FSA] 2.1.5.4 The file was closed
                status = NTStatus.STATUS_NOTIFY_CLEANUP;
            }

            // The final response must not overtake the interim one
            await asyncContext.InterimResponseQueued.WaitAsync(connection.ConnectionClosing).ConfigureAwait(false);
            connection.LogToServer(Severity.Verbose, "NotifyChange: Monitoring of '{0}{1}' completed. NTStatus: {2}. AsyncID: {3}", shareName, path, status, asyncContext.AsyncID);
            SMB2Session? session = connection.GetSession(asyncContext.SessionID);
            if (session == null)
            {
                // The session ended, and its requests with it
                return;
            }
            SMB2Command response = CreateResponse(SMB2CommandName.ChangeNotify, status, buffer);
            response.Header.IsAsync = true;
            response.Header.AsyncID = asyncContext.AsyncID;
            response.Header.MessageID = asyncContext.MessageID;
            response.Header.SessionID = asyncContext.SessionID;
            // [MS-SMB2] 3.3.4.1.4 Encrypted like the request, or because the session must be encrypted
            response.IsEncrypted = asyncContext.IsEncrypted || session.EncryptData;
            response.Header.IsSigned = session.SigningRequired && !response.IsEncrypted;
            SMBServer.EnqueueResponse(connection, response);
        }
        catch (OperationCanceledException) when (connection.ConnectionClosing.IsCancellationRequested)
        {
            // The connection closed before the interim response went out: there is no one to answer
        }
        catch (Exception ex)
        {
            // This runs on its own, so an exception would end the whole process. Disconnect this client only, as a
            // request lane does.
            connection.LogToServer(Severity.Error, "Unhandled exception while watching '{0}{1}': {2}", shareName, path, ex.ToString());
            connection.ClientSocket.Close();
        }
        finally
        {
            connection.RemoveAsyncContext(asyncContext);
            asyncContext.Dispose();
        }
    }

    private static SMB2Command CreateResponse(SMB2CommandName commandName, NTStatus status, byte[]? buffer)
    {
        if (status == NTStatus.STATUS_SUCCESS ||
            status == NTStatus.STATUS_NOTIFY_CLEANUP ||
            status == NTStatus.STATUS_NOTIFY_ENUM_DIR)
        {
            ChangeNotifyResponse response = new ChangeNotifyResponse();
            response.Header.Status = status;
            response.OutputBuffer = buffer ?? [];
            return response;
        }
        // [MS-SMB2] If the object store returns an error, the server MUST fail the request with the error code received.
        return new ErrorResponse(commandName, status);
    }
}