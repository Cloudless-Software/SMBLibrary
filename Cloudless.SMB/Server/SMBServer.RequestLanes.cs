/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Server.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

public partial class SMBServer
{
    /// <summary>
    /// A client typically uses a single connection for all of the shares it has open on a server.
    /// To prevent a slow operation on one share from blocking requests to other shares, the requests of each tree connect
    /// are processed in their own lane, in the order they were received. Requests that are not tied to a tree connect
    /// (SESSION_SETUP, LOGOFF, TREE_CONNECT, ECHO) are processed in order in the connection's lane.
    /// A lane holds no thread while its file store call waits: it goes on when the call completes.
    /// </summary>
    private void QueueRequestChain(List<SMB2Command> requestChain, SMB2ConnectionState state)
    {
        RequestLaneKey laneKey = GetRequestLane(requestChain[0], state);
        QueuedRequestChain queuedChain = new QueuedRequestChain(requestChain, state.ConnectionClosing);
        if (state.EnqueueRequestChain(laneKey, queuedChain))
        {
            _ = Task.Run(() => ProcessRequestLaneAsync(state, laneKey));
        }
    }

    private static RequestLaneKey GetRequestLane(SMB2Command request, SMB2ConnectionState state)
    {
        if (request is NegotiateRequest || request is SessionSetupRequest || request is LogoffRequest || request is TreeConnectRequest ||
            request is EchoRequest || request is CancelRequest || request.Header.IsAsync || request.Header.TreeID == 0)
        {
            return RequestLaneKey.Connection;
        }

        if (state.GetSession(request.Header.SessionID) == null)
        {
            // Answered with STATUS_USER_SESSION_DELETED in the connection's lane
            return RequestLaneKey.Connection;
        }
        return new RequestLaneKey(request.Header.SessionID, request.Header.TreeID);
    }

    private async Task ProcessRequestLaneAsync(SMB2ConnectionState state, RequestLaneKey laneKey)
    {
        QueuedRequestChain? requestChain;
        while ((requestChain = state.DequeueRequestChain(laneKey)) != null)
        {
            List<SMB2Command> requests = requestChain.Requests;
            state.LogToServer(Severity.Verbose, "SMB2 request chain received: {0} requests, First request: {1}", requests.Count, requests[0].CommandName.ToString());
            try
            {
                await ProcessSMB2RequestChainAsync(requestChain, state).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                state.LogToServer(Severity.Error, "Unhandled exception while processing {0}: {1}", requests[0].CommandName.ToString(), ex.ToString());
                state.ClientSocket.Close();
            }
            finally
            {
                state.RemoveRequestChain(requestChain);
            }
        }
    }

    /// <summary>
    /// A CANCEL on its own is handled as soon as it is received, ahead of the requests waiting in the lanes: it may be
    /// for one of them.
    /// </summary>
    private static bool TryProcessCancelRequest(List<SMB2Command> requestChain, SMB2ConnectionState state)
    {
        if (requestChain.Count == 1 && requestChain[0] is CancelRequest cancelRequest)
        {
            if (cancelRequest.SecurityCheckStatus != NTStatus.STATUS_SUCCESS)
            {
                // [MS-SMB2] 3.3.5.16 A CANCEL gets no response, so a CANCEL that fails the check is dropped
                state.LogToServer(Severity.Warning, "CANCEL ignored, it is not signed or encrypted as its session requires: {0}. (SessionID: {1}, MessageID: {2})", cancelRequest.SecurityCheckStatus, cancelRequest.Header.SessionID, cancelRequest.Header.MessageID);
                return true;
            }
            CancelHelper.CancelRequest(cancelRequest, state);
            return true;
        }
        return false;
    }
}
