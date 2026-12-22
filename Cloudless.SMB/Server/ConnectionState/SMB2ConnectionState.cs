/* Copyright (C) 2014-2024 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

internal class SMB2ConnectionState : ConnectionState
{
    // Key is SessionID
    private Dictionary<ulong, SMB2Session> m_sessions = new Dictionary<ulong, SMB2Session>();
    private ulong m_nextSessionID = 1;
    // Key is AsyncID
    private Dictionary<ulong, SMB2AsyncContext> m_pendingRequests = new Dictionary<ulong, SMB2AsyncContext>();
    private ulong m_nextAsyncID = 1;
    // The request chains waiting to be processed, and the one being processed, by lane
    private Dictionary<RequestLaneKey, RequestLane> m_lanes = new Dictionary<RequestLaneKey, RequestLane>();
    // The requests that are queued or being processed, by MessageID, so that SMB2 CANCEL finds them
    private Dictionary<ulong, QueuedRequestChain> m_queuedRequests = new Dictionary<ulong, QueuedRequestChain>();
    // Cancelled when the connection is released: everything still running for it stops
    private readonly CancellationTokenSource m_connectionClosing = new CancellationTokenSource();
    private Task m_sessionsClosed = Task.CompletedTask;
    // [MS-SMB2] 3.3.1.7 Connection.PreauthSessionTable: SMB 3.1.1, the hash of each session setup in progress, by SessionID
    private readonly Dictionary<ulong, byte[]> m_preauthSessionTable = new Dictionary<ulong, byte[]>();

    public SMB2ConnectionState(ConnectionState state) : base(state)
    {
    }

    public ulong? AllocateSessionID()
    {
        lock (m_sessions)
        {
            for (ulong offset = 0; offset < UInt64.MaxValue; offset++)
            {
                ulong sessionID = (ulong)(m_nextSessionID + offset);
                if (sessionID == 0 || sessionID == 0xFFFFFFFF)
                {
                    continue;
                }
                if (!m_sessions.ContainsKey(sessionID))
                {
                    m_nextSessionID = (ulong)(sessionID + 1);
                    return sessionID;
                }
            }
        }
        return null;
    }

    public SMB2Session CreateSession(ulong sessionID, string userName, string? machineName, byte[]? sessionKey, object? accessToken, bool signingRequired, byte[]? signingKey, SMB2Cipher? encryptor, SMB2Cipher? decryptor, bool encryptData)
    {
        SMB2Session session = new SMB2Session(this, sessionID, userName, machineName, sessionKey, accessToken, signingRequired, signingKey, encryptor, decryptor, encryptData);
        lock (m_sessions)
        {
            m_sessions.Add(sessionID, session);
        }
        return session;
    }

    /// <summary>
    /// SMB 3.1.1: the hash of the session setup in progress, or null when there is none for the session
    /// </summary>
    public byte[]? GetPreauthSessionHash(ulong sessionID)
    {
        lock (m_preauthSessionTable)
        {
            m_preauthSessionTable.TryGetValue(sessionID, out byte[]? hash);
            return hash;
        }
    }

    public void SetPreauthSessionHash(ulong sessionID, byte[] hash)
    {
        lock (m_preauthSessionTable)
        {
            m_preauthSessionTable[sessionID] = hash;
        }
    }

    public void RemovePreauthSessionHash(ulong sessionID)
    {
        lock (m_preauthSessionTable)
        {
            m_preauthSessionTable.Remove(sessionID);
        }
    }

    public SMB2Session? GetSession(ulong sessionID)
    {
        SMB2Session? session;
        lock (m_sessions)
        {
            m_sessions.TryGetValue(sessionID, out session);
        }
        return session;
    }

    /// <summary>
    /// Removes the session at once, so no further request finds it, then closes its open files.
    /// </summary>
    public async Task RemoveSessionAsync(ulong sessionID)
    {
        SMB2Session? session;
        lock (m_sessions)
        {
            m_sessions.Remove(sessionID, out session);
        }
        if (session != null)
        {
            await session.CloseAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Stops every request still running on the connection and closes the open files of its sessions. The files are
    /// closed in the background: <see cref="SessionsClosed"/> completes once they are.
    /// </summary>
    public override void CloseSessions()
    {
        m_connectionClosing.Cancel();
        List<SMB2Session> sessions;
        lock (m_sessions)
        {
            sessions = new List<SMB2Session>(m_sessions.Values);
            m_sessions.Clear();
        }
        if (sessions.Count > 0)
        {
            m_sessionsClosed = CloseSessionsAsync(sessions);
        }
    }

    private async Task CloseSessionsAsync(List<SMB2Session> sessions)
    {
        foreach (SMB2Session session in sessions)
        {
            await session.CloseAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Completes once the files of the sessions that <see cref="CloseSessions"/> ended are closed.
    /// </summary>
    public override Task SessionsClosed
    {
        get
        {
            return m_sessionsClosed;
        }
    }

    /// <summary>
    /// Cancelled when the connection is released.
    /// </summary>
    public CancellationToken ConnectionClosing
    {
        get
        {
            return m_connectionClosing.Token;
        }
    }

    public override List<SessionInformation> GetSessionsInformation()
    {
        List<SessionInformation> result = new List<SessionInformation>();
        lock (m_sessions)
        {
            foreach (SMB2Session session in m_sessions.Values)
            {
                result.Add(new SessionInformation(this.ClientEndPoint, this.Dialect, session.UserName, session.MachineName, session.GetOpenFilesInformation(), session.CreationDT));
            }
        }
        return result;
    }

    private ulong? AllocateAsyncID()
    {
        for (ulong offset = 0; offset < UInt64.MaxValue; offset++)
        {
            ulong asyncID = (ulong)(m_nextAsyncID + offset);
            if (asyncID == 0 || asyncID == 0xFFFFFFFF)
            {
                continue;
            }
            if (!m_pendingRequests.ContainsKey(asyncID))
            {
                m_nextAsyncID = (ulong)(asyncID + 1);
                return asyncID;
            }
        }
        return null;
    }

    /// <summary>
    /// Registers a request that goes on after its interim response. It is cancelled by SMB2 CANCEL, by closing its
    /// file and by releasing the connection.
    /// </summary>
    /// <returns>null when every async ID is in use</returns>
    public SMB2AsyncContext? CreateAsyncContext(ulong messageID, FileID fileID, ulong sessionID, uint treeID, bool isEncrypted, CancellationToken requestCancellation)
    {
        lock (m_pendingRequests)
        {
            ulong? asyncID = AllocateAsyncID();
            if (asyncID == null)
            {
                return null;
            }
            SMB2AsyncContext context = new SMB2AsyncContext(this, asyncID.Value, messageID, fileID, sessionID, treeID, isEncrypted, requestCancellation, m_connectionClosing.Token);
            m_pendingRequests.Add(asyncID.Value, context);
            return context;
        }
    }

    public SMB2AsyncContext? GetAsyncContext(ulong asyncID)
    {
        SMB2AsyncContext? context;
        lock (m_pendingRequests)
        {
            m_pendingRequests.TryGetValue(asyncID, out context);
        }
        return context;
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.16 A CANCEL without an async ID names its request by MessageID. The client may send it after the
    /// request has gone async, before the interim response with the async ID reached it.
    /// </summary>
    /// <returns>false if the session has no async request with that MessageID</returns>
    public bool CancelAsyncRequest(ulong messageID, ulong sessionID)
    {
        SMB2AsyncContext? found = null;
        lock (m_pendingRequests)
        {
            foreach (SMB2AsyncContext context in m_pendingRequests.Values)
            {
                if (context.MessageID == messageID && context.SessionID == sessionID)
                {
                    found = context;
                    break;
                }
            }
        }
        found?.Cancel();
        return found != null;
    }

    public void RemoveAsyncContext(SMB2AsyncContext context)
    {
        lock (m_pendingRequests)
        {
            m_pendingRequests.Remove(context.AsyncID);
        }
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.4 Closing a file ends the change notifications that wait on it, with STATUS_NOTIFY_CLEANUP.
    /// </summary>
    public void CleanupAsyncContexts(ulong sessionID, FileID fileID)
    {
        List<SMB2AsyncContext> contexts = new List<SMB2AsyncContext>();
        lock (m_pendingRequests)
        {
            foreach (SMB2AsyncContext context in m_pendingRequests.Values)
            {
                if (context.SessionID == sessionID && context.FileID.Volatile == fileID.Volatile)
                {
                    contexts.Add(context);
                }
            }
        }
        foreach (SMB2AsyncContext context in contexts)
        {
            context.Cleanup();
        }
    }

    /// <summary>
    /// Adds a request chain to its lane, and registers its requests so that SMB2 CANCEL finds them.
    /// </summary>
    /// <returns>true if the caller must start processing the lane, because nothing is processing it</returns>
    public bool EnqueueRequestChain(RequestLaneKey laneKey, QueuedRequestChain requestChain)
    {
        lock (m_queuedRequests)
        {
            foreach (SMB2Command request in requestChain.Requests)
            {
                // A client that reuses a MessageID that is still in use breaks [MS-SMB2] 3.3.5.2.3; the later request
                // is the one CANCEL reaches then.
                m_queuedRequests[request.Header.MessageID] = requestChain;
            }
        }
        lock (m_lanes)
        {
            RequestLane? lane;
            if (!m_lanes.TryGetValue(laneKey, out lane))
            {
                lane = new RequestLane();
                m_lanes.Add(laneKey, lane);
            }
            lane.Requests.Enqueue(requestChain);
            if (lane.IsProcessing)
            {
                return false;
            }
            lane.IsProcessing = true;
            return true;
        }
    }

    /// <summary>
    /// Returns the next request chain of the lane, or null (and stops processing) if there are no more.
    /// </summary>
    public QueuedRequestChain? DequeueRequestChain(RequestLaneKey laneKey)
    {
        lock (m_lanes)
        {
            RequestLane? lane;
            if (!m_lanes.TryGetValue(laneKey, out lane))
            {
                return null;
            }
            if (lane.Requests.Count == 0)
            {
                m_lanes.Remove(laneKey);
                return null;
            }
            return lane.Requests.Dequeue();
        }
    }

    /// <summary>
    /// The chain has been processed: CANCEL no longer reaches its requests.
    /// </summary>
    public void RemoveRequestChain(QueuedRequestChain requestChain)
    {
        lock (m_queuedRequests)
        {
            foreach (SMB2Command request in requestChain.Requests)
            {
                if (m_queuedRequests.TryGetValue(request.Header.MessageID, out QueuedRequestChain? queued) && queued == requestChain)
                {
                    m_queuedRequests.Remove(request.Header.MessageID);
                }
            }
        }
        requestChain.Dispose();
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.16 Cancels a request that has not received an interim response, by its MessageID.
    /// </summary>
    /// <returns>false if no such request is queued or being processed</returns>
    public bool CancelQueuedRequest(ulong messageID, ulong sessionID)
    {
        QueuedRequestChain? requestChain;
        lock (m_queuedRequests)
        {
            m_queuedRequests.TryGetValue(messageID, out requestChain);
        }
        // A session may only cancel its own requests
        if (requestChain == null || requestChain.Requests[0].Header.SessionID != sessionID)
        {
            return false;
        }
        requestChain.Cancel();
        return true;
    }
}
