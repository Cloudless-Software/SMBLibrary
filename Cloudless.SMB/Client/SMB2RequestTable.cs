/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Collections.Concurrent;
using Cloudless.SMB.SMB2;

namespace Cloudless.SMB.Client;

/// <summary>
/// The requests sent on one connection that have not been answered yet, and the credits ([MS-SMB2] 3.2.4.1.5)
/// that let more be sent. A reply completes its request on a thread pool thread, never on the thread that reads
/// the socket.
/// </summary>
internal sealed class SMB2RequestTable
{
    private readonly object m_lock = new object();
    private readonly ConcurrentDictionary<ulong, PendingRequest> m_pendingRequests = new ConcurrentDictionary<ulong, PendingRequest>();
    // Requests waiting for credits, served in the order they asked
    private readonly LinkedList<CreditWaiter> m_creditWaiters = new LinkedList<CreditWaiter>();
    private int m_availableCredits;
    private int m_creditsRequested;
    private bool m_isClosed;

    public SMB2RequestTable(int initialCredits)
    {
        m_availableCredits = initialCredits;
    }

    /// <summary>
    /// Credits that are not taken by a request.
    /// </summary>
    public int AvailableCredits
    {
        get
        {
            lock (m_lock)
            {
                return m_availableCredits;
            }
        }
    }

    /// <summary>
    /// Credits asked for beyond each request's own charge, by requests that have no reply yet.
    /// </summary>
    public int CreditsRequested
    {
        get
        {
            lock (m_lock)
            {
                return m_creditsRequested;
            }
        }
    }

    public bool IsClosed
    {
        get
        {
            lock (m_lock)
            {
                return m_isClosed;
            }
        }
    }

    /// <summary>
    /// Takes credits for a request, waiting until replies have granted enough.
    /// </summary>
    /// <returns>False when the connection closed first.</returns>
    /// <exception cref="OperationCanceledException">The token was cancelled first.</exception>
    public async ValueTask<bool> TakeCreditsAsync(int count, CancellationToken cancellationToken)
    {
        CreditWaiter waiter;
        LinkedListNode<CreditWaiter> node;
        lock (m_lock)
        {
            if (m_isClosed)
            {
                return false;
            }
            if (m_creditWaiters.Count == 0 && m_availableCredits >= count)
            {
                m_availableCredits -= count;
                return true;
            }
            waiter = new CreditWaiter(count);
            node = m_creditWaiters.AddLast(waiter);
        }

        using (cancellationToken.Register(() => CancelWaiter(node)))
        {
            bool isTaken = await waiter.Completion.Task.ConfigureAwait(false);
            if (!isTaken && !IsClosed)
            {
                throw new OperationCanceledException(cancellationToken);
            }
            return isTaken;
        }
    }

    /// <summary>
    /// Gives back credits that were taken for a request that was not sent.
    /// </summary>
    public void ReturnCredits(int count)
    {
        GrantCredits(count);
    }

    /// <summary>
    /// Adds the credits a reply granted, and serves the requests waiting for them.
    /// </summary>
    public void GrantCredits(int count)
    {
        List<CreditWaiter> served = new List<CreditWaiter>();
        lock (m_lock)
        {
            m_availableCredits += count;
            while (m_creditWaiters.First != null && m_creditWaiters.First.Value.Count <= m_availableCredits)
            {
                CreditWaiter waiter = m_creditWaiters.First.Value;
                m_creditWaiters.RemoveFirst();
                m_availableCredits -= waiter.Count;
                served.Add(waiter);
            }
        }
        foreach (CreditWaiter waiter in served)
        {
            waiter.Completion.TrySetResult(true);
        }
    }

    private void CancelWaiter(LinkedListNode<CreditWaiter> node)
    {
        lock (m_lock)
        {
            if (node.List == null)
            {
                // Already served
                return;
            }
            m_creditWaiters.Remove(node);
        }
        node.Value.Completion.TrySetResult(false);
    }

    /// <summary>
    /// Registers a request before it is sent, so that a reply that comes at once finds it.
    /// </summary>
    /// <param name="creditsRequested">Credits asked for beyond the request's own charge.</param>
    /// <exception cref="InvalidOperationException">A request with this message ID is waiting for its reply.</exception>
    public PendingRequest Add(ulong messageID, int creditsRequested, bool completesOnInterimResponse, uint treeID, bool encryptData)
    {
        PendingRequest pendingRequest = new PendingRequest(messageID, creditsRequested, completesOnInterimResponse) { TreeID = treeID, EncryptData = encryptData };
        lock (m_lock)
        {
            if (!m_pendingRequests.TryAdd(messageID, pendingRequest))
            {
                throw new InvalidOperationException("Message ID " + messageID.ToString() + " is already in use");
            }
            m_creditsRequested += creditsRequested;
        }
        return pendingRequest;
    }

    /// <summary>
    /// Takes back a request that could not be sent. Its reply will not come.
    /// </summary>
    public void Remove(PendingRequest pendingRequest)
    {
        lock (m_lock)
        {
            if (m_pendingRequests.TryRemove(new KeyValuePair<ulong, PendingRequest>(pendingRequest.MessageID, pendingRequest)) && !pendingRequest.HasReply)
            {
                m_creditsRequested -= pendingRequest.CreditsRequested;
            }
        }
        pendingRequest.Complete(null);
    }

    /// <summary>
    /// Finds the request a reply answers and completes it. An interim reply (STATUS_PENDING) completes only a request
    /// that asked for it; the others keep waiting for the final reply.
    /// </summary>
    /// <returns>False when no request is waiting for the reply.</returns>
    public bool Complete(SMB2Command reply)
    {
        bool isInterimResponse = reply.Header.IsAsync && reply.Header.Status == NTStatus.STATUS_PENDING;
        PendingRequest? pendingRequest;
        lock (m_lock)
        {
            if (!m_pendingRequests.TryGetValue(reply.Header.MessageID, out pendingRequest))
            {
                return false;
            }
            if (!pendingRequest.HasReply)
            {
                pendingRequest.HasReply = true;
                m_creditsRequested -= pendingRequest.CreditsRequested;
            }
            if (isInterimResponse)
            {
                pendingRequest.AsyncID = reply.Header.AsyncID;
            }
            if (!isInterimResponse || pendingRequest.CompletesOnInterimResponse)
            {
                m_pendingRequests.TryRemove(reply.Header.MessageID, out _);
            }
        }

        if (isInterimResponse && !pendingRequest.CompletesOnInterimResponse)
        {
            pendingRequest.InterimResponseReceived.TrySetResult();
        }
        else
        {
            pendingRequest.Complete(reply);
        }
        return true;
    }

    /// <summary>
    /// Finds the message ID of the request that an interim reply gave this async ID.
    /// </summary>
    public ulong? FindMessageID(ulong asyncID)
    {
        foreach (PendingRequest pendingRequest in m_pendingRequests.Values)
        {
            if (pendingRequest.AsyncID == asyncID)
            {
                return pendingRequest.MessageID;
            }
        }
        return null;
    }

    /// <summary>
    /// The connection closed: every request waiting for a reply or for credits ends without one.
    /// </summary>
    public void Close()
    {
        List<PendingRequest> pendingRequests;
        List<CreditWaiter> creditWaiters;
        lock (m_lock)
        {
            m_isClosed = true;
            pendingRequests = new List<PendingRequest>(m_pendingRequests.Values);
            m_pendingRequests.Clear();
            creditWaiters = new List<CreditWaiter>(m_creditWaiters);
            m_creditWaiters.Clear();
        }
        foreach (PendingRequest pendingRequest in pendingRequests)
        {
            pendingRequest.Complete(null);
        }
        foreach (CreditWaiter waiter in creditWaiters)
        {
            waiter.Completion.TrySetResult(false);
        }
    }

    private sealed class CreditWaiter
    {
        public CreditWaiter(int count)
        {
            Count = count;
        }

        public int Count { get; }

        public TaskCompletionSource<bool> Completion { get; } = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}

/// <summary>
/// A request waiting for its reply.
/// </summary>
internal sealed class PendingRequest
{
    private readonly TaskCompletionSource<SMB2Command?> m_response = new TaskCompletionSource<SMB2Command?>(TaskCreationOptions.RunContinuationsAsynchronously);

    public PendingRequest(ulong messageID, int creditsRequested, bool completesOnInterimResponse)
    {
        MessageID = messageID;
        CreditsRequested = creditsRequested;
        CompletesOnInterimResponse = completesOnInterimResponse;
    }

    public ulong MessageID { get; }

    /// <summary>
    /// The request's tree and encryption, which a CANCEL for it uses too.
    /// </summary>
    public uint TreeID { get; init; }

    public bool EncryptData { get; init; }

    public int CreditsRequested { get; }

    public bool CompletesOnInterimResponse { get; }

    /// <summary>
    /// Set by the first reply, interim or final.
    /// </summary>
    public bool HasReply { get; set; }

    /// <summary>
    /// Given by an interim reply ([MS-SMB2] 3.2.5.1.5), and used to cancel the request.
    /// </summary>
    public ulong? AsyncID { get; set; }

    /// <summary>
    /// The server answered with STATUS_PENDING, so the request has no time limit any more.
    /// </summary>
    public TaskCompletionSource InterimResponseReceived { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>
    /// The reply, or null when the connection closed without one.
    /// </summary>
    public Task<SMB2Command?> Response => m_response.Task;

    public void Complete(SMB2Command? reply)
    {
        m_response.TrySetResult(reply);
    }
}
