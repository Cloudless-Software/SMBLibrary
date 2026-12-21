/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using Cloudless.SMB.SMB2;

namespace Cloudless.SMB.Server;

/// <summary>
/// Request chains processed in the order they were received. Each tree connect has its own lane, so a slow request on
/// one share does not hold up another. Requests that are not tied to a tree connect use the connection's lane.
/// </summary>
internal class RequestLane
{
    public Queue<QueuedRequestChain> Requests = new Queue<QueuedRequestChain>();
    public bool IsProcessing;
}

/// <param name="SessionID">0 for the connection's lane</param>
/// <param name="TreeID">0 for the connection's lane</param>
internal readonly record struct RequestLaneKey(ulong SessionID, uint TreeID)
{
    public static readonly RequestLaneKey Connection = new RequestLaneKey(0, 0);
}

/// <summary>
/// A request chain waiting in its lane or being processed. SMB2 CANCEL for any of its requests cancels the chain.
/// </summary>
internal sealed class QueuedRequestChain : IDisposable
{
    private readonly CancellationTokenSource m_cancellation;

    public QueuedRequestChain(List<SMB2Command> requests, CancellationToken connectionClosing)
    {
        Requests = requests;
        m_cancellation = CancellationTokenSource.CreateLinkedTokenSource(connectionClosing);
    }

    public List<SMB2Command> Requests { get; }

    public CancellationToken CancellationToken
    {
        get
        {
            return m_cancellation.Token;
        }
    }

    public void Cancel()
    {
        try
        {
            m_cancellation.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The chain finished while the CANCEL was on its way
        }
    }

    public void Dispose()
    {
        m_cancellation.Dispose();
    }
}
