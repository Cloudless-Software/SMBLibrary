/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Threading.Channels;
using Cloudless.SMB.NetBios;

namespace Cloudless.SMB.Server;

/// <summary>
/// The packets waiting to be sent on one connection. One sender reads them; any thread may add to them.
/// </summary>
internal sealed class PacketSendQueue
{
    private readonly Channel<SessionPacket> m_channel = Channel.CreateUnbounded<SessionPacket>(new UnboundedChannelOptions { SingleReader = true });

    /// <summary>
    /// Queues the packet. Once the queue is closed the packet is dropped, since the connection is gone.
    /// </summary>
    public void Enqueue(SessionPacket packet)
    {
        if (!m_channel.Writer.TryWrite(packet))
        {
            Discard(packet);
        }
    }

    /// <summary>
    /// Ends the queue: the sender stops once it has taken the packets already queued, and later packets are dropped.
    /// </summary>
    public void Close()
    {
        m_channel.Writer.TryComplete();
    }

    public ChannelReader<SessionPacket> Reader
    {
        get
        {
            return m_channel.Reader;
        }
    }

    /// <summary>
    /// Drops the packets that were not sent. Called by the sender once it stops.
    /// </summary>
    public void DiscardQueued()
    {
        while (m_channel.Reader.TryRead(out SessionPacket? packet))
        {
            Discard(packet);
        }
    }

    private static void Discard(SessionPacket packet)
    {
        if (packet is PooledSessionMessagePacket pooledPacket)
        {
            pooledPacket.ReturnBuffer();
        }
    }
}
