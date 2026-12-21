/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Net.Sockets;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.NetBios;

/// <summary>
/// A session message whose message is written into a pooled buffer, which goes back to the pool once the packet is sent.
/// </summary>
internal sealed class PooledSessionMessagePacket : SessionPacket
{
    private byte[]? m_messageBuffer;
    private readonly int m_messageLength;

    /// <summary>
    /// Rents a buffer for a message of the given length, cleared over that length.
    /// </summary>
    public PooledSessionMessagePacket(int messageLength)
    {
        Type = SessionPacketTypeName.SessionMessage;
        m_messageLength = messageLength;
        m_messageBuffer = BufferPool.Shared.Rent(messageLength);
        m_messageBuffer.AsSpan(0, messageLength).Clear();
    }

    /// <summary>
    /// The buffer to write the message into, from offset 0. It may be longer than the message.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The buffer was given back to the pool.</exception>
    public byte[] MessageBuffer
    {
        get
        {
            ObjectDisposedException.ThrowIf(m_messageBuffer == null, this);
            return m_messageBuffer;
        }
    }

    public int MessageLength
    {
        get
        {
            return m_messageLength;
        }
    }

    public override int Length
    {
        get
        {
            return HeaderLength + m_messageLength;
        }
    }

    public override byte[] GetBytes()
    {
        byte[] buffer = new byte[HeaderLength + m_messageLength];
        WriteHeader(buffer, m_messageLength);
        MessageBuffer.AsSpan(0, m_messageLength).CopyTo(buffer.AsSpan(HeaderLength));
        return buffer;
    }

    /// <summary>
    /// Sends the header and the message in one call, then gives the buffer back to the pool, whether or not the send succeeded.
    /// </summary>
    internal override void Send(Socket socket)
    {
        try
        {
            byte[] header = new byte[HeaderLength];
            WriteHeader(header, m_messageLength);
            socket.Send(new ArraySegment<byte>[] { new ArraySegment<byte>(header), new ArraySegment<byte>(MessageBuffer, 0, m_messageLength) });
        }
        finally
        {
            ReturnBuffer();
        }
    }

    /// <summary>
    /// Sends the header and the message in one call, then gives the buffer back to the pool, whether or not the send succeeded.
    /// </summary>
    internal override async ValueTask SendAsync(Socket socket)
    {
        try
        {
            byte[] header = new byte[HeaderLength];
            WriteHeader(header, m_messageLength);
            await socket.SendAsync(new ArraySegment<byte>[] { new ArraySegment<byte>(header), new ArraySegment<byte>(MessageBuffer, 0, m_messageLength) }, SocketFlags.None).ConfigureAwait(false);
        }
        finally
        {
            ReturnBuffer();
        }
    }

    /// <summary>
    /// Gives the buffer back to the pool. The packet cannot be sent afterwards.
    /// </summary>
    public void ReturnBuffer()
    {
        if (m_messageBuffer != null)
        {
            BufferPool.Shared.Return(m_messageBuffer);
            m_messageBuffer = null;
        }
    }
}
