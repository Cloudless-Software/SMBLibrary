/* Copyright (C) 2014-2024 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Buffers;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.NetBios;

/// <remarks>
/// NBTConnectionReceiveBuffer is not thread-safe.
/// </remarks>
public class NBTConnectionReceiveBuffer : IDisposable
{
    private byte[]? m_buffer;
    private int m_readOffset = 0;
    private int m_bytesInBuffer = 0;
    private int? m_packetLength;

    public NBTConnectionReceiveBuffer() : this(SessionPacket.MaxSessionPacketLength)
    {
    }

    /// <param name="bufferLength">Must be large enough to hold the largest possible NBT packet</param>
    public NBTConnectionReceiveBuffer(int bufferLength)
    {
        if (bufferLength < SessionPacket.MaxSessionPacketLength)
        {
            throw new ArgumentException("bufferLength must be large enough to hold the largest possible NBT packet");
        }

        m_buffer = ArrayPool<byte>.Shared.Rent(bufferLength);
    }

    public void IncreaseBufferSize(int bufferLength)
    {
        byte[] oldBuffer = Buffer;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferLength);
        if (m_bytesInBuffer > 0)
        {
            Array.Copy(oldBuffer, m_readOffset, buffer, 0, m_bytesInBuffer);
            m_readOffset = 0;
        }

        ArrayPool<byte>.Shared.Return(oldBuffer);
        m_buffer = buffer;
    }

    public void SetNumberOfBytesReceived(int numberOfBytesReceived)
    {
        m_bytesInBuffer += numberOfBytesReceived;
    }

    public bool HasCompletePacket()
    {
        if (m_bytesInBuffer >= 4)
        {
            if (!m_packetLength.HasValue)
            {
                m_packetLength = SessionPacket.GetSessionPacketLength(Buffer, m_readOffset);
            }
            return m_bytesInBuffer >= m_packetLength.Value;
        }
        return false;
    }

    /// <summary>
    /// HasCompletePacket must be called and return true before calling DequeuePacket
    /// </summary>
    /// <exception cref="System.IO.InvalidDataException">The packet is malformed.</exception>
    public SessionPacket DequeuePacket()
    {
        SessionPacket packet;
        try
        {
            packet = SessionPacket.GetSessionPacket(Buffer, m_readOffset);
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException || ex is ArgumentOutOfRangeException)
        {
            throw new InvalidDataException("Invalid NetBIOS session packet", ex);
        }
        RemovePacketBytes();
        return packet;
    }

    /// <summary>
    /// HasCompletePacket must be called and return true before calling DequeuePacketBytes
    /// </summary>
    public byte[] DequeuePacketBytes()
    {
        byte[] packetBytes = ByteReader.ReadBytes(Buffer, m_readOffset, PacketLength);
        RemovePacketBytes();
        return packetBytes;
    }

    /// <summary>
    /// The bytes of the next packet, header included, read in place.
    /// HasCompletePacket must be called and return true first. The bytes are valid until RemovePacket or Dispose is called.
    /// </summary>
    internal Span<byte> PeekPacket()
    {
        return Buffer.AsSpan(m_readOffset, PacketLength);
    }

    /// <summary>
    /// Removes the packet that PeekPacket returned.
    /// </summary>
    internal void RemovePacket()
    {
        RemovePacketBytes();
    }

    private void RemovePacketBytes()
    {
        int packetLength = PacketLength;
        m_bytesInBuffer -= packetLength;
        m_packetLength = null;
        if (m_bytesInBuffer == 0)
        {
            m_readOffset = 0;
        }
        else
        {
            m_readOffset += packetLength;
            if (!HasCompletePacket())
            {
                byte[] buffer = Buffer;
                Array.Copy(buffer, m_readOffset, buffer, 0, m_bytesInBuffer);
                m_readOffset = 0;
            }
        }
    }

    public void Dispose()
    {
        if (m_buffer != null)
        {
            ArrayPool<byte>.Shared.Return(m_buffer);
            m_buffer = null;
        }
    }

    public bool IsDisposed
    {
        get
        {
            return m_buffer == null;
        }
    }

    private int PacketLength
    {
        get
        {
            if (!m_packetLength.HasValue)
            {
                throw new InvalidOperationException("HasCompletePacket must return true before a packet is dequeued");
            }
            return m_packetLength.Value;
        }
    }

    /// <exception cref="ObjectDisposedException">The buffer was disposed.</exception>
    public byte[] Buffer
    {
        get
        {
            ObjectDisposedException.ThrowIf(m_buffer == null, this);
            return m_buffer;
        }
    }

    public int WriteOffset
    {
        get
        {
            return m_readOffset + m_bytesInBuffer;
        }
    }

    public int BytesInBuffer
    {
        get
        {
            return m_bytesInBuffer;
        }
    }

    public int AvailableLength
    {
        get
        {
            return Buffer.Length - (m_readOffset + m_bytesInBuffer);
        }
    }
}
