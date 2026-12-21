/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Buffers;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.SMB2;

/// <summary>
/// SMB2 READ Response
/// </summary>
public class ReadResponse : SMB2Command
{
    public const int FixedSize = 16;
    public const int DeclaredSize = 17;

    private ushort StructureSize;
    private byte DataOffset;
    public byte Reserved;
    private uint DataLength;
    public uint DataRemaining;
    public uint Reserved2;
    public ReadOnlyMemory<byte> Data = ReadOnlyMemory<byte>.Empty;
    private byte[]? m_pooledBuffer;

    public ReadResponse() : base(SMB2CommandName.Read)
    {
        Header.IsResponse = true;
        StructureSize = DeclaredSize;
    }

    public ReadResponse(ReadOnlySpan<byte> buffer, int offset) : base(buffer, offset)
    {
        StructureSize = LittleEndianConverter.ToUInt16(buffer, offset + SMB2Header.Length + 0);
        DataOffset = ByteReader.ReadByte(buffer, offset + SMB2Header.Length + 2);
        Reserved = ByteReader.ReadByte(buffer, offset + SMB2Header.Length + 3);
        DataLength = LittleEndianConverter.ToUInt32(buffer, offset + SMB2Header.Length + 4);
        DataRemaining = LittleEndianConverter.ToUInt32(buffer, offset + SMB2Header.Length + 8);
        Reserved2 = LittleEndianConverter.ToUInt32(buffer, offset + SMB2Header.Length + 12);
        if (DataLength > 0)
        {
            // The data is copied into a pooled buffer, which ReturnPooledBuffer gives back once it has been read
            ReadOnlySpan<byte> data = buffer.Slice(offset + DataOffset, (int)DataLength);
            m_pooledBuffer = BufferPool.Shared.Rent(data.Length);
            data.CopyTo(m_pooledBuffer);
            Data = m_pooledBuffer.AsMemory(0, data.Length);
        }
    }

    /// <summary>
    /// Takes ownership of a buffer rented from ArrayPool&lt;byte&gt;.Shared that holds the data.
    /// </summary>
    internal void SetPooledData(byte[] pooledBuffer, int length)
    {
        m_pooledBuffer = pooledBuffer;
        Data = pooledBuffer.AsMemory(0, length);
    }

    /// <summary>
    /// Gives the pooled buffer that holds the data back to the pool. Data is empty afterwards.
    /// </summary>
    internal void ReturnPooledBuffer()
    {
        Data = ReadOnlyMemory<byte>.Empty;
        if (m_pooledBuffer != null)
        {
            BufferPool.Shared.Return(m_pooledBuffer);
            m_pooledBuffer = null;
        }
    }

    public override void WriteCommandBytes(byte[] buffer, int offset)
    {
        DataOffset = 0;
        DataLength = (uint)Data.Length;
        if (Data.Length > 0)
        {
            DataOffset = SMB2Header.Length + FixedSize;
        }
        LittleEndianWriter.WriteUInt16(buffer, offset + 0, StructureSize);
        ByteWriter.WriteByte(buffer, offset + 2, DataOffset);
        ByteWriter.WriteByte(buffer, offset + 3, Reserved);
        LittleEndianWriter.WriteUInt32(buffer, offset + 4, DataLength);
        LittleEndianWriter.WriteUInt32(buffer, offset + 8, DataRemaining);
        LittleEndianWriter.WriteUInt32(buffer, offset + 12, Reserved2);
        Data.Span.CopyTo(buffer.AsSpan(offset + FixedSize));
    }

    public override int CommandLength
    {
        get
        {
            return FixedSize + Data.Length;
        }
    }
}
