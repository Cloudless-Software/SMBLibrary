/* Copyright (C) 2014-2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net.Sockets;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.NetBios;

/// <summary>
/// [RFC 1002] 4.3.6. SESSION MESSAGE PACKET
/// </summary>
public class SessionMessagePacket : SessionPacket
{
    public SessionMessagePacket() : base()
    {
        this.Type = SessionPacketTypeName.SessionMessage;
    }

    public SessionMessagePacket(byte[] buffer, int offset) : base(buffer, offset)
    {
    }

    /// <summary>
    /// Sends the header and the trailer as two buffers in one call, so the trailer is not copied.
    /// </summary>
    internal override void Send(Socket socket)
    {
        byte[] header = new byte[HeaderLength];
        WriteHeader(header);
        socket.Send(new ArraySegment<byte>[] { new ArraySegment<byte>(header), new ArraySegment<byte>(Trailer) });
    }

    internal override async ValueTask SendAsync(Socket socket)
    {
        byte[] header = new byte[HeaderLength];
        WriteHeader(header);
        await socket.SendAsync(new ArraySegment<byte>[] { new ArraySegment<byte>(header), new ArraySegment<byte>(Trailer) }, SocketFlags.None).ConfigureAwait(false);
    }
}
