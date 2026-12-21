/* Copyright (C) 2014-2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.Utilities;

#nullable enable

namespace Cloudless.SMB.NetBios;

/// <summary>
/// [RFC 1002] 4.3.2. SESSION REQUEST PACKET
/// </summary>
public class SessionRequestPacket : SessionPacket
{
    public string CalledName = String.Empty;
    public string CallingName = String.Empty;

    public SessionRequestPacket()
    {
        this.Type = SessionPacketTypeName.SessionRequest;
    }

    public SessionRequestPacket(byte[] buffer, int offset) : base(buffer, offset)
    {
        // The names are in the trailer, which starts at 0 whatever the packet's offset in buffer.
        int trailerOffset = 0;
        CalledName = NetBiosUtils.DecodeName(this.Trailer, ref trailerOffset);
        CallingName = NetBiosUtils.DecodeName(this.Trailer, ref trailerOffset);
    }

    public override byte[] GetBytes()
    {
        byte[] part1 = NetBiosUtils.EncodeName(CalledName, String.Empty);
        byte[] part2 = NetBiosUtils.EncodeName(CallingName, String.Empty);
        this.Trailer = new byte[part1.Length + part2.Length];
        ByteWriter.WriteBytes(this.Trailer, 0, part1);
        ByteWriter.WriteBytes(this.Trailer, part1.Length, part2);
        return base.GetBytes();
    }

    public override int Length
    {
        get
        {
            byte[] part1 = NetBiosUtils.EncodeName(CalledName, String.Empty);
            byte[] part2 = NetBiosUtils.EncodeName(CallingName, String.Empty);
            return HeaderLength + part1.Length + part2.Length;
        }
    }
}
