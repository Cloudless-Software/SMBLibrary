/* Copyright (C) 2017-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server.SMB2;

/// <summary>
/// Negotiate helper
/// </summary>
internal class NegotiateHelper
{
    public const string SMB2002Dialect = "SMB 2.002";
    public const string SMB2xxxDialect = "SMB 2.???";
    public const uint ServerMaxTransactSize = 65536;
    public const uint ServerMaxReadSize = 65536;
    public const uint ServerMaxWriteSize = 65536;
    public const uint ServerMaxTransactSizeLargeMTU = 1048576;
    public const uint ServerMaxReadSizeLargeMTU = 1048576;
    public const uint ServerMaxWriteSizeLargeMTU = 1048576;

    // Special case - SMB2 client initially connecting using SMB1
    internal static SMB2Command GetNegotiateResponse(List<string> smb2Dialects, GSSProvider securityProvider, ConnectionState state, SMBTransportType transportType, Guid serverGuid, DateTime serverStartTime)
    {
        NegotiateResponse response = new NegotiateResponse();
        response.Header.Credits = 1;

        if (smb2Dialects.Contains(SMB2xxxDialect))
        {
            response.DialectRevision = SMB2Dialect.SMB2xx;
        }
        else if (smb2Dialects.Contains(SMB2002Dialect))
        {
            state.Dialect = SMBDialect.SMB202;
            response.DialectRevision = SMB2Dialect.SMB202;
        }
        else
        {
            throw new ArgumentException("SMB2 dialect is not present");
        }
        response.SecurityMode = SecurityMode.SigningEnabled;
        response.ServerGuid = serverGuid;
        if (state.Dialect != SMBDialect.SMB202 && transportType == SMBTransportType.DirectTCPTransport)
        {
            response.Capabilities = Capabilities.LargeMTU;
            response.MaxTransactSize = ServerMaxTransactSizeLargeMTU;
            response.MaxReadSize = ServerMaxReadSizeLargeMTU;
            response.MaxWriteSize = ServerMaxWriteSizeLargeMTU;
            state.MaxReadSize = ServerMaxReadSizeLargeMTU;
            state.MaxWriteSize = ServerMaxWriteSizeLargeMTU;
            // [MS-SMB2] 3.3.5.2 Receiving Any Message - If the length of the message exceeds Connection.MaxTransactSize + 256, the server MUST disconnect the connection.
            int maxPacketSize = SessionPacket.HeaderLength + (int)ServerMaxTransactSizeLargeMTU + 256;
            if (maxPacketSize > state.ReceiveBuffer.Buffer.Length)
            {
                state.ReceiveBuffer.IncreaseBufferSize(maxPacketSize);
            }
        }
        else
        {
            response.MaxTransactSize = ServerMaxTransactSize;
            response.MaxReadSize = ServerMaxReadSize;
            response.MaxWriteSize = ServerMaxWriteSize;
            state.MaxReadSize = ServerMaxReadSize;
            state.MaxWriteSize = ServerMaxWriteSize;
        }
        response.SystemTime = DateTime.Now;
        response.ServerStartTime = serverStartTime;
        response.SecurityBuffer = securityProvider.GetSPNEGOTokenInitBytes();
        return response;
    }

    internal static SMB2Command GetNegotiateResponse(NegotiateRequest request, GSSProvider securityProvider, ConnectionState state, SMBTransportType transportType, Guid serverGuid, DateTime serverStartTime, bool enableSMB3)
    {
        NegotiateResponse response = new NegotiateResponse();
        if (enableSMB3 && request.Dialects.Contains(SMB2Dialect.SMB300))
        {
            state.Dialect = SMBDialect.SMB300;
            response.DialectRevision = SMB2Dialect.SMB300;
        }
        else if (request.Dialects.Contains(SMB2Dialect.SMB210))
        {
            state.Dialect = SMBDialect.SMB210;
            response.DialectRevision = SMB2Dialect.SMB210;
        }
        else if (request.Dialects.Contains(SMB2Dialect.SMB202))
        {
            state.Dialect = SMBDialect.SMB202;
            response.DialectRevision = SMB2Dialect.SMB202;
        }
        else
        {
            state.LogToServer(Severity.Verbose, "Negotiate failure: None of the requested SMB2 dialects is supported");
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_NOT_SUPPORTED);
        }
        response.SecurityMode = SecurityMode.SigningEnabled;
        response.ServerGuid = serverGuid;
        if (state.Dialect != SMBDialect.SMB202 && transportType == SMBTransportType.DirectTCPTransport)
        {
            response.Capabilities = Capabilities.LargeMTU;
            response.MaxTransactSize = ServerMaxTransactSizeLargeMTU;
            response.MaxReadSize = ServerMaxReadSizeLargeMTU;
            response.MaxWriteSize = ServerMaxWriteSizeLargeMTU;
            state.MaxReadSize = ServerMaxReadSizeLargeMTU;
            state.MaxWriteSize = ServerMaxWriteSizeLargeMTU;
            // [MS-SMB2] 3.3.5.2 Receiving Any Message - If the length of the message exceeds Connection.MaxTransactSize + 256, the server MUST disconnect the connection.
            int maxPacketSize = SessionPacket.HeaderLength + (int)ServerMaxTransactSizeLargeMTU + 256;
            if (maxPacketSize > state.ReceiveBuffer.Buffer.Length)
            {
                state.ReceiveBuffer.IncreaseBufferSize(maxPacketSize);
            }
        }
        else
        {
            response.MaxTransactSize = ServerMaxTransactSize;
            response.MaxReadSize = ServerMaxReadSize;
            response.MaxWriteSize = ServerMaxWriteSize;
            state.MaxReadSize = ServerMaxReadSize;
            state.MaxWriteSize = ServerMaxWriteSize;
        }
        response.SystemTime = DateTime.Now;
        response.ServerStartTime = serverStartTime;
        response.SecurityBuffer = securityProvider.GetSPNEGOTokenInitBytes();
        return response;
    }

    private const int SMB1HeaderLength = 32;
    private const byte SMB1NegotiateCommand = 0x72;
    private const byte DialectBufferFormat = 0x02;

    /// <summary>
    /// True when the message starts with the SMB1 protocol signature (0xFF 'S' 'M' 'B').
    /// </summary>
    internal static bool IsSMB1Message(ReadOnlySpan<byte> message)
    {
        return message.Length >= 4 && message[0] == 0xFF && message[1] == (byte)'S' && message[2] == (byte)'M' && message[3] == (byte)'B';
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.3 A client that also speaks SMB1 may open the connection with an SMB1 SMB_COM_NEGOTIATE that lists
    /// "SMB 2.002" or "SMB 2.???" among its dialects, to move to SMB2. This reads the SMB2 dialects of such a request
    /// ([MS-CIFS] 2.2.4.52.1). The server implements no other SMB1 message.
    /// </summary>
    /// <returns>The SMB2 dialects the request lists. Empty when it is not an SMB_COM_NEGOTIATE, lists no SMB2 dialect,
    /// or is not valid.</returns>
    internal static List<string> FindSMB2Dialects(ReadOnlySpan<byte> message)
    {
        List<string> result = new List<string>();
        // The header, then a WordCount of 0 (the request has no parameters), then ByteCount
        if (!IsSMB1Message(message) || message.Length < SMB1HeaderLength + 3 || message[4] != SMB1NegotiateCommand || message[SMB1HeaderLength] != 0)
        {
            return result;
        }
        int byteCount = LittleEndianConverter.ToUInt16(message, SMB1HeaderLength + 1);
        int dataOffset = SMB1HeaderLength + 3;
        if (dataOffset + byteCount > message.Length)
        {
            return result;
        }

        ReadOnlySpan<byte> data = message.Slice(dataOffset, byteCount);
        while (data.Length > 0)
        {
            if (data[0] != DialectBufferFormat)
            {
                return new List<string>();
            }
            int terminator = data.Slice(1).IndexOf((byte)0);
            if (terminator < 0)
            {
                return new List<string>();
            }
            string dialect = System.Text.Encoding.ASCII.GetString(data.Slice(1, terminator));
            if ((dialect == SMB2002Dialect || dialect == SMB2xxxDialect) && !result.Contains(dialect))
            {
                result.Add(dialect);
            }
            data = data.Slice(1 + terminator + 1);
        }
        return result;
    }
}
