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

    /// <summary>
    /// [MS-SMB2] 3.3.5.3.1 The answer to an SMB1 negotiate that lists "SMB 2.???": dialect 0x02FF, after which the client
    /// sends an SMB2 NEGOTIATE that lists the SMB 3 dialects. The dialect stays unset until then.
    /// </summary>
    internal static SMB2Command GetWildcardNegotiateResponse(GSSProvider securityProvider, ConnectionState state, SMBTransportType transportType, Guid serverGuid, DateTime serverStartTime)
    {
        NegotiateResponse response = new NegotiateResponse();
        response.Header.Credits = 1;
        response.DialectRevision = SMB2Dialect.SMB2xx;
        // [MS-SMB2] 3.3.5.4 The server requires every session to be signed (RequireMessageSigning)
        response.SecurityMode = SecurityMode.SigningEnabled | SecurityMode.SigningRequired;
        response.ServerGuid = serverGuid;
        if (transportType == SMBTransportType.DirectTCPTransport)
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

    /// <summary>
    /// The ciphers the server encrypts with, most preferred first. AES-128-GCM is faster than AES-128-CCM.
    /// </summary>
    private static readonly CipherAlgorithm[] ServerCiphers = { CipherAlgorithm.Aes128Gcm, CipherAlgorithm.Aes128Ccm };

    /// <summary>
    /// SMB 3.1.1 is served, or SMB 3.0 to a client without it. SMB 2.0.2 and 2.1 are not supported: they have no
    /// encryption.
    /// </summary>
    internal static SMB2Command GetNegotiateResponse(NegotiateRequest request, GSSProvider securityProvider, ConnectionState state, SMBTransportType transportType, Guid serverGuid, DateTime serverStartTime)
    {
        NegotiateResponse response = new NegotiateResponse();
        if (request.Dialects.Contains(SMB2Dialect.SMB311))
        {
            NTStatus status = Negotiate311(request, response, state);
            if (status != NTStatus.STATUS_SUCCESS)
            {
                return new ErrorResponse(request.CommandName, status);
            }
            state.Dialect = SMBDialect.SMB311;
            response.DialectRevision = SMB2Dialect.SMB311;
        }
        else if (request.Dialects.Contains(SMB2Dialect.SMB300))
        {
            state.Dialect = SMBDialect.SMB300;
            response.DialectRevision = SMB2Dialect.SMB300;
            // [MS-SMB2] 3.3.5.4 For SMB 3.0, encryption is offered with SMB2_GLOBAL_CAP_ENCRYPTION when the client
            // has it, and the cipher is AES-128-CCM
            if ((request.Capabilities & Capabilities.Encryption) > 0 && SMB2Cipher.IsSupported(CipherAlgorithm.Aes128Ccm))
            {
                state.Cipher = CipherAlgorithm.Aes128Ccm;
            }
        }
        else
        {
            // [MS-SMB2] 3.3.5.4 If a common dialect is not found, the server MUST fail the request with STATUS_NOT_SUPPORTED
            state.LogToServer(Severity.Verbose, "Negotiate failure: the client offers neither SMB 3.1.1 nor SMB 3.0");
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_NOT_SUPPORTED);
        }
        // [MS-SMB2] 3.3.5.4 The server requires every session to be signed (RequireMessageSigning)
        response.SecurityMode = SecurityMode.SigningEnabled | SecurityMode.SigningRequired;
        response.ServerGuid = serverGuid;
        if (state.Dialect == SMBDialect.SMB300 && state.Cipher.HasValue)
        {
            // For SMB 3.1.1 the encryption context carries the cipher instead, and the flag is not sent
            response.Capabilities |= Capabilities.Encryption;
        }
        if (transportType == SMBTransportType.DirectTCPTransport)
        {
            response.Capabilities |= Capabilities.LargeMTU;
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

    /// <summary>
    /// [MS-SMB2] 3.3.5.4 Reads the client's negotiate contexts, chooses the hash and the cipher, adds the server's
    /// contexts to the response, and starts the preauth integrity hash with the request.
    /// </summary>
    private static NTStatus Negotiate311(NegotiateRequest request, NegotiateResponse response, ConnectionState state)
    {
        List<PreAuthIntegrityCapabilities> preauthContexts = request.NegotiateContextList.OfType<PreAuthIntegrityCapabilities>().ToList();
        List<EncryptionCapabilities> encryptionContexts = request.NegotiateContextList.OfType<EncryptionCapabilities>().ToList();
        int signingContextCount = request.NegotiateContextList.Count(context => context.ContextType == NegotiateContextType.SMB2_SIGNING_CAPABILITIES);
        if (preauthContexts.Count != 1 || encryptionContexts.Count > 1 || signingContextCount > 1)
        {
            // [MS-SMB2] 3.3.5.4 One preauth integrity context is required, and no context type may be sent twice
            state.LogToServer(Severity.Verbose, "Negotiate failure: SMB 3.1.1 needs one preauth integrity context, and at most one encryption and one signing context");
            return NTStatus.STATUS_INVALID_PARAMETER;
        }
        if (!preauthContexts[0].HashAlgorithms.Contains(HashAlgorithm.SHA512))
        {
            state.LogToServer(Severity.Verbose, "Negotiate failure: the client does not offer SHA-512 for preauth integrity");
            return NTStatus.STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP;
        }
        if (request.ReceivedMessageBytes == null)
        {
            throw new InvalidOperationException("The bytes of the SMB 3.1.1 NEGOTIATE request were not kept");
        }

        PreAuthIntegrityCapabilities preauthResponse = new PreAuthIntegrityCapabilities();
        preauthResponse.HashAlgorithms.Add(HashAlgorithm.SHA512);
        // [MS-SMB2] 3.3.5.4 The salt is random; Windows sends 32 bytes
        preauthResponse.Salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        response.NegotiateContextList.Add(preauthResponse);

        if (encryptionContexts.Count == 1)
        {
            List<CipherAlgorithm> clientCiphers = encryptionContexts[0].Ciphers;
            CipherAlgorithm? cipher = null;
            foreach (CipherAlgorithm serverCipher in ServerCiphers)
            {
                if (clientCiphers.Contains(serverCipher) && SMB2Cipher.IsSupported(serverCipher))
                {
                    cipher = serverCipher;
                    break;
                }
            }
            state.Cipher = cipher;
            // [MS-SMB2] 3.3.5.4 The response names the cipher chosen, or 0 when there is none in common
            EncryptionCapabilities encryptionResponse = new EncryptionCapabilities();
            encryptionResponse.Ciphers.Add(cipher ?? 0);
            response.NegotiateContextList.Add(encryptionResponse);
        }

        // [MS-SMB2] 3.3.5.4 The hash starts as 64 zero bytes; the request is hashed in now, and the response once it
        // is written (see SMBServer.EnqueueResponseChain)
        state.PreauthIntegrityHashValue = SMB2Cryptography.ComputePreauthIntegrityHash(new byte[SMB2Cryptography.PreauthIntegrityHashLength], request.ReceivedMessageBytes);
        return NTStatus.STATUS_SUCCESS;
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
    /// or is not valid. Only "SMB 2.???" leads on to SMB 3; a client that lists only "SMB 2.002" cannot be served.</returns>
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
