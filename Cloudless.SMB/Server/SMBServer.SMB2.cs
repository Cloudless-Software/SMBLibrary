/* Copyright (C) 2017-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.NetBios;
using Cloudless.SMB.Server.SMB2;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

public partial class SMBServer
{
    /// <summary>
    /// [MS-SMB2] 3.3.5.3 Before a dialect is negotiated, the only request accepted is a NEGOTIATE on its own. It is
    /// answered on the receive thread, as the connection state it creates is needed for the next packet.
    /// </summary>
    private void ProcessNegotiateRequest(List<SMB2Command> requestChain, ref ConnectionState state)
    {
        if (requestChain.Count != 1 || requestChain[0] is not NegotiateRequest request)
        {
            // [MS-SMB2] If the request being received is not an SMB2 NEGOTIATE Request [..]
            // and Connection.NegotiateDialect is 0xFFFF or 0x02FF, the server MUST
            // disconnect the connection.
            state.LogToServer(Severity.Debug, "Invalid Connection State for command {0}", requestChain[0].CommandName.ToString());
            m_connectionManager.ReleaseConnection(state);
            return;
        }

        if (request.Header.IsSigned)
        {
            // [MS-SMB2] 3.3.5.2.4 If the request is an SMB2 NEGOTIATE with SMB2_FLAGS_SIGNED set, the server MUST fail
            // the request with STATUS_INVALID_PARAMETER.
            state.LogToServer(Severity.Verbose, "Rejected signed NEGOTIATE request");
            ErrorResponse errorResponse = new ErrorResponse(request.CommandName, NTStatus.STATUS_INVALID_PARAMETER);
            UpdateSMB2Header(errorResponse, request, state);
            EnqueueResponse(state, errorResponse);
            return;
        }

        SMB2Command response = NegotiateHelper.GetNegotiateResponse(request, m_securityProvider, state, m_transport, m_serverGuid, m_serverStartTime);
        if (state.Dialect != SMBDialect.NotSet)
        {
            state = new SMB2ConnectionState(state);
            m_connectionManager.AddConnection(state);
        }
        UpdateSMB2Header(response, request, state);
        EnqueueResponse(state, response);
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.2.4 and 3.3.5.2.9 Checks every request in the chain, while its bytes are still in the receive
    /// buffer. A request whose signature is wrong, that is not signed on a session that must be signed, or that is not
    /// encrypted on a session that must be encrypted, is failed when its turn comes, with the status set here.
    /// An encrypted request was already checked when it was decrypted.
    /// </summary>
    private static void CheckRequests(ReadOnlySpan<byte> message, List<SMB2Command> requestChain, SMB2ConnectionState state, bool isEncrypted)
    {
        if (isEncrypted)
        {
            foreach (SMB2Command request in requestChain)
            {
                request.IsEncrypted = true;
            }
            return;
        }
        int offset = 0;
        ulong previousSessionID = 0;
        foreach (SMB2Command request in requestChain)
        {
            // Each request is signed from its header to the next request's header (padding included), or to the end
            int length = (request.Header.NextCommand != 0) ? (int)request.Header.NextCommand : message.Length - offset;
            ulong sessionID = request.Header.SessionID;
            if (request.Header.IsRelatedOperations && sessionID == UInt64.MaxValue)
            {
                // [MS-SMB2] 3.3.5.2.7.2 A related request uses the session of the request before it
                sessionID = previousSessionID;
            }
            previousSessionID = sessionID;
            ReadOnlySpan<byte> requestBytes = message.Slice(offset, length);
            request.SecurityCheckStatus = GetSecurityCheckStatus(requestBytes, request, sessionID, state);
            if (state.Dialect == SMBDialect.SMB311 && request is SessionSetupRequest)
            {
                // [MS-SMB2] 3.3.5.5.3 Hashed into the hash of the session setup
                request.ReceivedMessageBytes = requestBytes.ToArray();
            }
            offset += length;
        }
    }

    private static NTStatus GetSecurityCheckStatus(ReadOnlySpan<byte> messageBytes, SMB2Command request, ulong sessionID, SMB2ConnectionState state)
    {
        SMB2Session? session = (sessionID != 0) ? state.GetSession(sessionID) : null;
        if (session != null && session.EncryptData)
        {
            // [MS-SMB2] 3.3.5.2.9 If Session.EncryptData is TRUE and Request.IsEncrypted is FALSE, the server MUST fail
            // the request with STATUS_ACCESS_DENIED
            return NTStatus.STATUS_ACCESS_DENIED;
        }
        if (request.Header.IsSigned)
        {
            if (session == null)
            {
                return NTStatus.STATUS_USER_SESSION_DELETED;
            }
            if (session.SigningKey == null)
            {
                // A guest session has no signing key
                return NTStatus.STATUS_NOT_SUPPORTED;
            }
            if (!SMB2Cryptography.VerifySignature(messageBytes, ToSMB2Dialect(state.Dialect), session.SigningKey))
            {
                return NTStatus.STATUS_ACCESS_DENIED;
            }
            return NTStatus.STATUS_SUCCESS;
        }

        if (session != null && session.SigningRequired)
        {
            return NTStatus.STATUS_ACCESS_DENIED;
        }
        return NTStatus.STATUS_SUCCESS;
    }

    private async Task ProcessSMB2RequestChainAsync(QueuedRequestChain requestChain, SMB2ConnectionState state)
    {
        try
        {
            await ProcessSMB2RequestChainCommandsAsync(requestChain.Requests, state, requestChain.CancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // Write requests hold their data in pooled buffers, which the file store must not keep
            foreach (SMB2Command request in requestChain.Requests)
            {
                if (request is WriteRequest writeRequest)
                {
                    writeRequest.ReturnPooledBuffer();
                }
            }
        }
    }

    private async Task ProcessSMB2RequestChainCommandsAsync(List<SMB2Command> requestChain, SMB2ConnectionState state, CancellationToken cancellationToken)
    {
        List<SMB2Command> responseChain = new List<SMB2Command>();
        FileID? fileID = null;
        NTStatus? fileIDStatus = null;
        foreach (SMB2Command request in requestChain)
        {
            SMB2Command? response;
            if (request.Header.IsRelatedOperations && RequestContainsFileID(request))
            {
                if (fileIDStatus != null && fileIDStatus != NTStatus.STATUS_SUCCESS && fileIDStatus != NTStatus.STATUS_BUFFER_OVERFLOW)
                {
                    // [MS-SMB2] When the current request requires a FileId and the previous request either contains
                    // or generates a FileId, if the previous request fails with an error, the server SHOULD fail the
                    // current request with the same error code returned by the previous request.
                    state.LogToServer(Severity.Verbose, "Compunded related request {0} failed because FileId generation failed.", request.CommandName);
                    response = new ErrorResponse(request.CommandName, fileIDStatus.Value);
                }
                else if (fileID.HasValue)
                {
                    SetRequestFileID(request, fileID.Value);
                    response = await ProcessSMB2CommandAsync(request, state, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    // [MS-SMB2] When the current request requires a FileId, and if the previous request neither contains
                    // nor generates a FileId, the server MUST fail the compounded request with STATUS_INVALID_PARAMETER.
                    state.LogToServer(Severity.Verbose, "Compunded related request {0} failed, the previous request neither contains nor generates a FileId.", request.CommandName);
                    response = new ErrorResponse(request.CommandName, NTStatus.STATUS_INVALID_PARAMETER);
                }
            }
            else
            {
                fileID = GetRequestFileID(request);
                response = await ProcessSMB2CommandAsync(request, state, cancellationToken).ConfigureAwait(false);
            }

            if (state.IsReleased)
            {
                // The command disconnected the client: the rest of the chain is not processed and nothing is sent.
                return;
            }

            if (response != null)
            {
                UpdateSMB2Header(response, request, state);
                responseChain.Add(response);
                if (GeneratesFileID(response))
                {
                    fileID = GetResponseFileID(response);
                    fileIDStatus = response.Header.Status;
                }
                else if (RequestContainsFileID(request))
                {
                    fileIDStatus = response.Header.Status;
                }
            }
        }
        if (responseChain.Count > 0)
        {
            EnqueueResponseChain(state, responseChain);
            foreach (SMB2Command response in responseChain)
            {
                if (response.Header.IsAsync && response.Header.Status == NTStatus.STATUS_PENDING)
                {
                    // The request's final response may now follow
                    state.GetAsyncContext(response.Header.AsyncID)?.SetInterimResponseQueued();
                }
            }
        }
    }

    /// <summary>
    /// May return null
    /// </summary>
    /// <param name="cancellationToken">Cancelled by SMB2 CANCEL for the request, and when the connection closes</param>
    private async ValueTask<SMB2Command?> ProcessSMB2CommandAsync(SMB2Command command, SMB2ConnectionState state, CancellationToken cancellationToken)
    {
        if (command.SecurityCheckStatus != NTStatus.STATUS_SUCCESS)
        {
            state.LogToServer(Severity.Warning, "{0} refused, it is not signed or encrypted as its session requires: {1}. (SessionID: {2}, MessageID: {3})", command.CommandName, command.SecurityCheckStatus, command.Header.SessionID, command.Header.MessageID);
            // [MS-SMB2] 3.3.5.16 A CANCEL gets no response
            return (command is CancelRequest) ? null : new ErrorResponse(command.CommandName, command.SecurityCheckStatus);
        }
        if (cancellationToken.IsCancellationRequested)
        {
            // Cancelled while it waited in its lane
            return new ErrorResponse(command.CommandName, NTStatus.STATUS_CANCELLED);
        }
        try
        {
            return await DispatchSMB2CommandAsync(command, state, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // [MS-SMB2] 3.3.5.16 If the target request is successfully canceled, the target request MUST be failed
            // [..] with the status field of the SMB2 header set to STATUS_CANCELLED.
            state.LogToServer(Severity.Verbose, "{0} cancelled. (MessageID: {1})", command.CommandName, command.Header.MessageID);
            return new ErrorResponse(command.CommandName, NTStatus.STATUS_CANCELLED);
        }
    }

    private async ValueTask<SMB2Command?> DispatchSMB2CommandAsync(SMB2Command command, SMB2ConnectionState state, CancellationToken cancellationToken)
    {
        if (command is NegotiateRequest)
        {
            // [MS-SMB2] If Connection.NegotiateDialect is 0x0202, 0x0210, 0x0300, 0x0302, or 0x0311,
            // the server MUST disconnect the connection.
            state.LogToServer(Severity.Debug, "Rejecting NegotiateRequest. NegotiateDialect is already set");
            m_connectionManager.ReleaseConnection(state);
            return null;
        }
        else if (command is SessionSetupRequest)
        {
            return SessionSetupHelper.GetSessionSetupResponse((SessionSetupRequest)command, m_securityProvider, state, EncryptData);
        }
        else if (command is EchoRequest)
        {
            return new EchoResponse();
        }
        else if (command is CancelRequest)
        {
            // A CANCEL on its own is handled as soon as it is received. This one came in a compound request.
            CancelHelper.CancelRequest((CancelRequest)command, state);
            return null;
        }

        SMB2Session? session = state.GetSession(command.Header.SessionID);
        if (session == null)
        {
            return new ErrorResponse(command.CommandName, NTStatus.STATUS_USER_SESSION_DELETED);
        }

        if (command is TreeConnectRequest)
        {
            return TreeConnectHelper.GetTreeConnectResponse((TreeConnectRequest)command, state, m_services, m_shares, session);
        }
        else if (command is LogoffRequest)
        {
            state.LogToServer(Severity.Information, "Logoff: User '{0}' logged off. (SessionID: {1})", session.UserName, command.Header.SessionID);
            m_securityProvider.DeleteSecurityContext(ref session.SecurityContext.AuthenticationContext);
            await state.RemoveSessionAsync(command.Header.SessionID).ConfigureAwait(false);
            // The session is gone, but its last response is signed or encrypted like the ones before it
            LogoffResponse logoffResponse = new LogoffResponse();
            logoffResponse.EndedSession = session;
            return logoffResponse;
        }
        else if (command.Header.IsAsync)
        {
            // Only a CANCEL may use an ASYNC header, and a TreeID is not present in one
            return new ErrorResponse(command.CommandName, NTStatus.STATUS_NOT_SUPPORTED);
        }

        ISMBShare? share = session.GetConnectedTree(command.Header.TreeID);
        if (share == null)
        {
            state.LogToServer(Severity.Verbose, "{0} failed. Invalid TreeID (SessionID: {1}, TreeID: {2}).", command.CommandName, command.Header.SessionID, command.Header.TreeID);
            return new ErrorResponse(command.CommandName, NTStatus.STATUS_NETWORK_NAME_DELETED);
        }

        if (command is TreeDisconnectRequest)
        {
            return await TreeConnectHelper.GetTreeDisconnectResponseAsync((TreeDisconnectRequest)command, share, state, session).ConfigureAwait(false);
        }
        else if (command is CreateRequest)
        {
            return await CreateHelper.GetCreateResponseAsync((CreateRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is QueryInfoRequest)
        {
            return await QueryInfoHelper.GetQueryInfoResponseAsync((QueryInfoRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is SetInfoRequest)
        {
            return await SetInfoHelper.GetSetInfoResponseAsync((SetInfoRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is QueryDirectoryRequest)
        {
            return await QueryDirectoryHelper.GetQueryDirectoryResponseAsync((QueryDirectoryRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is ReadRequest)
        {
            return await ReadWriteResponseHelper.GetReadResponseAsync((ReadRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is WriteRequest)
        {
            return await ReadWriteResponseHelper.GetWriteResponseAsync((WriteRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is LockRequest)
        {
            return await LockHelper.GetLockResponseAsync((LockRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is FlushRequest)
        {
            return await ReadWriteResponseHelper.GetFlushResponseAsync((FlushRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is CloseRequest)
        {
            return await CloseHelper.GetCloseResponseAsync((CloseRequest)command, share, state, session).ConfigureAwait(false);
        }
        else if (command is IOCtlRequest)
        {
            return await IOCtlHelper.GetIOCtlResponseAsync((IOCtlRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }
        else if (command is ChangeNotifyRequest)
        {
            return await ChangeNotifyHelper.GetChangeNotifyResponseAsync((ChangeNotifyRequest)command, share, state, session, cancellationToken).ConfigureAwait(false);
        }

        return new ErrorResponse(command.CommandName, NTStatus.STATUS_NOT_SUPPORTED);
    }
    internal static void EnqueueResponse(ConnectionState state, SMB2Command response)
    {
        List<SMB2Command> responseChain = new List<SMB2Command>();
        responseChain.Add(response);
        EnqueueResponseChain(state, responseChain);
    }

    private static void EnqueueResponseChain(ConnectionState state, List<SMB2Command> responseChain)
    {
        // Note: multiple sessions MAY be multiplexed on the same connection, so theoretically
        // we could have compounding unrelated requests from different sessions.
        // In practice however this is not a real problem.
        ulong sessionID = responseChain[0].Header.SessionID;
        SMB2Session? session = null;
        if (state is SMB2ConnectionState smb2State && sessionID != 0)
        {
            session = responseChain[0].EndedSession ?? smb2State.GetSession(sessionID);
        }
        bool encrypt = responseChain.Exists(response => response.IsEncrypted);
        // [MS-SMB2] 3.3.4.1.4 An encrypted response is not signed: the encryption protects it
        byte[]? signingKey = encrypt ? null : session?.SigningKey;

        SMB2Dialect smb2Dialect = (signingKey != null) ? ToSMB2Dialect(state.Dialect) : SMB2Dialect.SMB2xx;
        // The chain is written into a pooled buffer, which the sender thread gives back once the packet is sent
        PooledSessionMessagePacket packet = new PooledSessionMessagePacket(SMB2Command.GetCommandChainLength(responseChain));
        try
        {
            SMB2Command.WriteCommandChain(responseChain, packet.MessageBuffer, signingKey, smb2Dialect);
        }
        catch
        {
            packet.ReturnBuffer();
            throw;
        }
        finally
        {
            // Read responses hold their data in pooled buffers, which are copied into the packet
            foreach (SMB2Command response in responseChain)
            {
                if (response is ReadResponse readResponse)
                {
                    readResponse.ReturnPooledBuffer();
                }
            }
        }

        if (encrypt)
        {
            SMB2Cipher? encryptor = session?.Encryptor;
            if (encryptor == null)
            {
                // The session ended while the request was processed. The response is not sent unencrypted instead.
                packet.ReturnBuffer();
                state.LogToServer(Severity.Verbose, "SMB2 response chain dropped, its session ended: First response: {0}, SessionID: {1}", responseChain[0].CommandName.ToString(), sessionID);
                return;
            }
            PooledSessionMessagePacket encryptedPacket = new PooledSessionMessagePacket(SMB2Cipher.GetEncryptedLength(packet.MessageLength));
            try
            {
                encryptor.Encrypt(packet.MessageBuffer.AsSpan(0, packet.MessageLength), sessionID, encryptedPacket.MessageBuffer.AsSpan(0, encryptedPacket.MessageLength));
            }
            catch
            {
                encryptedPacket.ReturnBuffer();
                throw;
            }
            finally
            {
                packet.ReturnBuffer();
            }
            packet = encryptedPacket;
        }
        else if (state.Dialect == SMBDialect.SMB311)
        {
            UpdatePreauthIntegrityHash(state, responseChain[0], packet.MessageBuffer.AsSpan(0, packet.MessageLength));
        }
        state.SendQueue.Enqueue(packet);
        state.LogToServer(Severity.Verbose, "SMB2 response chain queued: Response count: {0}, First response: {1}, Packet length: {2}", responseChain.Count, responseChain[0].CommandName.ToString(), packet.Length);
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.4 and 3.3.5.5.3 SMB 3.1.1: the NEGOTIATE response is hashed into the hash of the connection, and
    /// a SESSION_SETUP response that asks for more processing into the hash of its session setup.
    /// </summary>
    private static void UpdatePreauthIntegrityHash(ConnectionState state, SMB2Command response, ReadOnlySpan<byte> messageBytes)
    {
        if (response is NegotiateResponse)
        {
            byte[] previousHash = state.PreauthIntegrityHashValue ?? throw new InvalidOperationException("The SMB 3.1.1 NEGOTIATE request was not hashed");
            state.PreauthIntegrityHashValue = SMB2Cryptography.ComputePreauthIntegrityHash(previousHash, messageBytes);
        }
        else if (response is SessionSetupResponse && response.Header.Status == NTStatus.STATUS_MORE_PROCESSING_REQUIRED && state is SMB2ConnectionState smb2State)
        {
            ulong sessionID = response.Header.SessionID;
            byte[] previousHash = smb2State.GetPreauthSessionHash(sessionID) ?? throw new InvalidOperationException("The SMB 3.1.1 SESSION_SETUP request was not hashed");
            smb2State.SetPreauthSessionHash(sessionID, SMB2Cryptography.ComputePreauthIntegrityHash(previousHash, messageBytes));
        }
    }
    internal static SMB2Dialect ToSMB2Dialect(SMBDialect smbDialect)
    {
        switch (smbDialect)
        {
            case SMBDialect.SMB300:
                return SMB2Dialect.SMB300;
            case SMBDialect.SMB311:
                return SMB2Dialect.SMB311;
            default:
                throw new ArgumentException("Unsupported SMB2 Dialect: " + smbDialect.ToString());
        }
    }

    private static void UpdateSMB2Header(SMB2Command response, SMB2Command request, ConnectionState state)
    {
        response.Header.MessageID = request.Header.MessageID;
        response.Header.CreditCharge = request.Header.CreditCharge;
        response.Header.Credits = Math.Max((ushort)1, request.Header.Credits);
        response.Header.IsRelatedOperations = request.Header.IsRelatedOperations;
        response.Header.Reserved = request.Header.Reserved;
        if (response.Header.SessionID == 0)
        {
            response.Header.SessionID = request.Header.SessionID;
        }
        if (response.Header.TreeID == 0)
        {
            response.Header.TreeID = request.Header.TreeID;
        }
        SMB2Session? session = response.EndedSession;
        if (session == null && state is SMB2ConnectionState smb2State)
        {
            session = smb2State.GetSession(response.Header.SessionID);
        }
        // [MS-SMB2] 3.3.4.1.4 The response to an encrypted request is encrypted, and on a session that must be
        // encrypted, every response but those of the NEGOTIATE and the session setup is
        response.IsEncrypted = request.IsEncrypted ||
                               (session != null && session.EncryptData && response.CommandName != SMB2CommandName.Negotiate && response.CommandName != SMB2CommandName.SessionSetup);
        bool signingRequired = (session != null && session.SigningRequired);
        // [MS-SMB2] 3.3.5.5.3 The final SESSION_SETUP response of a session that is not a guest session MUST be signed,
        // also when the session is to be encrypted instead (for SMB 3.1.1 this shows the client that the NEGOTIATE was
        // not changed on the way)
        bool isFinalSessionSetupResponse = response is SessionSetupResponse && response.Header.Status == NTStatus.STATUS_SUCCESS && session?.SigningKey != null;
        // [MS-SMB2] The server SHOULD sign the message [..] if the request was signed by the client,
        // and the response is not an interim response to an asynchronously processed request.
        bool isInterimResponse = (response.Header.IsAsync && response.Header.Status == NTStatus.STATUS_PENDING);
        response.Header.IsSigned = (request.Header.IsSigned || signingRequired || isFinalSessionSetupResponse) && !isInterimResponse && !response.IsEncrypted;
    }
    private static bool RequestContainsFileID(SMB2Command command)
    {
        return (command is ChangeNotifyRequest ||
                command is CloseRequest ||
                command is FlushRequest ||
                command is IOCtlRequest ||
                command is LockRequest ||
                command is QueryDirectoryRequest ||
                command is QueryInfoRequest ||
                command is ReadRequest ||
                command is SetInfoRequest ||
                command is WriteRequest);
    }

    private static FileID? GetRequestFileID(SMB2Command command)
    {
        if (command is ChangeNotifyRequest)
        {
            return ((ChangeNotifyRequest)command).FileId;
        }
        else if (command is CloseRequest)
        {
            return ((CloseRequest)command).FileId;
        }
        else if (command is FlushRequest)
        {
            return ((FlushRequest)command).FileId;
        }
        else if (command is IOCtlRequest)
        {
            return ((IOCtlRequest)command).FileId;
        }
        else if (command is LockRequest)
        {
            return ((LockRequest)command).FileId;
        }
        else if (command is QueryDirectoryRequest)
        {
            return ((QueryDirectoryRequest)command).FileId;
        }
        else if (command is QueryInfoRequest)
        {
            return ((QueryInfoRequest)command).FileId;
        }
        else if (command is ReadRequest)
        {
            return ((ReadRequest)command).FileId;
        }
        else if (command is SetInfoRequest)
        {
            return ((SetInfoRequest)command).FileId;
        }
        else if (command is WriteRequest)
        {
            return ((WriteRequest)command).FileId;
        }
        return null;
    }

    private static void SetRequestFileID(SMB2Command command, FileID fileID)
    {
        if (command is ChangeNotifyRequest)
        {
            ((ChangeNotifyRequest)command).FileId = fileID;
        }
        else if (command is CloseRequest)
        {
            ((CloseRequest)command).FileId = fileID;
        }
        else if (command is FlushRequest)
        {
            ((FlushRequest)command).FileId = fileID;
        }
        else if (command is IOCtlRequest)
        {
            ((IOCtlRequest)command).FileId = fileID;
        }
        else if (command is LockRequest)
        {
            ((LockRequest)command).FileId = fileID;
        }
        else if (command is QueryDirectoryRequest)
        {
            ((QueryDirectoryRequest)command).FileId = fileID;
        }
        else if (command is QueryInfoRequest)
        {
            ((QueryInfoRequest)command).FileId = fileID;
        }
        else if (command is ReadRequest)
        {
            ((ReadRequest)command).FileId = fileID;
        }
        else if (command is SetInfoRequest)
        {
            ((SetInfoRequest)command).FileId = fileID;
        }
        else if (command is WriteRequest)
        {
            ((WriteRequest)command).FileId = fileID;
        }
    }

    private static bool GeneratesFileID(SMB2Command command)
    {
        return (command.CommandName == SMB2CommandName.Create ||
                command.CommandName == SMB2CommandName.IOCtl);
    }

    private static FileID? GetResponseFileID(SMB2Command command)
    {
        if (command is CreateResponse)
        {
            return ((CreateResponse)command).FileId;
        }
        else if (command is IOCtlResponse)
        {
            return ((IOCtlResponse)command).FileId;
        }
        return null;
    }
}
