/* Copyright (C) 2017-2022 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server.SMB2;

/// <summary>
/// Session Setup helper
/// </summary>
internal class SessionSetupHelper
{
    /// <param name="encryptData">
    /// [MS-SMB2] 3.3.1.5 EncryptData and RejectUnencryptedAccess: every session that is not a guest session is
    /// encrypted, and a client that cannot encrypt is refused
    /// </param>
    internal static SMB2Command GetSessionSetupResponse(SessionSetupRequest request, GSSProvider securityProvider, SMB2ConnectionState state, bool encryptData)
    {
        // [MS-SMB2] 3.3.5.5.3 SMB 3.1.1: each session setup request is hashed into the hash of its session setup,
        // which starts from the hash of the NEGOTIATE
        byte[]? sessionHash = null;
        if (state.Dialect == SMBDialect.SMB311)
        {
            byte[]? previousHash = (request.Header.SessionID == 0) ? state.PreauthIntegrityHashValue : state.GetPreauthSessionHash(request.Header.SessionID);
            if (previousHash == null || request.ReceivedMessageBytes == null)
            {
                // A session setup that the server did not start, or one already finished
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_USER_SESSION_DELETED);
            }
            sessionHash = SMB2Cryptography.ComputePreauthIntegrityHash(previousHash, request.ReceivedMessageBytes);
        }

        SMB2Command result = GetSessionSetupResponse(request, securityProvider, state, encryptData, sessionHash);
        if (sessionHash != null)
        {
            if (result.Header.Status == NTStatus.STATUS_MORE_PROCESSING_REQUIRED)
            {
                // The response is hashed in once it is written (see SMBServer.EnqueueResponseChain)
                state.SetPreauthSessionHash(result.Header.SessionID, sessionHash);
            }
            else if (request.Header.SessionID != 0)
            {
                // The session setup is over, whether it succeeded or failed
                state.RemovePreauthSessionHash(request.Header.SessionID);
            }
        }
        return result;
    }

    private static SMB2Command GetSessionSetupResponse(SessionSetupRequest request, GSSProvider securityProvider, SMB2ConnectionState state, bool encryptData, byte[]? sessionHash)
    {
        // [MS-SMB2] Windows [..] will also accept raw Kerberos messages and implicit NTLM messages as part of GSS authentication.
        SessionSetupResponse response = new SessionSetupResponse();
        byte[]? outputToken;
        NTStatus status = securityProvider.AcceptSecurityContext(ref state.AuthenticationContext, request.SecurityBuffer, out outputToken);
        if (status != NTStatus.STATUS_SUCCESS && status != NTStatus.SEC_I_CONTINUE_NEEDED)
        {
            string? userName = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.UserName) as string;
            string? domainName = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.DomainName) as string;
            string? machineName = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.MachineName) as string;
            string? osVersion = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.OSVersion) as string;
            state.LogToServer(Severity.Information, "Session Setup: User '{0}' failed authentication (Domain: '{1}', Workstation: '{2}', OS version: '{3}'), NTStatus: {4}", userName, domainName, machineName, osVersion, status);
            return new ErrorResponse(request.CommandName, status);
        }

        if (outputToken != null)
        {
            response.SecurityBuffer = outputToken;
        }

        // According to [MS-SMB2] 3.3.5.5.3, response.Header.SessionID must be allocated if the server returns STATUS_MORE_PROCESSING_REQUIRED
        ulong sessionID = request.Header.SessionID;
        if (sessionID == 0)
        {
            ulong? allocatedSessionID = state.AllocateSessionID();
            if (!allocatedSessionID.HasValue)
            {
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_TOO_MANY_SESSIONS);
            }
            sessionID = allocatedSessionID.Value;
            response.Header.SessionID = allocatedSessionID.Value;
        }
        else if (state.GetSession(sessionID) != null)
        {
            // We already have an established session associated with this sessionID, the client is in violation
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_REQUEST_NOT_ACCEPTED);
        }

        if (status == NTStatus.SEC_I_CONTINUE_NEEDED)
        {
            response.Header.Status = NTStatus.STATUS_MORE_PROCESSING_REQUIRED;
        }
        else // status == STATUS_SUCCESS
        {
            string? userName = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.UserName) as string;
            string? domainName = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.DomainName) as string;
            string? machineName = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.MachineName) as string;
            string? osVersion = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.OSVersion) as string;
            byte[]? sessionKey = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.SessionKey) as byte[];
            object? accessToken = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.AccessToken);
            bool? isGuest = securityProvider.GetContextAttribute(state.AuthenticationContext, GSSAttributeName.IsGuest) as bool?;

            if (sessionKey != null && sessionKey.Length > 16)
            {
                // [MS-SMB2] 3.3.1.8 SessionKey MUST be set to the first 16 bytes of the cryptographic key queried from the GSS protocol for this authenticated context.
                sessionKey = ByteReader.ReadBytes(sessionKey, 0, 16);
            }

            if (!isGuest.HasValue || !isGuest.Value)
            {
                state.LogToServer(Severity.Information, "Session Setup: User '{0}' authenticated successfully (Domain: '{1}', Workstation: '{2}', OS version: '{3}').", userName, domainName, machineName, osVersion);
                if (userName == null || sessionKey == null)
                {
                    // A logon that is not a guest logon always has a user name and a session key, the signing key is made from it.
                    throw new InvalidOperationException("The security provider authenticated a user without a user name or session key");
                }
                SMB2Dialect smb2Dialect = SMBServer.ToSMB2Dialect(state.Dialect);
                byte[] signingKey = SMB2Cryptography.GenerateSigningKey(sessionKey, smb2Dialect, sessionHash);
                // [MS-SMB2] 3.3.5.5.3 The encryption keys are made when the client can encrypt
                SMB2Cipher? encryptor = null;
                SMB2Cipher? decryptor = null;
                if (state.Cipher.HasValue)
                {
                    encryptor = new SMB2Cipher(state.Cipher.Value, SMB2Cryptography.GenerateServerToClientCipherKey(sessionKey, smb2Dialect, sessionHash));
                    decryptor = new SMB2Cipher(state.Cipher.Value, SMB2Cryptography.GenerateClientToServerCipherKey(sessionKey, smb2Dialect, sessionHash));
                }
                // [MS-SMB2] 3.3.5.5.3 The server requires signing (RequireMessageSigning), so every session that is not a
                // guest session is signed, whatever the client asked for. When it encrypts every session (EncryptData),
                // the session is encrypted instead.
                bool signingRequired = true;
                if (encryptData)
                {
                    if (encryptor == null)
                    {
                        state.LogToServer(Severity.Information, "Session Setup: User '{0}' refused: the server encrypts every session, and the client cannot encrypt (Workstation: '{1}', OS version: '{2}').", userName, machineName, osVersion);
                        return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
                    }
                    response.SessionFlags = SessionFlags.EncryptData;
                    signingRequired = false;
                }
                state.CreateSession(sessionID, userName, machineName, sessionKey, accessToken, signingRequired, signingKey, encryptor, decryptor, encryptData);
            }
            else
            {
                state.LogToServer(Severity.Information, "Session Setup: User '{0}' failed authentication (Domain: '{1}', Workstation: '{2}', OS version: '{3}'), logged in as guest.", userName, domainName, machineName, osVersion);
                // [MS-SMB2] 3.3.5.5.3 A guest session is neither signed nor encrypted
                state.CreateSession(sessionID, "Guest", machineName, sessionKey, accessToken, false, null, null, null, false);
                response.SessionFlags = SessionFlags.IsGuest;
            }
        }
        return response;
    }
}
