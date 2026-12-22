/* Copyright (C) 2017-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Client.Authentication;
using Cloudless.SMB.Client.DFS;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Client;

/// <remarks>
/// Requests may be sent from several threads at once. Each waits for its own reply without holding a thread, and a
/// reply wakes its caller as soon as it arrives.
/// </remarks>
public class SMB2Client : ISMBClient
{
    public static readonly int NetBiosOverTCPPort = 139;
    public static readonly int DirectTCPPort = 445;

    public static readonly uint ClientMaxTransactSize = 1048576;
    public static readonly uint ClientMaxReadSize = 1048576;
    public static readonly uint ClientMaxWriteSize = 1048576;
    // Enough for 8 requests of 1 MB at once (16 credits each)
    private static readonly int DesiredCredits = 128;
    public static readonly int DefaultResponseTimeoutInMilliseconds = 5000;

    private string? m_serverName;
    private SMBTransportType m_transport;
    private volatile bool m_isConnected;
    private bool m_isLoggedIn;
    private bool m_requireSigning;
    private Socket? m_clientSocket;
    private ConnectionState? m_connectionState;
    private SMB2RequestTable? m_requests;
    private int m_responseTimeoutInMilliseconds;
    private bool m_resolveDfsNamespace = true;

    // Serializes what each request does in order: taking credits and a message ID, signing, and sending
    private readonly SemaphoreSlim m_sendLock = new SemaphoreSlim(1, 1);
    private TaskCompletionSource<SessionPacket>? m_sessionResponse;

    private ulong m_messageID = 0;
    private SMB2Dialect m_dialect;
    private bool m_signingRequired;
    private byte[]? m_signingKey;
    private bool m_encryptSessionData;
    // The cipher the connection encrypts with, or null when the server cannot encrypt
    private CipherAlgorithm? m_cipher;
    private SMB2Cipher? m_encryptor;
    private SMB2Cipher? m_decryptor;
    private uint m_maxTransactSize;
    private uint m_maxReadSize;
    private uint m_maxWriteSize;
    private ulong m_sessionID;
    private byte[]? m_securityBlob;
    private byte[]? m_sessionKey;
    // SMB 3.1.1: the hash of the NEGOTIATE request and response, which each session setup starts from
    private byte[]? m_connectionPreauthIntegrityHashValue;
    // SMB 3.1.1: the hash of the session setup in progress, from which its keys are made
    private byte[]? m_preauthIntegrityHashValue;
    private bool m_connectionSupportsMultiCredit = false;
    private IAuthenticationClient? m_authenticationClient;

    public SMB2Client() : this(DefaultResponseTimeoutInMilliseconds)
    {
    }

    public SMB2Client(int responseTimeoutInMilliseconds) : this(responseTimeoutInMilliseconds, true)
    {
    }

    /// <param name="responseTimeoutInMilliseconds">
    /// How long a request waits for its reply, and for the credits it needs. A request the server answers with
    /// STATUS_PENDING then waits for its final reply without a time limit.
    /// </param>
    /// <param name="resolveDfsNamespace">
    /// Request a DFS referral for a share before connecting to it, and tree connect to the
    /// namespace server the referral names. When false, every tree connect goes to the server
    /// this client is connected to. Referrals below a namespace root are followed either way.
    /// </param>
    public SMB2Client(int responseTimeoutInMilliseconds, bool resolveDfsNamespace)
    {
        m_responseTimeoutInMilliseconds = responseTimeoutInMilliseconds;
        m_resolveDfsNamespace = resolveDfsNamespace;
    }


    /// <param name="serverName">
    /// When a Windows Server host is using Failover Cluster and Cluster Shared Volumes, each of those CSV file shares is associated
    /// with a specific host name associated with the cluster and is not accessible using the node IP address or node host name.
    /// </param>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public async Task<bool> ConnectAsync(string serverName, SMBTransportType transport, CancellationToken cancellationToken)
    {
        m_serverName = serverName;
        IPAddress[] hostAddresses = await Dns.GetHostAddressesAsync(serverName, cancellationToken).ConfigureAwait(false);
        if (hostAddresses.Length == 0)
        {
            throw new Exception(String.Format("Cannot resolve host name {0} to an IP address", serverName));
        }
        IPAddress serverAddress = IPAddressHelper.SelectAddressPreferIPv4(hostAddresses);
        return await ConnectAsync(serverAddress, transport, cancellationToken).ConfigureAwait(false);
    }

    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public Task<bool> ConnectAsync(IPAddress serverAddress, SMBTransportType transport, CancellationToken cancellationToken)
    {
        int port = (transport == SMBTransportType.DirectTCPTransport ? DirectTCPPort : NetBiosOverTCPPort);
        return ConnectAsync(serverAddress, transport, port, cancellationToken);
    }

    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    protected internal async Task<bool> ConnectAsync(IPAddress serverAddress, SMBTransportType transport, int port, CancellationToken cancellationToken)
    {
        if (m_serverName == null)
        {
            m_serverName = serverAddress.ToString();
        }

        m_transport = transport;
        if (m_isConnected)
        {
            return true;
        }

        if (!await ConnectSocketAsync(serverAddress, port, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        try
        {
            if (transport == SMBTransportType.NetBiosOverTCP)
            {
                SessionRequestPacket sessionRequest = new SessionRequestPacket();
                sessionRequest.CalledName = NetBiosUtils.GetMSNetBiosName("*SMBSERVER", NetBiosSuffix.FileServerService);
                sessionRequest.CallingName = NetBiosUtils.GetMSNetBiosName(Environment.MachineName, NetBiosSuffix.WorkstationService);
                SessionPacket? sessionResponsePacket = await RequestSessionAsync(sessionRequest, cancellationToken).ConfigureAwait(false);
                if (!(sessionResponsePacket is PositiveSessionResponsePacket))
                {
                    CloseSocket();
                    if (!await ConnectSocketAsync(serverAddress, port, cancellationToken).ConfigureAwait(false))
                    {
                        return false;
                    }

                    string? serverName = await GetNetBiosServerNameAsync(serverAddress, cancellationToken).ConfigureAwait(false);
                    if (serverName == null)
                    {
                        CloseSocket();
                        return false;
                    }

                    sessionRequest.CalledName = serverName;
                    sessionResponsePacket = await RequestSessionAsync(sessionRequest, cancellationToken).ConfigureAwait(false);
                    if (!(sessionResponsePacket is PositiveSessionResponsePacket))
                    {
                        CloseSocket();
                        return false;
                    }
                }
            }

            if (!await NegotiateDialectAsync(cancellationToken).ConfigureAwait(false))
            {
                CloseSocket();
                return false;
            }
            m_isConnected = true;
            return true;
        }
        catch
        {
            CloseSocket();
            throw;
        }
    }

    /// <returns>The name of the server's file server service, or null when its NetBIOS name service does not say.</returns>
    protected virtual Task<string?> GetNetBiosServerNameAsync(IPAddress serverAddress, CancellationToken cancellationToken)
    {
        NameServiceClient nameServiceClient = new NameServiceClient(serverAddress);
        return nameServiceClient.GetServerNameAsync(TimeSpan.FromMilliseconds(m_responseTimeoutInMilliseconds), cancellationToken);
    }

    private string ServerName
    {
        get
        {
            return m_serverName ?? throw new InvalidOperationException("A connection must be successfully established first");
        }
    }

    private async Task<bool> ConnectSocketAsync(IPAddress serverAddress, int port, CancellationToken cancellationToken)
    {
        Socket socket = new Socket(serverAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(serverAddress, port, cancellationToken).ConfigureAwait(false);
        }
        catch (SocketException)
        {
            socket.Dispose();
            return false;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
        // Small requests are sent at once rather than held back to be combined with the next
        socket.NoDelay = true;

        ConnectionState state = new ConnectionState(socket);
        SMB2RequestTable requests = new SMB2RequestTable(1);
        m_clientSocket = socket;
        m_connectionState = state;
        m_requests = requests;
        m_messageID = 0;
        m_connectionSupportsMultiCredit = false;
        _ = ReceiveAsync(state, requests);
        return true;
    }

    /// <summary>
    /// Closes the connection. Every request still waiting for a reply ends with STATUS_CONNECTION_DISCONNECTED.
    /// </summary>
    public void Disconnect()
    {
        m_isConnected = false;
        CloseSocket();
        m_sessionID = 0;
        m_isLoggedIn = false;
        m_signingKey = null;
        m_encryptSessionData = false;
        m_encryptor = null;
        m_decryptor = null;
        m_sessionKey = null;
    }

    private void CloseSocket()
    {
        Socket? socket = m_clientSocket;
        if (socket == null)
        {
            return;
        }
        m_clientSocket = null;
        try
        {
            socket.Shutdown(SocketShutdown.Both);
        }
        catch (SocketException)
        {
            // Already closed by the other side
        }
        catch (ObjectDisposedException)
        {
        }
        socket.Close();
        // The receive loop also closes the table when it ends, but requests should not wait for that
        m_requests?.Close();
    }

    /// <returns>The server's answer, or null when none came in time.</returns>
    private async Task<SessionPacket?> RequestSessionAsync(SessionRequestPacket sessionRequest, CancellationToken cancellationToken)
    {
        TaskCompletionSource<SessionPacket> sessionResponse = new TaskCompletionSource<SessionPacket>(TaskCreationOptions.RunContinuationsAsynchronously);
        m_sessionResponse = sessionResponse;
        if (!await TrySendPacketAsync(sessionRequest).ConfigureAwait(false))
        {
            return null;
        }
        try
        {
            return await sessionResponse.Task.WaitAsync(TimeSpan.FromMilliseconds(m_responseTimeoutInMilliseconds), cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return null;
        }
    }

    private async Task<bool> NegotiateDialectAsync(CancellationToken cancellationToken)
    {
        NegotiateRequest request = new NegotiateRequest();
        request.SecurityMode = SecurityMode.SigningEnabled;
        request.Capabilities = Capabilities.Encryption;
        request.ClientGuid = Guid.NewGuid();
        request.ClientStartTime = DateTime.Now;
        // SMB 2.0.2 and 2.1 are not offered: they have no encryption
        request.Dialects.Add(SMB2Dialect.SMB300);
        request.Dialects.Add(SMB2Dialect.SMB302);
        request.Dialects.Add(SMB2Dialect.SMB311);
        request.NegotiateContextList = GetNegotiateContextList();
        // [MS-SMB2] 3.2.4.2.2.2 The hash starts as 64 zero bytes; the request and the response are hashed in as
        // they are sent and received
        m_preauthIntegrityHashValue = new byte[SMB2Cryptography.PreauthIntegrityHashLength];

        SMB2Command reply = await SendRequestAsync(request, false, false, null, cancellationToken).ConfigureAwait(false);
        if (reply is NegotiateResponse response && response.Header.Status == NTStatus.STATUS_SUCCESS)
        {
            // [MS-SMB2] 3.2.5.2 The server must pick one of the dialects that were offered
            if (!request.Dialects.Contains(response.DialectRevision))
            {
                Log("The server chose dialect " + response.DialectRevision.ToString() + ", which was not offered");
                return false;
            }
            m_dialect = response.DialectRevision;
            if (!TryReadNegotiatedCipher(response, out m_cipher))
            {
                return false;
            }
            m_connectionPreauthIntegrityHashValue = (m_dialect == SMB2Dialect.SMB311) ? m_preauthIntegrityHashValue : null;
            // [MS-SMB2] 3.3.5.7 If Connection.Dialect is "3.1.1" and Session.IsAnonymous and Session.IsGuest
            // are set to FALSE and the request is not signed or not encrypted, then the server MUST disconnect the connection.
            m_signingRequired = (response.SecurityMode & SecurityMode.SigningRequired) > 0 ||
                                response.DialectRevision == SMB2Dialect.SMB311;
            m_maxTransactSize = Math.Min(response.MaxTransactSize, ClientMaxTransactSize);
            m_maxReadSize = Math.Min(response.MaxReadSize, ClientMaxReadSize);
            m_maxWriteSize = Math.Min(response.MaxWriteSize, ClientMaxWriteSize);
            m_securityBlob = response.SecurityBuffer;
            return true;
        }
        return false;
    }


    public Task<NTStatus> LoginAsync(string domainName, string userName, string password, CancellationToken cancellationToken)
    {
        return LoginAsync(domainName, userName, password, AuthenticationMethod.NTLMv2, cancellationToken);
    }

    public Task<NTStatus> LoginAsync(string domainName, string userName, string password, AuthenticationMethod authenticationMethod, CancellationToken cancellationToken)
    {
        string spn = CreateSpn(ServerName);
        NTLMAuthenticationClient authenticationClient = new NTLMAuthenticationClient(domainName, userName, password, spn, authenticationMethod);
        return LoginAsync(authenticationClient, cancellationToken);
    }

    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public async Task<NTStatus> LoginAsync(IAuthenticationClient authenticationClient, CancellationToken cancellationToken)
    {
        if (!m_isConnected)
        {
            throw new InvalidOperationException("A connection must be successfully established before attempting login");
        }

        if (m_requireSigning)
        {
            // A guest session cannot be signed, so the session setup below refuses one
            m_signingRequired = true;
        }

        // [MS-SMB2] 3.2.5.3.1 Each session setup hashes its messages from the hash of the NEGOTIATE
        m_preauthIntegrityHashValue = m_connectionPreauthIntegrityHashValue;

        // NegotiateDialect set the security blob before the connection was marked as established
        byte[]? negotiateMessage = authenticationClient.InitializeSecurityContext(m_securityBlob!);
        if (negotiateMessage == null)
        {
            return NTStatus.SEC_E_INVALID_TOKEN;
        }

        SessionSetupRequest request = new SessionSetupRequest();
        request.SecurityMode = SecurityMode.SigningEnabled;
        request.SecurityBuffer = negotiateMessage;
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        while (response is SessionSetupResponse sessionSetupResponse && response.Header.Status == NTStatus.STATUS_MORE_PROCESSING_REQUIRED)
        {
            byte[]? authenticateMessage = authenticationClient.InitializeSecurityContext(sessionSetupResponse.SecurityBuffer);
            if (authenticateMessage == null)
            {
                return NTStatus.SEC_E_INVALID_TOKEN;
            }

            m_sessionID = response.Header.SessionID;
            request = new SessionSetupRequest();
            request.SecurityMode = SecurityMode.SigningEnabled;
            request.SecurityBuffer = authenticateMessage;
            response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        }

        if (response is ErrorResponse)
        {
            return response.Header.Status;
        }
        else if (response is SessionSetupResponse finalSessionSetupResponse)
        {
            if (response.Header.Status != NTStatus.STATUS_SUCCESS)
            {
                return response.Header.Status;
            }
            m_sessionID = response.Header.SessionID;
            byte[] sessionKey = authenticationClient.GetSessionKey();
            SessionFlags sessionFlags = finalSessionSetupResponse.SessionFlags;
            bool isGuest = (sessionFlags & SessionFlags.IsGuest) > 0;
            if (isGuest)
            {
                if (m_requireSigning)
                {
                    // A guest session cannot be signed
                    Log("The server logged on as a guest, which cannot be signed");
                    return NTStatus.STATUS_ACCESS_DENIED;
                }
                // [MS-SMB2] 3.2.5.3.1 If the SMB2_SESSION_FLAG_IS_GUEST bit is set in the SessionFlags field of the SMB2
                // SESSION_SETUP Response and if RequireMessageSigning is FALSE, Session.SigningRequired MUST be set to FALSE.
                m_signingRequired = false;
            }
            else
            {
                byte[] signingKey = SMB2Cryptography.GenerateSigningKey(sessionKey, m_dialect, m_preauthIntegrityHashValue);
                // [MS-SMB2] 3.2.5.3.1 The final response of a session that is not a guest session is signed. For SMB
                // 3.1.1 the key is made from the hash of every message of the NEGOTIATE and the session setup, so a
                // correct signature shows that no one changed them on the way (such as to take encryption away).
                bool mustBeSigned = (m_dialect == SMB2Dialect.SMB311) || m_signingRequired;
                if (finalSessionSetupResponse.ReceivedMessageBytes == null ||
                    (mustBeSigned && !finalSessionSetupResponse.Header.IsSigned) ||
                    (finalSessionSetupResponse.Header.IsSigned && !SMB2Cryptography.VerifySignature(finalSessionSetupResponse.ReceivedMessageBytes, m_dialect, signingKey)))
                {
                    Log("The final SESSION_SETUP response is not signed correctly");
                    return NTStatus.STATUS_ACCESS_DENIED;
                }
                m_signingKey = signingKey;
                m_encryptSessionData = (sessionFlags & SessionFlags.EncryptData) > 0;
                if (m_cipher.HasValue)
                {
                    m_encryptor = new SMB2Cipher(m_cipher.Value, SMB2Cryptography.GenerateClientToServerCipherKey(sessionKey, m_dialect, m_preauthIntegrityHashValue));
                    m_decryptor = new SMB2Cipher(m_cipher.Value, SMB2Cryptography.GenerateServerToClientCipherKey(sessionKey, m_dialect, m_preauthIntegrityHashValue));
                }
                else if (m_encryptSessionData)
                {
                    // Nothing could be sent: the server refuses what is not encrypted
                    Log("The server requires encryption, but no cipher was agreed");
                    return NTStatus.STATUS_ACCESS_DENIED;
                }
            }
            m_sessionKey = sessionKey;
            m_authenticationClient = authenticationClient;
            m_isLoggedIn = true;
            return response.Header.Status;
        }
        else
        {
            return NTStatus.STATUS_INVALID_SMB;
        }
    }


    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public async Task<NTStatus> LogoffAsync(CancellationToken cancellationToken)
    {
        if (!m_isConnected)
        {
            throw new InvalidOperationException("A login session must be successfully established before attempting logoff");
        }

        LogoffRequest request = new LogoffRequest();
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        m_isLoggedIn = (response.Header.Status != NTStatus.STATUS_SUCCESS);
        return response.Header.Status;
    }

    /// <summary>
    /// Releases a connection that is being abandoned, without reporting how it went. It never throws: connections
    /// opened while following DFS referrals are released during a tree connect, which reports its own status.
    /// </summary>
    internal async Task LogoffAndDisconnectAsync()
    {
        try
        {
            await LogoffAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Logoff throws when the connection is already gone
        }
        finally
        {
            Disconnect();
        }
    }

    /// <returns>The names of the disk shares.</returns>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public async Task<NTResult<List<string>>> ListSharesAsync(CancellationToken cancellationToken)
    {
        if (!m_isConnected || !m_isLoggedIn)
        {
            throw new InvalidOperationException("A login session must be successfully established before retrieving share list");
        }

        // IPC$ is never a DFS namespace, so there is nothing to resolve.
        NTResult<ISMBFileStore> namedPipeShare = await TreeConnectAsync("IPC$", false, cancellationToken).ConfigureAwait(false);
        if (!namedPipeShare.IsSuccess)
        {
            return namedPipeShare.Status;
        }

        try
        {
            return await ServerServiceHelper.ListSharesAsync(namedPipeShare.Value!, ServerName, Cloudless.SMB.Services.ShareType.DiskDrive, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await namedPipeShare.Value!.DisconnectAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public Task<NTResult<ISMBFileStore>> TreeConnectAsync(string shareName, CancellationToken cancellationToken)
    {
        return TreeConnectAsync(shareName, m_resolveDfsNamespace, cancellationToken);
    }

    /// <param name="resolveDfsNamespace">
    /// Request a DFS referral for the share before connecting, and connect to the namespace
    /// server it names. Suppressed while already resolving one, so a referral cannot chain
    /// indefinitely.
    /// </param>
    internal async Task<NTResult<ISMBFileStore>> TreeConnectAsync(string shareName, bool resolveDfsNamespace, CancellationToken cancellationToken)
    {
        if (!m_isConnected || !m_isLoggedIn)
        {
            throw new InvalidOperationException("A login session must be successfully established before connecting to a share");
        }

        if (resolveDfsNamespace)
        {
            // [MS-DFSC] The share may name a DFS namespace rather than a share on this host.
            // Anything short of a referral naming another server returns null and leaves the
            // direct tree connect below to answer, as it did before any of this was attempted.
            ISMBFileStore? namespaceStore = await DfsNamespaceResolver.TryResolveNamespaceAsync(this, ServerName, shareName, cancellationToken).ConfigureAwait(false);
            if (namespaceStore != null)
            {
                return NTResult<ISMBFileStore>.Success(namespaceStore);
            }
        }

        string sharePath = String.Format(@"\\{0}\{1}", m_serverName, shareName);
        TreeConnectRequest request = new TreeConnectRequest();
        request.Path = sharePath;
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Header.Status != NTStatus.STATUS_SUCCESS)
        {
            return response.Header.Status;
        }
        if (response is not TreeConnectResponse treeConnectResponse)
        {
            // A success reply of another type carries none of the results
            return NTStatus.STATUS_INVALID_SMB;
        }
        bool encryptShareData = (treeConnectResponse.ShareFlags & ShareFlags.EncryptData) > 0;
        SMB2FileStore fileStore = new SMB2FileStore(this, response.Header.TreeID, m_encryptSessionData || encryptShareData);
        if ((treeConnectResponse.ShareFlags & ShareFlags.DfsRoot) > 0)
        {
            // [MS-DFSC] The share is a DFS namespace root; wrap the file store so that DFS referrals are followed transparently.
            return NTResult<ISMBFileStore>.Success(new SMB2DfsFileStore(this, ServerName, shareName, fileStore));
        }
        return NTResult<ISMBFileStore>.Success(fileStore);
    }
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public async Task<NTStatus> EchoAsync(CancellationToken cancellationToken)
    {
        EchoRequest request = new EchoRequest();
        SMB2Command response = await SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        return response.Header.Status;
    }

    /// <summary>
    /// Reads the connection until it closes. When it does, every request still waiting for a reply ends.
    /// </summary>
    private async Task ReceiveAsync(ConnectionState state, SMB2RequestTable requests)
    {
        NBTConnectionReceiveBuffer buffer = state.ReceiveBuffer;
        try
        {
            while (true)
            {
                int numberOfBytesReceived = await state.ClientSocket.ReceiveAsync(buffer.Buffer.AsMemory(buffer.WriteOffset, buffer.AvailableLength), SocketFlags.None).ConfigureAwait(false);
                if (numberOfBytesReceived == 0)
                {
                    break;
                }
                buffer.SetNumberOfBytesReceived(numberOfBytesReceived);
                ProcessConnectionBuffer(state, requests);
                if (buffer.IsDisposed)
                {
                    // An invalid message closed the connection
                    break;
                }
            }
        }
        catch (SocketException ex)
        {
            Log("[ReceiveAsync] SocketException: " + ex.Message);
        }
        catch (ObjectDisposedException)
        {
            // Disconnect closed the socket
        }
        finally
        {
            if (ReferenceEquals(m_connectionState, state))
            {
                m_isConnected = false;
            }
            state.ClientSocket.Close();
            requests.Close();
            buffer.Dispose();
        }
    }

    private void ProcessConnectionBuffer(ConnectionState state, SMB2RequestTable requests)
    {
        NBTConnectionReceiveBuffer receiveBuffer = state.ReceiveBuffer;
        // An invalid message disposes the buffer, after which the rest of it must not be read
        while (!receiveBuffer.IsDisposed && receiveBuffer.HasCompletePacket())
        {
            Span<byte> packetBytes = receiveBuffer.PeekPacket();
            if ((SessionPacketTypeName)packetBytes[0] == SessionPacketTypeName.SessionMessage)
            {
                // The message is read in place, so the packet stays in the buffer until it has been processed
                int requiredBufferLength = ProcessSessionMessage(packetBytes.Slice(SessionPacket.HeaderLength), state, requests);
                if (!receiveBuffer.IsDisposed)
                {
                    receiveBuffer.RemovePacket();
                    if (requiredBufferLength > receiveBuffer.Buffer.Length)
                    {
                        receiveBuffer.IncreaseBufferSize(requiredBufferLength);
                    }
                }
                continue;
            }

            SessionPacket? packet = null;
            try
            {
                packet = receiveBuffer.DequeuePacket();
            }
            catch (Exception)
            {
                Log("[ProcessConnectionBuffer] Invalid packet");
                state.ClientSocket.Close();
                state.ReceiveBuffer.Dispose();
                break;
            }

            if (packet != null)
            {
                ProcessPacket(packet, state);
            }
        }
    }

    /// <param name="message">The SMB2 message, read in place. Its signature field is cleared when the signature is checked.</param>
    /// <returns>The receive buffer length that the negotiated maximum message size needs, or 0</returns>
    private int ProcessSessionMessage(Span<byte> message, ConnectionState state, SMB2RequestTable requests)
    {
        int requiredBufferLength = 0;
        Span<byte> messageBytes;
        bool isEncrypted = message.StartsWith(SMB2TransformHeader.ProtocolSignature);
        if (isEncrypted)
        {
            // [MS-SMB2] 3.2.5.1.1.1 The client MUST disconnect if the message is not valid, is not for the session, or
            // does not decrypt. Keys exist only once a session is set up, so nothing sent before that is encrypted.
            SMB2Cipher? decryptor = m_decryptor;
            byte[] decrypted;
            if (decryptor == null || !SMB2Cipher.TryReadTransformHeader(message, out ulong sessionID, out int originalMessageSize) ||
                sessionID != m_sessionID || !decryptor.TryDecrypt(message, decrypted = new byte[originalMessageSize]))
            {
                Log("Invalid encrypted SMB2 response");
                state.ClientSocket.Close();
                state.ReceiveBuffer.Dispose();
                return 0;
            }
            messageBytes = decrypted;
        }
        else
        {
            messageBytes = message;
        }

        SMB2Command command;
        try
        {
            command = SMB2Command.ReadResponse(messageBytes, 0);
        }
        catch (Exception ex)
        {
            Log("Invalid SMB2 response: " + ex.Message);
            state.ClientSocket.Close();
            state.ReceiveBuffer.Dispose();
            return 0;
        }

        if (m_preauthIntegrityHashValue != null && !isEncrypted && (command is NegotiateResponse || (command is SessionSetupResponse sessionSetupResponse && sessionSetupResponse.Header.Status == NTStatus.STATUS_MORE_PROCESSING_REQUIRED)))
        {
            m_preauthIntegrityHashValue = SMB2Cryptography.ComputePreauthIntegrityHash(m_preauthIntegrityHashValue, messageBytes);
        }
        if (command is SessionSetupResponse finalResponse && finalResponse.Header.Status == NTStatus.STATUS_SUCCESS && !isEncrypted)
        {
            // Its signature is checked once the session's signing key is made from it
            finalResponse.ReceivedMessageBytes = messageBytes.ToArray();
        }

        if (m_transport == SMBTransportType.DirectTCPTransport && command is NegotiateResponse negotiateResponse)
        {
            m_connectionSupportsMultiCredit = (negotiateResponse.Capabilities & Capabilities.LargeMTU) > 0;
            if (m_connectionSupportsMultiCredit)
            {
                // [MS-SMB2] 3.2.5.1 Receiving Any Message - If the message size received exceeds Connection.MaxTransactSize, the client SHOULD disconnect the connection.
                // Note: Windows clients do not enforce the MaxTransactSize value.
                // We use a value that we have observed to work well with both Microsoft and non-Microsoft servers.
                // see https://github.com/TalAloni/SMBLibrary/issues/239
                int serverMaxTransactSize = (int)Math.Max(negotiateResponse.MaxTransactSize, negotiateResponse.MaxReadSize);
                int maxPacketSize = SessionPacket.HeaderLength + (int)Math.Min(serverMaxTransactSize, ClientMaxTransactSize) + 256;
                // The buffer is enlarged once this message has been removed from it
                requiredBufferLength = maxPacketSize;
            }
        }

        // [MS-SMB2] 3.2.5.1.2 - If the MessageId is 0xFFFFFFFFFFFFFFFF, this is not a reply to a previous request,
        // and the client MUST NOT attempt to locate the request, but instead process it as follows:
        // If the command field in the SMB2 header is SMB2 OPLOCK_BREAK, it MUST be processed as specified in 3.2.5.19.
        // Otherwise, the response MUST be discarded as invalid.
        if (command.Header.MessageID != 0xFFFFFFFFFFFFFFFF || command.Header.Command == SMB2CommandName.OplockBreak)
        {
            bool isInterimResponse = ((command.Header.Flags & SMB2PacketHeaderFlags.AsyncCommand) != 0) && command.Header.Status == NTStatus.STATUS_PENDING;
            bool shouldBeSigned = m_isLoggedIn && m_signingRequired && !isEncrypted && !isInterimResponse;

            // [MS-SMB2] 3.2.5.1.3 If signature verification fails, the client MUST discard the received message. The client MAY also choose to disconnect the connection
            if (shouldBeSigned && !SMB2Cryptography.VerifySignature(messageBytes, m_dialect, m_signingKey!))
            {
                Log("Invalid SMB2 response signature");
                return requiredBufferLength;
            }

            // [MS-SMB2] 3.2.5.1.4 The credits granted in every reply, interim ones too, are added to those available
            requests.GrantCredits(command.Header.Credits);

            if (!requests.Complete(command))
            {
                Log("SMB2 reply to no request, MessageID: " + command.Header.MessageID.ToString());
            }
        }
        return requiredBufferLength;
    }

    private void ProcessPacket(SessionPacket packet, ConnectionState state)
    {
        if ((packet is PositiveSessionResponsePacket || packet is NegativeSessionResponsePacket) && m_transport == SMBTransportType.NetBiosOverTCP)
        {
            m_sessionResponse?.TrySetResult(packet);
        }
        else if (packet is SessionKeepAlivePacket && m_transport == SMBTransportType.NetBiosOverTCP)
        {
            // [RFC 1001] NetBIOS session keep alives do not require a response from the NetBIOS peer
        }
        else
        {
            Log("Inappropriate NetBIOS session packet");
            state.ClientSocket.Close();
            state.ReceiveBuffer.Dispose();
        }
    }

    /// <summary>
    /// Sends a request and waits for its reply.
    /// </summary>
    /// <returns>The reply. When there is none, an ERROR reply with STATUS_IO_TIMEOUT (no reply, or no credits, in
    /// time) or STATUS_CONNECTION_DISCONNECTED.</returns>
    /// <exception cref="OperationCanceledException">The token was cancelled. A request already sent is cancelled
    /// on the server too (SMB2 CANCEL).</exception>
    internal Task<SMB2Command> SendRequestAsync(SMB2Command request, CancellationToken cancellationToken)
    {
        return SendRequestAsync(request, m_encryptSessionData, false, null, cancellationToken);
    }

    /// <param name="completesOnInterimResponse">Return the server's STATUS_PENDING reply, rather than wait for the final one.</param>
    /// <param name="abandonedReplyHandler">Given the reply when it comes after the caller stopped waiting for it
    /// (cancelled, or no reply in time), to release what the reply holds, such as a handle the server opened.</param>
    internal async Task<SMB2Command> SendRequestAsync(SMB2Command request, bool encryptData, bool completesOnInterimResponse, Action<SMB2Command>? abandonedReplyHandler, CancellationToken cancellationToken)
    {
        (PendingRequest? pendingRequest, NTStatus sendStatus) = await SendAsync(request, encryptData, completesOnInterimResponse, cancellationToken).ConfigureAwait(false);
        if (pendingRequest == null)
        {
            return new ErrorResponse(request.CommandName, sendStatus);
        }
        return await WaitForReplyAsync(request.CommandName, pendingRequest, abandonedReplyHandler, cancellationToken).ConfigureAwait(false);
    }

    /// <returns>The request waiting for its reply, or the reason it was not sent.</returns>
    private async Task<(PendingRequest? PendingRequest, NTStatus Status)> SendAsync(SMB2Command request, bool encryptData, bool completesOnInterimResponse, CancellationToken cancellationToken)
    {
        SMB2RequestTable requests = m_requests ?? throw new InvalidOperationException("A connection must be successfully established first");
        bool supportsMultiCredit = m_connectionSupportsMultiCredit;
        if (!supportsMultiCredit && request.Header.CreditCharge > 1)
        {
            throw new InvalidOperationException("Attempted to read or write more data than allowed for this connection");
        }
        // [MS-SMB2] 3.2.4.1.5 Requests other than READ, WRITE, IOCTL and QUERY_DIRECTORY are charged 1 credit
        int creditCharge = supportsMultiCredit ? Math.Max((int)request.Header.CreditCharge, 1) : 1;

        // Credits are taken before the send lock, so that a CANCEL is not held up behind a request waiting for them.
        // Each credit allows one message ID, whichever request then takes it.
        using (CancellationTokenSource creditTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            creditTimeout.CancelAfter(m_responseTimeoutInMilliseconds);
            try
            {
                if (!await requests.TakeCreditsAsync(creditCharge, creditTimeout.Token).ConfigureAwait(false))
                {
                    return (null, NTStatus.STATUS_CONNECTION_DISCONNECTED);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Replies to earlier requests did not grant the credits in time
                return (null, NTStatus.STATUS_IO_TIMEOUT);
            }
        }

        try
        {
            await m_sendLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            requests.ReturnCredits(creditCharge);
            throw;
        }
        try
        {
            // [MS-SMB2] 3.2.4.1.5 If Connection.SupportsMultiCredit is FALSE, CreditCharge SHOULD be set to 0.
            request.Header.CreditCharge = supportsMultiCredit ? (ushort)creditCharge : (ushort)0;
            // Ask for enough credits to keep DesiredCredits available, counting those that requests already asked for
            int creditsRequested = Math.Max(0, DesiredCredits - requests.AvailableCredits - requests.CreditsRequested);
            request.Header.Credits = (ushort)(creditCharge + creditsRequested);
            request.Header.MessageID = m_messageID;
            request.Header.SessionID = m_sessionID;

            PooledSessionMessagePacket packet;
            try
            {
                packet = SerializeRequest(request, encryptData);
            }
            catch
            {
                requests.ReturnCredits(creditCharge);
                throw;
            }

            // Registered before it is sent, so that a reply that comes at once finds it
            PendingRequest pendingRequest = requests.Add(m_messageID, creditsRequested, completesOnInterimResponse, request.Header.TreeID, encryptData);
            // A request takes one message ID for each credit it is charged ([MS-SMB2] 3.2.4.1.6)
            m_messageID += (ulong)creditCharge;
            if (!await TrySendRequestAsync(request, packet, encryptData ? RequireEncryptor() : null).ConfigureAwait(false))
            {
                requests.Remove(pendingRequest);
                return (null, NTStatus.STATUS_CONNECTION_DISCONNECTED);
            }
            return (pendingRequest, NTStatus.STATUS_SUCCESS);
        }
        finally
        {
            m_sendLock.Release();
        }
    }

    private async Task<SMB2Command> WaitForReplyAsync(SMB2CommandName commandName, PendingRequest pendingRequest, Action<SMB2Command>? abandonedReplyHandler, CancellationToken cancellationToken)
    {
        SMB2Command? reply;
        try
        {
            try
            {
                reply = await pendingRequest.Response.WaitAsync(TimeSpan.FromMilliseconds(m_responseTimeoutInMilliseconds), cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                if (!pendingRequest.InterimResponseReceived.Task.IsCompleted)
                {
                    // The request stays registered, so that a late reply still returns its credits
                    HandleAbandonedReply(pendingRequest, abandonedReplyHandler);
                    return new ErrorResponse(commandName, NTStatus.STATUS_IO_TIMEOUT);
                }
                // [MS-SMB2] 3.2.5.1.5 The server answered STATUS_PENDING: the request runs until its final reply
                reply = await pendingRequest.Response.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            HandleAbandonedReply(pendingRequest, abandonedReplyHandler);
            if (!pendingRequest.Response.IsCompleted)
            {
                await SendCancelAsync(pendingRequest).ConfigureAwait(false);
            }
            throw;
        }
        return reply ?? new ErrorResponse(commandName, NTStatus.STATUS_CONNECTION_DISCONNECTED);
    }

    private static void HandleAbandonedReply(PendingRequest pendingRequest, Action<SMB2Command>? abandonedReplyHandler)
    {
        if (abandonedReplyHandler == null)
        {
            return;
        }
        pendingRequest.Response.ContinueWith(response =>
        {
            SMB2Command? reply = response.Result;
            if (reply != null)
            {
                abandonedReplyHandler(reply);
            }
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    /// <summary>
    /// [MS-SMB2] 3.2.4.24 Asks the server to cancel a request. The CANCEL reuses the request's message ID and takes no
    /// credit, and the server sends no reply to it: the request itself ends, with STATUS_CANCELLED if it was cancelled.
    /// </summary>
    private async Task SendCancelAsync(PendingRequest pendingRequest)
    {
        CancelRequest request = new CancelRequest();
        request.Header.MessageID = pendingRequest.MessageID;
        request.Header.SessionID = m_sessionID;
        request.Header.CreditCharge = 0;
        request.Header.Credits = 0;
        if (pendingRequest.AsyncID.HasValue)
        {
            request.Header.IsAsync = true;
            request.Header.AsyncID = pendingRequest.AsyncID.Value;
        }
        else
        {
            request.Header.TreeID = pendingRequest.TreeID;
        }

        await m_sendLock.WaitAsync().ConfigureAwait(false);
        try
        {
            SMB2RequestTable? requests = m_requests;
            if (requests == null || requests.IsClosed)
            {
                return;
            }
            PooledSessionMessagePacket packet = SerializeRequest(request, pendingRequest.EncryptData, true);
            await TrySendRequestAsync(request, packet, pendingRequest.EncryptData ? RequireEncryptor() : null).ConfigureAwait(false);
        }
        finally
        {
            m_sendLock.Release();
        }
    }

    /// <summary>
    /// Writes the request into a pooled buffer, signed when the session requires it.
    /// </summary>
    /// <param name="signEveryRequest">Sign whatever the request's tree, as [MS-SMB2] 3.2.4.24 says for a CANCEL.</param>
    private PooledSessionMessagePacket SerializeRequest(SMB2Command request, bool encryptData, bool signEveryRequest = false)
    {
        // [MS-SMB2] If the client encrypts the message [..] then the client MUST set the Signature field of the SMB2 header to zero
        bool sign = false;
        if (m_signingRequired && !encryptData)
        {
            // There is no signing key until the session is set up (a logoff after a failed login has none)
            sign = m_signingKey != null && m_sessionID != 0 && (signEveryRequest ||
                   (request.CommandName == SMB2CommandName.TreeConnect || request.Header.TreeID != 0) ||
                   (m_dialect >= SMB2Dialect.SMB300 && request.CommandName == SMB2CommandName.Logoff));
        }
        request.Header.IsSigned = sign;

        if (sign)
        {
            request.Header.Signature = new byte[16]; // Request could be reused
        }
        // The request is written into a pooled buffer, which goes back to the pool once it is sent
        PooledSessionMessagePacket packet = new PooledSessionMessagePacket(request.Length);
        request.WriteBytes(packet.MessageBuffer, 0);
        if (sign)
        {
            // The message is signed in place, so it is serialized only once
            byte[] signature = SMB2Cryptography.CalculateSignature(m_signingKey!, m_dialect, packet.MessageBuffer, 0, packet.MessageLength);
            signature.CopyTo(packet.MessageBuffer, SMB2Header.SignatureOffset);
            request.Header.Signature = signature;
        }
        return packet;
    }

    private void Log(string message)
    {
        System.Diagnostics.Debug.Print(message);
    }

    /// <summary>
    /// The ciphers offered, most preferred first. AES-128-GCM is faster than AES-128-CCM.
    /// </summary>
    private static readonly CipherAlgorithm[] OfferedCiphers = { CipherAlgorithm.Aes128Gcm, CipherAlgorithm.Aes128Ccm };

    /// <remarks>SMB 3.1.1 only</remarks>
    private List<NegotiateContext> GetNegotiateContextList()
    {
        PreAuthIntegrityCapabilities preAuthIntegrityCapabilities = new PreAuthIntegrityCapabilities();
        preAuthIntegrityCapabilities.HashAlgorithms.Add(HashAlgorithm.SHA512);
        preAuthIntegrityCapabilities.Salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

        EncryptionCapabilities encryptionCapabilities = new EncryptionCapabilities();
        foreach (CipherAlgorithm cipher in OfferedCiphers)
        {
            if (SMB2Cipher.IsSupported(cipher))
            {
                encryptionCapabilities.Ciphers.Add(cipher);
            }
        }

        List<NegotiateContext> result = new List<NegotiateContext>() { preAuthIntegrityCapabilities };
        if (encryptionCapabilities.Ciphers.Count > 0)
        {
            result.Add(encryptionCapabilities);
        }
        return result;
    }

    /// <summary>
    /// [MS-SMB2] 3.2.5.2 Reads the cipher the server chose. SMB 3.0 and 3.0.2 encrypt with AES-128-CCM when the server
    /// has the encryption capability; SMB 3.1.1 with the cipher of the server's encryption context.
    /// </summary>
    /// <returns>false if the response breaks the protocol</returns>
    private bool TryReadNegotiatedCipher(NegotiateResponse response, out CipherAlgorithm? cipher)
    {
        cipher = null;
        if (response.DialectRevision != SMB2Dialect.SMB311)
        {
            if ((response.Capabilities & Capabilities.Encryption) > 0 && SMB2Cipher.IsSupported(CipherAlgorithm.Aes128Ccm))
            {
                cipher = CipherAlgorithm.Aes128Ccm;
            }
            return true;
        }

        List<PreAuthIntegrityCapabilities> preauthContexts = response.NegotiateContextList.OfType<PreAuthIntegrityCapabilities>().ToList();
        if (preauthContexts.Count != 1 || preauthContexts[0].HashAlgorithms.Count != 1 || preauthContexts[0].HashAlgorithms[0] != HashAlgorithm.SHA512)
        {
            // [MS-SMB2] 3.2.5.2 The response must name one hash, which the client offered
            Log("Invalid SMB 3.1.1 negotiate response: it must have one preauth integrity context, naming SHA-512");
            return false;
        }
        List<EncryptionCapabilities> encryptionContexts = response.NegotiateContextList.OfType<EncryptionCapabilities>().ToList();
        if (encryptionContexts.Count > 1)
        {
            Log("Invalid SMB 3.1.1 negotiate response: more than one encryption context");
            return false;
        }
        if (encryptionContexts.Count == 1)
        {
            if (encryptionContexts[0].Ciphers.Count != 1)
            {
                Log("Invalid SMB 3.1.1 negotiate response: the encryption context must name one cipher");
                return false;
            }
            CipherAlgorithm chosen = encryptionContexts[0].Ciphers[0];
            if ((ushort)chosen != 0)
            {
                if (!OfferedCiphers.Contains(chosen) || !SMB2Cipher.IsSupported(chosen))
                {
                    Log("The server chose cipher " + chosen.ToString() + ", which was not offered");
                    return false;
                }
                cipher = chosen;
            }
        }
        return true;
    }

    public uint MaxTransactSize
    {
        get
        {
            return m_maxTransactSize;
        }
    }

    public uint MaxReadSize
    {
        get
        {
            return m_maxReadSize;
        }
    }

    public uint MaxWriteSize
    {
        get
        {
            return m_maxWriteSize;
        }
    }

    public SMBTransportType Transport
    {
        get
        {
            return m_transport;
        }
    }

    /// <summary>
    /// Signs every message of the session that Login sets up, even when the server does not require signing.
    /// Without signing, anyone on the network path can change file contents in transit.
    /// </summary>
    /// <remarks>
    /// Every SMB2 server supports signing and signs its replies to signed requests. A guest session has no signing key,
    /// so it stays unsigned, as [MS-SMB2] 3.2.5.3.1 describes for a client that does not require signing.
    /// Set it before Login.
    /// </remarks>
    /// <exception cref="InvalidOperationException">Set while logged in.</exception>
    public bool RequireSigning
    {
        get
        {
            return m_requireSigning;
        }
        set
        {
            if (m_isLoggedIn)
            {
                throw new InvalidOperationException("RequireSigning must be set before Login");
            }
            m_requireSigning = value;
        }
    }

    public bool IsConnected
    {
        get
        {
            return m_isConnected;
        }
    }

    /// <summary>
    /// The cipher of a request that must be encrypted. A request is never sent unencrypted in its place.
    /// </summary>
    private SMB2Cipher RequireEncryptor()
    {
        return m_encryptor ?? throw new InvalidOperationException("The request must be encrypted, but the session has no encryption key");
    }

    /// <param name="packet">The request, serialized (and signed if it is signed)</param>
    /// <returns>False when the connection is closed.</returns>
    private async Task<bool> TrySendRequestAsync(SMB2Command request, PooledSessionMessagePacket packet, SMB2Cipher? encryptor)
    {
        if (encryptor != null)
        {
            PooledSessionMessagePacket encryptedPacket = new PooledSessionMessagePacket(SMB2Cipher.GetEncryptedLength(packet.MessageLength));
            try
            {
                encryptor.Encrypt(packet.MessageBuffer.AsSpan(0, packet.MessageLength), request.Header.SessionID, encryptedPacket.MessageBuffer.AsSpan(0, encryptedPacket.MessageLength));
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
            return await TrySendPacketAsync(encryptedPacket).ConfigureAwait(false);
        }
        else
        {
            if (m_preauthIntegrityHashValue != null && (request is NegotiateRequest || request is SessionSetupRequest))
            {
                m_preauthIntegrityHashValue = SMB2Cryptography.ComputePreauthIntegrityHash(m_preauthIntegrityHashValue, packet.MessageBuffer.AsSpan(0, packet.MessageLength));
            }
            return await TrySendPacketAsync(packet).ConfigureAwait(false);
        }
    }

    /// <returns>False when the connection is closed.</returns>
    private async Task<bool> TrySendPacketAsync(SessionPacket packet)
    {
        Socket? socket = m_clientSocket;
        if (socket == null)
        {
            if (packet is PooledSessionMessagePacket pooledPacket)
            {
                pooledPacket.ReturnBuffer();
            }
            return false;
        }
        try
        {
            await packet.SendAsync(socket).ConfigureAwait(false);
            return true;
        }
        catch (SocketException)
        {
            m_isConnected = false;
            return false;
        }
        catch (ObjectDisposedException)
        {
            m_isConnected = false;
            return false;
        }
    }

    private static string CreateSpn(string serverAddress)
    {
        return $"cifs/{serverAddress}";
    }

    /// <summary>
    /// Connects to a DFS referral target server and logs in by reusing this client's authentication client,
    /// rebinding its security context to the target server (see IAuthenticationClient.ResetSecurityContext).
    /// </summary>
    internal async Task<SMB2Client?> ConnectAndLoginToDfsTargetAsync(string serverName, CancellationToken cancellationToken)
    {
        if (m_authenticationClient == null)
        {
            return null;
        }

        SMB2Client targetClient = new SMB2Client(m_responseTimeoutInMilliseconds, m_resolveDfsNamespace);
        try
        {
            if (!await targetClient.ConnectAsync(serverName, m_transport, cancellationToken).ConfigureAwait(false))
            {
                return null;
            }
        }
        catch (SocketException)
        {
            // Connect throws when the server name cannot be resolved
            return null;
        }

        m_authenticationClient.ResetSecurityContext(CreateSpn(serverName));
        NTStatus loginStatus;
        try
        {
            loginStatus = await targetClient.LoginAsync(m_authenticationClient, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            targetClient.Disconnect();
            throw;
        }
        if (loginStatus != NTStatus.STATUS_SUCCESS)
        {
            targetClient.Disconnect();
            return null;
        }

        return targetClient;
    }}
