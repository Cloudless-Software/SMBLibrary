/* Copyright (C) 2017-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Client.Authentication;
using Cloudless.SMB.Client.DFS;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Client;

public class SMB2Client : ISMBClient
{
    public static readonly int NetBiosOverTCPPort = 139;
    public static readonly int DirectTCPPort = 445;

    public static readonly uint ClientMaxTransactSize = 1048576;
    public static readonly uint ClientMaxReadSize = 1048576;
    public static readonly uint ClientMaxWriteSize = 1048576;
    private static readonly ushort DesiredCredits = 16;
    public static readonly int DefaultResponseTimeoutInMilliseconds = 5000;

    private string? m_serverName;
    private SMBTransportType m_transport;
    private bool m_isConnected;
    private bool m_isLoggedIn;
    private bool m_requireSigning;
    private Socket? m_clientSocket;
    private ConnectionState? m_connectionState;
    private int m_responseTimeoutInMilliseconds;
    private bool m_enableSMB311Support = false;
    private bool m_resolveDfsNamespace = true;

    private object m_incomingQueueLock = new object();
    private List<SMB2Command> m_incomingQueue = new List<SMB2Command>();
    private EventWaitHandle m_incomingQueueEventHandle = new EventWaitHandle(false, EventResetMode.AutoReset);

    private SessionPacket? m_sessionResponsePacket;
    private EventWaitHandle m_sessionResponseEventHandle = new EventWaitHandle(false, EventResetMode.AutoReset);

    private uint m_messageID = 0;
    private SMB2Dialect m_dialect;
    private bool m_signingRequired;
    private byte[]? m_signingKey;
    private bool m_encryptSessionData;
    private byte[]? m_encryptionKey;
    private byte[]? m_decryptionKey;
    private uint m_maxTransactSize;
    private uint m_maxReadSize;
    private uint m_maxWriteSize;
    private ulong m_sessionID;
    private byte[]? m_securityBlob;
    private byte[]? m_sessionKey;
    private byte[]? m_preauthIntegrityHashValue; // SMB 3.1.1
    private ushort m_availableCredits = 1;
    private bool m_connectionSupportsMultiCredit = false;
    private IAuthenticationClient? m_authenticationClient;
    private Dictionary<ulong, KeyValuePair<OnNotifyChangeCompleted, object>> m_asyncIDToNotifyChangeHandler = new Dictionary<ulong, KeyValuePair<OnNotifyChangeCompleted, object>>();

    public SMB2Client() : this(DefaultResponseTimeoutInMilliseconds)
    {
    }

    public SMB2Client(int responseTimeoutInMilliseconds) : this(responseTimeoutInMilliseconds, false)
    {
    }

    public SMB2Client(bool enableSMB311Support) : this(DefaultResponseTimeoutInMilliseconds, enableSMB311Support)
    {
    }

    public SMB2Client(int responseTimeoutInMilliseconds, bool enableSMB311Support) : this(responseTimeoutInMilliseconds, enableSMB311Support, true)
    {
    }

    /// <param name="resolveDfsNamespace">
    /// Request a DFS referral for a share before connecting to it, and tree connect to the
    /// namespace server the referral names. When false, every tree connect goes to the server
    /// this client is connected to. Referrals below a namespace root are followed either way.
    /// </param>
    public SMB2Client(int responseTimeoutInMilliseconds, bool enableSMB311Support, bool resolveDfsNamespace)
    {
        m_responseTimeoutInMilliseconds = responseTimeoutInMilliseconds;
        m_enableSMB311Support = enableSMB311Support;
        m_resolveDfsNamespace = resolveDfsNamespace;
    }

    /// <param name="serverName">
    /// When a Windows Server host is using Failover Cluster and Cluster Shared Volumes, each of those CSV file shares is associated
    /// with a specific host name associated with the cluster and is not accessible using the node IP address or node host name.
    /// </param>
    public bool Connect(string serverName, SMBTransportType transport)
    {
        m_serverName = serverName;
        IPAddress[] hostAddresses = Dns.GetHostAddresses(serverName);
        if (hostAddresses.Length == 0)
        {
            throw new Exception(String.Format("Cannot resolve host name {0} to an IP address", serverName));
        }
        IPAddress serverAddress = IPAddressHelper.SelectAddressPreferIPv4(hostAddresses);
        return Connect(serverAddress, transport);
    }

    public bool Connect(IPAddress serverAddress, SMBTransportType transport)
    {
        int port = (transport == SMBTransportType.DirectTCPTransport ? DirectTCPPort : NetBiosOverTCPPort);
        return Connect(serverAddress, transport, port);
    }

    protected internal bool Connect(IPAddress serverAddress, SMBTransportType transport, int port)
    {
        if (m_serverName == null)
        {
            m_serverName = serverAddress.ToString();
        }

        m_transport = transport;
        if (!m_isConnected)
        {
            if (!ConnectSocket(serverAddress, port))
            {
                return false;
            }

            if (transport == SMBTransportType.NetBiosOverTCP)
            {
                SessionRequestPacket sessionRequest = new SessionRequestPacket();
                sessionRequest.CalledName = NetBiosUtils.GetMSNetBiosName("*SMBSERVER", NetBiosSuffix.FileServerService);
                sessionRequest.CallingName = NetBiosUtils.GetMSNetBiosName(Environment.MachineName, NetBiosSuffix.WorkstationService);
                TrySendPacket(m_clientSocket, sessionRequest);

                SessionPacket? sessionResponsePacket = WaitForSessionResponsePacket();
                if (!(sessionResponsePacket is PositiveSessionResponsePacket))
                {
                    m_clientSocket.Disconnect(false);
                    if (!ConnectSocket(serverAddress, port))
                    {
                        return false;
                    }

                    string? serverName = GetNetBiosServerName(serverAddress);
                    if (serverName == null)
                    {
                        return false;
                    }

                    sessionRequest.CalledName = serverName;
                    TrySendPacket(m_clientSocket, sessionRequest);

                    sessionResponsePacket = WaitForSessionResponsePacket();
                    if (!(sessionResponsePacket is PositiveSessionResponsePacket))
                    {
                        return false;
                    }
                }
            }

            bool supportsDialect = NegotiateDialect();
            if (!supportsDialect)
            {
                m_clientSocket.Close();
            }
            else
            {
                m_isConnected = true;
            }
        }
        return m_isConnected;
    }

    protected virtual string? GetNetBiosServerName(IPAddress serverAddress)
    {
        NameServiceClient nameServiceClient = new NameServiceClient(serverAddress);
        return nameServiceClient.GetServerName();
    }

    private string ServerName
    {
        get
        {
            return m_serverName ?? throw new InvalidOperationException("A connection must be successfully established first");
        }
    }

    private Socket ClientSocket
    {
        get
        {
            return m_clientSocket ?? throw new InvalidOperationException("A connection must be successfully established first");
        }
    }

    private ConnectionState ClientConnectionState
    {
        get
        {
            return m_connectionState ?? throw new InvalidOperationException("A connection must be successfully established first");
        }
    }
    [MemberNotNullWhen(true, nameof(m_clientSocket), nameof(m_connectionState))]
    private bool ConnectSocket(IPAddress serverAddress, int port)
    {
        m_clientSocket = new Socket(serverAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

        try
        {
            m_clientSocket.Connect(serverAddress, port);
        }
        catch (SocketException)
        {
            return false;
        }

        m_connectionState = new ConnectionState(m_clientSocket);
        NBTConnectionReceiveBuffer buffer = m_connectionState.ReceiveBuffer;
        m_clientSocket.BeginReceive(buffer.Buffer, buffer.WriteOffset, buffer.AvailableLength, SocketFlags.None, new AsyncCallback(OnClientSocketReceive), m_connectionState);
        return true;
    }

    public void Disconnect()
    {
        if (m_isConnected)
        {
            lock (ClientConnectionState.ReceiveBuffer)
            {
                ClientSocket.Disconnect(false);
                ClientSocket.Close();
                ClientConnectionState.ReceiveBuffer.Dispose();
            }
            m_isConnected = false;
            m_messageID = 0;
            m_sessionID = 0;
            m_availableCredits = 1;
            m_connectionSupportsMultiCredit = false;
        }
    }

    private bool NegotiateDialect()
    {
        NegotiateRequest request = new NegotiateRequest();
        request.SecurityMode = SecurityMode.SigningEnabled;
        request.Capabilities = Capabilities.Encryption;
        request.ClientGuid = Guid.NewGuid();
        request.ClientStartTime = DateTime.Now;
        request.Dialects.Add(SMB2Dialect.SMB202);
        request.Dialects.Add(SMB2Dialect.SMB210);
        request.Dialects.Add(SMB2Dialect.SMB300);
        request.Dialects.Add(SMB2Dialect.SMB302);
        if (m_enableSMB311Support)
        {
            request.Dialects.Add(SMB2Dialect.SMB311);
            request.NegotiateContextList = GetNegotiateContextList();
            m_preauthIntegrityHashValue = new byte[64];
        }

        TrySendCommand(request);
        NegotiateResponse? response = WaitForCommand(request.MessageID) as NegotiateResponse;
        if (response != null && response.Header.Status == NTStatus.STATUS_SUCCESS)
        {
            m_dialect = response.DialectRevision;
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

    public NTStatus Login(string domainName, string userName, string password)
    {
        return Login(domainName, userName, password, AuthenticationMethod.NTLMv2);
    }

    public NTStatus Login(string domainName, string userName, string password, AuthenticationMethod authenticationMethod)
    {
        string spn = CreateSpn(ServerName);
        NTLMAuthenticationClient authenticationClient = new NTLMAuthenticationClient(domainName, userName, password, spn, authenticationMethod);
        return Login(authenticationClient);
    }

    public NTStatus Login(IAuthenticationClient authenticationClient)
    {
        if (!m_isConnected)
        {
            throw new InvalidOperationException("A connection must be successfully established before attempting login");
        }

        if (m_requireSigning)
        {
            // A guest session has no signing key, so the session setup below turns signing off again for one
            m_signingRequired = true;
        }

        // NegotiateDialect set the security blob before the connection was marked as established
        byte[]? negotiateMessage = authenticationClient.InitializeSecurityContext(m_securityBlob!);
        if (negotiateMessage == null)
        {
            return NTStatus.SEC_E_INVALID_TOKEN;
        }

        SessionSetupRequest request = new SessionSetupRequest();
        request.SecurityMode = SecurityMode.SigningEnabled;
        request.SecurityBuffer = negotiateMessage;
        TrySendCommand(request);
        SMB2Command? response = WaitForCommand(request.MessageID);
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
            TrySendCommand(request);
            response = WaitForCommand(request.MessageID);
        }

        if (response is ErrorResponse)
        {
            return response.Header.Status;
        }
        else if (response is SessionSetupResponse finalSessionSetupResponse)
        {
            m_isLoggedIn = (response.Header.Status == NTStatus.STATUS_SUCCESS);
            if (m_isLoggedIn)
            {
                m_sessionID = response.Header.SessionID;
                m_sessionKey = authenticationClient.GetSessionKey();
                m_authenticationClient = authenticationClient;
                SessionFlags sessionFlags = finalSessionSetupResponse.SessionFlags;
                if ((sessionFlags & SessionFlags.IsGuest) > 0)
                {
                    // [MS-SMB2] 3.2.5.3.1 If the SMB2_SESSION_FLAG_IS_GUEST bit is set in the SessionFlags field of the SMB2
                    // SESSION_SETUP Response and if RequireMessageSigning is FALSE, Session.SigningRequired MUST be set to FALSE.
                    m_signingRequired = false;
                }
                else
                {
                    m_signingKey = SMB2Cryptography.GenerateSigningKey(m_sessionKey, m_dialect, m_preauthIntegrityHashValue);
                }

                if (m_dialect >= SMB2Dialect.SMB300)
                {
                    m_encryptSessionData = (sessionFlags & SessionFlags.EncryptData) > 0;
                    m_encryptionKey = SMB2Cryptography.GenerateClientEncryptionKey(m_sessionKey, m_dialect, m_preauthIntegrityHashValue);
                    m_decryptionKey = SMB2Cryptography.GenerateClientDecryptionKey(m_sessionKey, m_dialect, m_preauthIntegrityHashValue);
                }
            }
            return response.Header.Status;
        }
        else
        {
            return NTStatus.STATUS_INVALID_SMB;
        }
    }

    public NTStatus Logoff()
    {
        if (!m_isConnected)
        {
            throw new InvalidOperationException("A login session must be successfully established before attempting logoff");
        }

        LogoffRequest request = new LogoffRequest();
        TrySendCommand(request);

        SMB2Command? response = WaitForCommand(request.MessageID);
        if (response != null)
        {
            m_isLoggedIn = (response.Header.Status != NTStatus.STATUS_SUCCESS);
            return response.Header.Status;
        }
        return NTStatus.STATUS_INVALID_SMB;
    }

    /// <summary>
    /// Releases a connection that is being abandoned, without reporting how it went. Neither
    /// call may throw: connections opened while following DFS referrals are released during a
    /// tree connect, where an exception would surface on a path that has never thrown.
    /// </summary>
    internal void LogoffAndDisconnect()
    {
        try
        {
            Logoff();
        }
        catch
        {
            // Logoff can also fail when a timed-out request consumed the last SMB credit.
        }
        finally
        {
            try
            {
                Disconnect();
            }
            catch
            {
                // Socket.Disconnect throws once the socket is gone
            }
        }
    }

    public List<string>? ListShares(out NTStatus status)
    {
        if (!m_isConnected || !m_isLoggedIn)
        {
            throw new InvalidOperationException("A login session must be successfully established before retrieving share list");
        }

        // IPC$ is never a DFS namespace, so there is nothing to resolve.
        ISMBFileStore? namedPipeShare = TreeConnect("IPC$", false, out status);
        if (namedPipeShare == null)
        {
            return null;
        }

        List<string>? shares = ServerServiceHelper.ListShares(namedPipeShare, ServerName, Cloudless.SMB.Services.ShareType.DiskDrive, out status);
        namedPipeShare.Disconnect();
        return shares;
    }

    public ISMBFileStore? TreeConnect(string shareName, out NTStatus status)
    {
        return TreeConnect(shareName, m_resolveDfsNamespace, out status);
    }

    /// <param name="resolveDfsNamespace">
    /// Request a DFS referral for the share before connecting, and connect to the namespace
    /// server it names. Suppressed while already resolving one, so a referral cannot chain
    /// indefinitely.
    /// </param>
    internal ISMBFileStore? TreeConnect(string shareName, bool resolveDfsNamespace, out NTStatus status)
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
            ISMBFileStore? namespaceStore = DfsNamespaceResolver.TryResolveNamespace(this, ServerName, shareName, out status);
            if (namespaceStore != null)
            {
                return namespaceStore;
            }
        }

        string sharePath = String.Format(@"\\{0}\{1}", m_serverName, shareName);
        TreeConnectRequest request = new TreeConnectRequest();
        request.Path = sharePath;
        TrySendCommand(request);
        SMB2Command? response = WaitForCommand(request.MessageID);
        if (response != null)
        {
            status = response.Header.Status;
            if (response.Header.Status == NTStatus.STATUS_SUCCESS && response is TreeConnectResponse treeConnectResponse)
            {
                bool encryptShareData = (treeConnectResponse.ShareFlags & ShareFlags.EncryptData) > 0;
                SMB2FileStore fileStore = new SMB2FileStore(this, response.Header.TreeID, m_encryptSessionData || encryptShareData);
                if ((treeConnectResponse.ShareFlags & ShareFlags.DfsRoot) > 0)
                {
                    // [MS-DFSC] The share is a DFS namespace root; wrap the file store so that DFS referrals are followed transparently.
                    return new SMB2DfsFileStore(this, ServerName, shareName, fileStore);
                }
                return fileStore;
            }
        }
        else
        {
            status = NTStatus.STATUS_INVALID_SMB;
        }
        return null;
    }

    public NTStatus Echo()
    {
        EchoRequest request = new EchoRequest();
        TrySendCommand(request);
        SMB2Command? response = WaitForCommand(request.MessageID);
        if (response != null)
        {
            return response.Header.Status;
        }
        else
        {
            return NTStatus.STATUS_INVALID_SMB;
        }
    }

    private void OnClientSocketReceive(IAsyncResult ar)
    {
        ConnectionState state = (ConnectionState)ar.AsyncState!;
        Socket clientSocket = state.ClientSocket;

        lock (state.ReceiveBuffer)
        {
            int numberOfBytesReceived = 0;
            try
            {
                numberOfBytesReceived = clientSocket.EndReceive(ar);
            }
            catch (ArgumentException) // The IAsyncResult object was not returned from the corresponding synchronous method on this class.
            {
                m_isConnected = false;
                state.ReceiveBuffer.Dispose();
                return;
            }
            catch (ObjectDisposedException)
            {
                m_isConnected = false;
                Log("[ReceiveCallback] EndReceive ObjectDisposedException");
                state.ReceiveBuffer.Dispose();
                return;
            }
            catch (SocketException ex)
            {
                m_isConnected = false;
                Log("[ReceiveCallback] EndReceive SocketException: " + ex.Message);
                state.ReceiveBuffer.Dispose();
                return;
            }

            if (numberOfBytesReceived == 0)
            {
                m_isConnected = false;
                state.ReceiveBuffer.Dispose();
            }
            else if (clientSocket.Connected)
            {
                NBTConnectionReceiveBuffer buffer = state.ReceiveBuffer;
                buffer.SetNumberOfBytesReceived(numberOfBytesReceived);
                ProcessConnectionBuffer(state);

                if (clientSocket.Connected)
                {
                    try
                    {
                        clientSocket.BeginReceive(buffer.Buffer, buffer.WriteOffset, buffer.AvailableLength, SocketFlags.None, new AsyncCallback(OnClientSocketReceive), state);
                    }
                    catch (ObjectDisposedException)
                    {
                        m_isConnected = false;
                        Log("[ReceiveCallback] BeginReceive ObjectDisposedException");
                        buffer.Dispose();
                    }
                    catch (SocketException ex)
                    {
                        m_isConnected = false;
                        Log("[ReceiveCallback] BeginReceive SocketException: " + ex.Message);
                        buffer.Dispose();
                    }
                }
            }
        }
    }

    private void ProcessConnectionBuffer(ConnectionState state)
    {
        NBTConnectionReceiveBuffer receiveBuffer = state.ReceiveBuffer;
        // An invalid message disposes the buffer, after which the rest of it must not be read
        while (!receiveBuffer.IsDisposed && receiveBuffer.HasCompletePacket())
        {
            Span<byte> packetBytes = receiveBuffer.PeekPacket();
            if ((SessionPacketTypeName)packetBytes[0] == SessionPacketTypeName.SessionMessage)
            {
                // The message is read in place, so the packet stays in the buffer until it has been processed
                int requiredBufferLength = ProcessSessionMessage(packetBytes.Slice(SessionPacket.HeaderLength), state);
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
    private int ProcessSessionMessage(Span<byte> message, ConnectionState state)
    {
        int requiredBufferLength = 0;
        Span<byte> messageBytes;
        bool isEncrypted = m_dialect >= SMB2Dialect.SMB300 && SMB2TransformHeader.IsTransformHeader(message, 0);
        if (isEncrypted)
        {
            try
            {
                if (m_decryptionKey == null)
                {
                    // Keys exist only once a session is set up, so nothing sent before that can be encrypted
                    throw new System.Security.Cryptography.CryptographicException("Encrypted message received before the session was set up");
                }
                SMB2TransformHeader transformHeader = new SMB2TransformHeader(message, 0);
                byte[] encryptedMessage = ByteReader.ReadBytes(message, SMB2TransformHeader.Length, (int)transformHeader.OriginalMessageSize);
                messageBytes = SMB2Cryptography.DecryptMessage(m_decryptionKey, transformHeader, encryptedMessage);
            }
            catch (Exception ex)
            {
                // Before, this threw on the socket's receive thread, which ended the whole process
                Log("Invalid encrypted SMB2 response: " + ex.Message);
                state.ClientSocket.Close();
                m_isConnected = false;
                state.ReceiveBuffer.Dispose();
                return 0;
            }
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
            m_isConnected = false;
            state.ReceiveBuffer.Dispose();
            return 0;
        }

        if (m_preauthIntegrityHashValue != null && (command is NegotiateResponse || (command is SessionSetupResponse sessionSetupResponse && sessionSetupResponse.Header.Status == NTStatus.STATUS_MORE_PROCESSING_REQUIRED)))
        {
            m_preauthIntegrityHashValue = SMB2Cryptography.ComputeHash(HashAlgorithm.SHA512, [.. m_preauthIntegrityHashValue, .. messageBytes]);
        }

        m_availableCredits += command.Header.Credits;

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

            if (command.Header.IsAsync && command is ChangeNotifyResponse changeNotifyResponse)
            {
                ProcessChangeNotifyResponse(changeNotifyResponse);
                return requiredBufferLength;
            }

            lock (m_incomingQueueLock)
            {
                m_incomingQueue.Add(command);
                m_incomingQueueEventHandle.Set();
            }
        }
        return requiredBufferLength;
    }

    private void ProcessPacket(SessionPacket packet, ConnectionState state)
    {
        if ((packet is PositiveSessionResponsePacket || packet is NegativeSessionResponsePacket) && m_transport == SMBTransportType.NetBiosOverTCP)
        {
            m_sessionResponsePacket = packet;
            m_sessionResponseEventHandle.Set();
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

    internal SMB2Command? WaitForCommand(ulong messageID)
    {
        return WaitForCommand(messageID, out bool _);
    }

    internal SMB2Command? WaitForCommand(ulong messageID, out bool connectionTerminated)
    {
        return WaitForCommand(messageID, false, out connectionTerminated);
    }

    internal SMB2Command? WaitForCommand(ulong messageID, bool returnInterimResponse, out bool connectionTerminated)
    {
        connectionTerminated = false;
        Stopwatch stopwatch = new Stopwatch();
        stopwatch.Start();
        while (stopwatch.ElapsedMilliseconds < m_responseTimeoutInMilliseconds && !(connectionTerminated = !ClientSocket.Connected))
        {
            lock (m_incomingQueueLock)
            {
                for (int index = 0; index < m_incomingQueue.Count; index++)
                {
                    SMB2Command command = m_incomingQueue[index];

                    if (command.Header.MessageID == messageID)
                    {
                        m_incomingQueue.RemoveAt(index);
                        if (!returnInterimResponse && command.Header.IsAsync && command.Header.Status == NTStatus.STATUS_PENDING)
                        {
                            index--;
                            continue;
                        }
                        return command;
                    }
                }
            }
            m_incomingQueueEventHandle.WaitOne(100);
        }
        return null;
    }

    internal SessionPacket? WaitForSessionResponsePacket()
    {
        Stopwatch stopwatch = new Stopwatch();
        stopwatch.Start();
        while (stopwatch.ElapsedMilliseconds < m_responseTimeoutInMilliseconds)
        {
            if (m_sessionResponsePacket != null)
            {
                SessionPacket result = m_sessionResponsePacket;
                m_sessionResponsePacket = null;
                return result;
            }

            m_sessionResponseEventHandle.WaitOne(100);
        }

        return null;
    }

    internal void RegisterNotifyChange(ulong asyncID, OnNotifyChangeCompleted onNotifyChangeCompleted, object context)
    {
        lock (m_asyncIDToNotifyChangeHandler)
        {
            m_asyncIDToNotifyChangeHandler[asyncID] = new KeyValuePair<OnNotifyChangeCompleted, object>(onNotifyChangeCompleted, context);
        }
    }

    internal void RemoveNotifyChangeRegistration(ulong asyncID)
    {
        lock (m_asyncIDToNotifyChangeHandler)
        {
            m_asyncIDToNotifyChangeHandler.Remove(asyncID);
        }
    }

    private void ProcessChangeNotifyResponse(ChangeNotifyResponse response)
    {
        lock (m_asyncIDToNotifyChangeHandler)
        {
            if (m_asyncIDToNotifyChangeHandler.TryGetValue(response.Header.AsyncID, out KeyValuePair<OnNotifyChangeCompleted, object> onNotifyChangeHandler))
            {
                m_asyncIDToNotifyChangeHandler.Remove(response.Header.AsyncID);
                OnNotifyChangeCompleted onNotifyChangeCompleted = onNotifyChangeHandler.Key;
                object context = onNotifyChangeHandler.Value;
                onNotifyChangeCompleted(response.Header.Status, response.OutputBuffer, context);
            }
            else
            {
                Log($"ChangeNotify response contains unexpected AsyncID: {response.Header.AsyncID}");
            }
        }
    }

    private void Log(string message)
    {
        System.Diagnostics.Debug.Print(message);
    }

    internal void TrySendCommand(SMB2Command request)
    {
        TrySendCommand(request, m_encryptSessionData);
    }

    internal void TrySendCommand(SMB2Command request, bool encryptData)
    {
        if (!m_connectionSupportsMultiCredit && request.Header.CreditCharge > 1)
        {
            throw new Exception("Attempted to read or write more data than allowed for this connection");
        }

        if (!m_connectionSupportsMultiCredit)
        {
            // [MS-SMB2] 3.2.4.1.5 If [..] Connection.SupportsMultiCredit is FALSE, CreditCharge SHOULD be set to 0.
            request.Header.CreditCharge = 0;
            request.Header.Credits = 1;
            m_availableCredits -= 1;
        }
        else
        {
            if (request.Header.CreditCharge == 0)
            {
                // [MS-SMB2] 3.2.4.1.5 If Connection.SupportsMultiCredit is TRUE:
                // For READ, WRITE, IOCTL, and QUERY_DIRECTORY requests, CreditCharge field in the SMB2 header SHOULD be set to [..] the value computed.
                // For all other requests, the client MUST set CreditCharge to 1.
                request.Header.CreditCharge = 1;
            }

            if (m_availableCredits < request.Header.CreditCharge)
            {
                throw new Exception("Not enough credits");
            }

            m_availableCredits -= request.Header.CreditCharge;

            if (m_availableCredits < DesiredCredits)
            {
                request.Header.Credits += (ushort)(DesiredCredits - m_availableCredits);
            }
        }

        request.Header.MessageID = m_messageID;
        request.Header.SessionID = m_sessionID;
        // [MS-SMB2] If the client encrypts the message [..] then the client MUST set the Signature field of the SMB2 header to zero
        bool sign = false;
        if (m_signingRequired && !encryptData)
        {
            // There is no signing key until the session is set up (a logoff after a failed login has none)
            request.Header.IsSigned = (m_signingKey != null && m_sessionID != 0 && ((request.CommandName == SMB2CommandName.TreeConnect || request.Header.TreeID != 0) ||
                                                            (m_dialect >= SMB2Dialect.SMB300 && request.CommandName == SMB2CommandName.Logoff)));
            sign = request.Header.IsSigned;
        }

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
        TrySendCommand(ClientSocket, request, packet, encryptData ? m_encryptionKey : null);
        // For NegotiateRequest it is possible that at this point the response was
        // already received and m_connectionSupportsMultiCredit is set to true.
        if (!m_connectionSupportsMultiCredit || request is NegotiateRequest)
        {
            m_messageID++;
        }
        else
        {
            m_messageID += request.Header.CreditCharge;
        }
    }

    /// <remarks>SMB 3.1.1 only</remarks>
    private List<NegotiateContext> GetNegotiateContextList()
    {
        PreAuthIntegrityCapabilities preAuthIntegrityCapabilities = new PreAuthIntegrityCapabilities();
        preAuthIntegrityCapabilities.HashAlgorithms.Add(HashAlgorithm.SHA512);
        preAuthIntegrityCapabilities.Salt = new byte[32];
        new Random().NextBytes(preAuthIntegrityCapabilities.Salt);

        EncryptionCapabilities encryptionCapabilities = new EncryptionCapabilities();
        encryptionCapabilities.Ciphers.Add(CipherAlgorithm.Aes128Ccm);

        return new List<NegotiateContext>()
        {
            preAuthIntegrityCapabilities,
            encryptionCapabilities
        };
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

    /// <param name="packet">The request, serialized (and signed if it is signed)</param>
    private void TrySendCommand(Socket socket, SMB2Command request, PooledSessionMessagePacket packet, byte[]? encryptionKey)
    {
        ReadOnlySpan<byte> requestBytes = packet.MessageBuffer.AsSpan(0, packet.MessageLength);
        if (encryptionKey != null)
        {
            SessionMessagePacket encryptedPacket = new SessionMessagePacket();
            encryptedPacket.Trailer = SMB2Cryptography.TransformMessage(encryptionKey, requestBytes.ToArray(), request.Header.SessionID);
            packet.ReturnBuffer();
            TrySendPacket(socket, encryptedPacket);
        }
        else
        {
            if (m_preauthIntegrityHashValue != null && (request is NegotiateRequest || request is SessionSetupRequest))
            {
                m_preauthIntegrityHashValue = SMB2Cryptography.ComputeHash(HashAlgorithm.SHA512, [.. m_preauthIntegrityHashValue, .. requestBytes]);
            }
            TrySendPacket(socket, packet);
        }
    }

    private void TrySendPacket(Socket socket, SessionPacket packet)
    {
        try
        {
            packet.Send(socket);
        }
        catch (SocketException)
        {
            m_isConnected = false;
        }
        catch (ObjectDisposedException)
        {
            m_isConnected = false;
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
    internal SMB2Client? ConnectAndLoginToDfsTarget(string serverName)
    {
        if (m_authenticationClient == null)
        {
            return null;
        }

        SMB2Client targetClient = new SMB2Client(m_responseTimeoutInMilliseconds, m_enableSMB311Support, m_resolveDfsNamespace);
        try
        {
            if (!targetClient.Connect(serverName, m_transport))
            {
                return null;
            }
        }
        catch
        {
            // Connect throws when the server name cannot be resolved
            return null;
        }

        m_authenticationClient.ResetSecurityContext(CreateSpn(serverName));
        NTStatus loginStatus = targetClient.Login(m_authenticationClient);
        if (loginStatus != NTStatus.STATUS_SUCCESS)
        {
            targetClient.Disconnect();
            return null;
        }

        return targetClient;
    }
}
