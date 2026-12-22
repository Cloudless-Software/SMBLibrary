/* Copyright (C) 2014-2024 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

public partial class SMBServer
{
    public static readonly int NetBiosOverTCPPort = 139;
    public static readonly int DirectTCPPort = 445;
    private static readonly TimeSpan InactivityMonitoringInterval = TimeSpan.FromSeconds(30);

    private SMBShareCollection m_shares; // e.g. Shared folders
    private GSSProvider m_securityProvider;
    private NamedPipeShare m_services; // Named pipes
    private Guid m_serverGuid;

    private ConnectionManager m_connectionManager;
    private CancellationTokenSource? m_sendSMBKeepAliveCancellationTokenSource;

    private IPAddress? m_serverAddress;
    private SMBTransportType m_transport;
    private Socket? m_listenerSocket;
    private bool m_listening;
    private DateTime m_serverStartTime;

    public event EventHandler<ConnectionRequestEventArgs>? ConnectionRequested;
    public event EventHandler<LogEntry>? LogEntryAdded;

    public SMBServer(SMBShareCollection shares, GSSProvider securityProvider)
    {
        m_shares = shares;
        m_securityProvider = securityProvider;
        m_services = new NamedPipeShare(shares.ListShares());
        m_serverGuid = Guid.NewGuid();
        m_connectionManager = new ConnectionManager();
    }

    /// <summary>
    /// Encrypt every session that is not a guest session ([MS-SMB2] EncryptData and RejectUnencryptedAccess). A client
    /// that cannot encrypt cannot log on. When false, every such session is signed, and is encrypted only when the
    /// client chooses to. Applies to the sessions set up after it is changed.
    /// </summary>
    public bool EncryptData { get; set; }

    /// <summary>
    /// Starts the server. It serves SMB 3.1.1, and SMB 3.0 to clients without it; SMB1, SMB 2.0.2 and SMB 2.1 are
    /// not supported.
    /// </summary>
    public void Start(IPAddress serverAddress, SMBTransportType transport)
    {
        Start(serverAddress, transport, null);
    }

    /// <param name="connectionInactivityTimeout">
    /// The duration after which an unsolicited ECHO response will be sent if no data has been sent or received.
    /// Some broken NATs will reply to TCP KeepAlive even after the client initiating the connection has long gone,
    /// to prevent such connections from hanging around indefinitely, this parameter can be used.
    /// </param>
    /// <exception cref="System.Net.Sockets.SocketException"></exception>
    public void Start(IPAddress serverAddress, SMBTransportType transport, TimeSpan? connectionInactivityTimeout)
    {
        int port = (transport == SMBTransportType.DirectTCPTransport ? DirectTCPPort : NetBiosOverTCPPort);
        Start(serverAddress, transport, port, connectionInactivityTimeout);
    }

    protected internal void Start(IPAddress serverAddress, SMBTransportType transport, int port, TimeSpan? connectionInactivityTimeout)
    {
        if (!m_listening)
        {
            Log(Severity.Information, "Starting server");
            m_serverAddress = serverAddress;
            m_transport = transport;
            m_listening = true;
            m_serverStartTime = DateTime.Now;

            m_listenerSocket = new Socket(m_serverAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            m_listenerSocket.Bind(new IPEndPoint(m_serverAddress, port));
            m_listenerSocket.Listen((int)SocketOptionName.MaxConnections);
            _ = AcceptConnectionsAsync(m_listenerSocket);

            if (connectionInactivityTimeout.HasValue)
            {
                m_sendSMBKeepAliveCancellationTokenSource = new CancellationTokenSource();
                _ = SendSMBKeepAliveAsync(connectionInactivityTimeout.Value, m_sendSMBKeepAliveCancellationTokenSource.Token);
            }
        }
    }

    /// <summary>
    /// Stops listening and closes every connection. The open files of those connections are closed in the background:
    /// use StopAsync to wait for that.
    /// </summary>
    public void Stop()
    {
        Log(Severity.Information, "Stopping server");
        m_listening = false;
        m_sendSMBKeepAliveCancellationTokenSource?.Cancel();
        if (m_listenerSocket != null)
        {
            SocketUtils.ReleaseSocket(m_listenerSocket);
        }
        m_connectionManager.ReleaseAllConnections();
    }

    /// <summary>
    /// Stops the server, and completes once every file the clients had open has been closed in its file store, so the
    /// stores can then be disposed.
    /// </summary>
    public Task StopAsync()
    {
        Stop();
        return m_connectionManager.WaitForSessionsClosedAsync();
    }

    private async Task SendSMBKeepAliveAsync(TimeSpan connectionInactivityTimeout, CancellationToken cancellationToken)
    {
        using PeriodicTimer timer = new PeriodicTimer(InactivityMonitoringInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                m_connectionManager.SendSMBKeepAlive(connectionInactivityTimeout);
            }
        }
        catch (OperationCanceledException)
        {
            // The server stopped
        }
        catch (Exception ex)
        {
            // This runs on its own, so an exception would go unseen
            Log(Severity.Error, "Unhandled exception while sending keep-alives: {0}", ex.ToString());
        }
    }

    /// <summary>
    /// Accepts connections until the listener is closed.
    /// </summary>
    private async Task AcceptConnectionsAsync(Socket listenerSocket)
    {
        while (true)
        {
            Socket clientSocket;
            try
            {
                clientSocket = await listenerSocket.AcceptAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset || ex.SocketErrorCode == SocketError.TimedOut)
            {
                // The client closed the connection, or stopped answering, before it was accepted
                Log(Severity.Debug, "Connection request error {0}", ex.ErrorCode);
                continue;
            }
            catch (SocketException ex)
            {
                if (m_listening)
                {
                    Log(Severity.Error, "The server stopped accepting connections. Socket error code: {0}", ex.ErrorCode);
                }
                return;
            }

            try
            {
                AcceptConnection(clientSocket);
            }
            catch (Exception ex)
            {
                // A ConnectionRequested handler threw, or the socket closed while it was being set up
                Log(Severity.Error, "Unhandled exception while accepting a connection: {0}", ex.ToString());
                clientSocket.Close();
            }
        }
    }

    private void AcceptConnection(Socket clientSocket)
    {
        // Windows will set the TCP keepalive timeout to 120 seconds for an SMB connection
        SocketUtils.SetKeepAlive(clientSocket, TimeSpan.FromMinutes(2));
        // Disable the Nagle Algorithm for this tcp socket:
        clientSocket.NoDelay = true;
        // An accepted socket always has a remote end point
        IPEndPoint clientEndPoint = (IPEndPoint)clientSocket.RemoteEndPoint!;
        EventHandler<ConnectionRequestEventArgs>? handler = ConnectionRequested;
        bool acceptConnection = true;
        if (handler != null)
        {
            ConnectionRequestEventArgs connectionRequestArgs = new ConnectionRequestEventArgs(clientEndPoint);
            handler(this, connectionRequestArgs);
            acceptConnection = connectionRequestArgs.Accept;
        }

        if (!acceptConnection)
        {
            Log(Severity.Verbose, "[{0}:{1}] New connection request rejected", clientEndPoint.Address, clientEndPoint.Port);
            clientSocket.Close();
            return;
        }

        ConnectionState state = new ConnectionState(clientSocket, clientEndPoint, Log);
        state.LogToServer(Severity.Verbose, "New connection request accepted");
        _ = ProcessSendQueueAsync(state);
        _ = ProcessConnectionAsync(state);
    }

    /// <summary>
    /// Receives and processes the connection's packets until it ends, then gives back its receive buffer. Only this
    /// loop uses the receive buffer, so it is never given back while a receive may still write into it.
    /// </summary>
    private async Task ProcessConnectionAsync(ConnectionState state)
    {
        Socket clientSocket = state.ClientSocket;
        NBTConnectionReceiveBuffer receiveBuffer = state.ReceiveBuffer;
        try
        {
            while (true)
            {
                int numberOfBytesReceived;
                try
                {
                    // Direct TCP transport packet is actually an NBT Session Message Packet,
                    // So in either case (NetBios over TCP or Direct TCP Transport) we will receive an NBT packet.
                    Memory<byte> available = receiveBuffer.Buffer.AsMemory(receiveBuffer.WriteOffset, receiveBuffer.AvailableLength);
                    numberOfBytesReceived = await clientSocket.ReceiveAsync(available, SocketFlags.None).ConfigureAwait(false);
                }
                catch (ObjectDisposedException)
                {
                    state.LogToServer(Severity.Debug, "The connection was terminated");
                    m_connectionManager.ReleaseConnection(state);
                    return;
                }
                catch (SocketException ex)
                {
                    if (ex.SocketErrorCode == SocketError.ConnectionReset)
                    {
                        state.LogToServer(Severity.Debug, "The connection was forcibly closed by the remote host");
                    }
                    else
                    {
                        state.LogToServer(Severity.Debug, "The connection was terminated, Socket error code: {0}", ex.ErrorCode);
                    }
                    m_connectionManager.ReleaseConnection(state);
                    return;
                }

                if (!m_listening || state.IsReleased)
                {
                    m_connectionManager.ReleaseConnection(state);
                    return;
                }

                if (numberOfBytesReceived == 0)
                {
                    state.LogToServer(Severity.Debug, "The client closed the connection");
                    m_connectionManager.ReleaseConnection(state);
                    return;
                }

                state.UpdateLastReceiveDT();
                receiveBuffer.SetNumberOfBytesReceived(numberOfBytesReceived);
                // Becomes the connection's SMB2ConnectionState once it negotiates SMB2
                ProcessConnectionBuffer(ref state);
                // ProcessConnectionBuffer releases the connection when it rejects a packet; there is nothing more to receive then.
                if (state.IsReleased)
                {
                    return;
                }
            }
        }
        catch (Exception ex)
        {
            // This runs on its own, so an exception would go unseen. Disconnect this client only.
            state.LogToServer(Severity.Error, "Unhandled exception while receiving: {0}", ex.ToString());
            m_connectionManager.ReleaseConnection(state);
        }
        finally
        {
            receiveBuffer.Dispose();
        }
    }
    private void ProcessConnectionBuffer(ref ConnectionState state)
    {
        NBTConnectionReceiveBuffer receiveBuffer = state.ReceiveBuffer;
        // A rejected packet releases the connection, after which the buffer is disposed and the rest of it must not be read.
        while (!state.IsReleased && receiveBuffer.HasCompletePacket())
        {
            if (TryProcessSMB2Packet(receiveBuffer, ref state))
            {
                continue;
            }

            SessionPacket? packet = null;
            try
            {
                packet = receiveBuffer.DequeuePacket();
            }
            catch (Exception ex)
            {
                state.LogToServer(Severity.Warning, "Rejected Invalid NetBIOS session packet: {0}", ex.Message);
                m_connectionManager.ReleaseConnection(state);
                break;
            }

            if (packet != null)
            {
                try
                {
                    ProcessPacket(packet, ref state);
                }
                catch (Exception ex)
                {
                    // This runs on a socket callback, where an exception would end the whole process.
                    // Disconnect this client only, as tree requests already do (see ProcessTreeRequests).
                    state.LogToServer(Severity.Error, "Unhandled exception while processing packet: {0}", ex.ToString());
                    m_connectionManager.ReleaseConnection(state);
                    break;
                }
            }
        }
    }

    /// <summary>
    /// Processes the next packet if it is an SMB2 message, plain or encrypted. The request chain is read straight from
    /// the receive buffer, so the message is not copied first. Each request copies the data it keeps.
    /// </summary>
    /// <returns>false if the next packet is not an SMB2 message, and is still in the buffer</returns>
    private bool TryProcessSMB2Packet(NBTConnectionReceiveBuffer receiveBuffer, ref ConnectionState state)
    {
        ReadOnlySpan<byte> packetBytes = receiveBuffer.PeekPacket();
        if ((SessionPacketTypeName)packetBytes[0] != SessionPacketTypeName.SessionMessage)
        {
            return false;
        }
        ReadOnlySpan<byte> message = packetBytes.Slice(SessionPacket.HeaderLength);
        bool isEncrypted = message.StartsWith(SMB2TransformHeader.ProtocolSignature);
        if (!isEncrypted && !SMB2Header.IsValidSMB2Header(message))
        {
            return false;
        }

        // The buffer is disposed when the connection is released, so the packet is only removed when it is kept.
        if (!AcceptSMB2(state))
        {
            state.LogToServer(Severity.Verbose, "Rejected SMB2 message");
            m_connectionManager.ReleaseConnection(state);
            return true;
        }

        List<SMB2Command> requestChain;
        byte[]? decryptedBuffer = null;
        try
        {
            ReadOnlySpan<byte> smb2Message = message;
            if (isEncrypted)
            {
                if (state is not SMB2ConnectionState encryptedState || !TryDecrypt(message, encryptedState, out decryptedBuffer, out int decryptedLength))
                {
                    // [MS-SMB2] 3.3.5.2.1.1 A message that cannot be decrypted disconnects the connection
                    state.LogToServer(Severity.Warning, "Rejected encrypted SMB2 message: it is not valid, its session is unknown or cannot be encrypted, or it was changed on the way");
                    m_connectionManager.ReleaseConnection(state);
                    return true;
                }
                smb2Message = decryptedBuffer.AsSpan(0, decryptedLength);
                if (!SMB2Header.IsValidSMB2Header(smb2Message))
                {
                    state.LogToServer(Severity.Warning, "Rejected encrypted SMB2 message: it does not hold an SMB2 message");
                    m_connectionManager.ReleaseConnection(state);
                    return true;
                }
            }

            try
            {
                requestChain = SMB2Command.ReadRequestChain(smb2Message, 0);
            }
            catch (Exception ex)
            {
                state.LogToServer(Severity.Warning, "Invalid SMB2 request chain: " + ex.Message);
                m_connectionManager.ReleaseConnection(state);
                return true;
            }

            if (isEncrypted && !IsChainOfSession(requestChain, SMB2Cipher.ReadTransformSessionID(message)))
            {
                // [MS-SMB2] 3.3.5.2.1.1 The decrypted requests must belong to the session the message was encrypted for
                state.LogToServer(Severity.Warning, "Rejected encrypted SMB2 message: it holds a request of another session");
                m_connectionManager.ReleaseConnection(state);
                return true;
            }

            if (state is SMB2ConnectionState checkedState)
            {
                CheckRequests(smb2Message, requestChain, checkedState, isEncrypted);
            }
            else if (requestChain.Count == 1 && requestChain[0] is NegotiateRequest negotiateRequest && negotiateRequest.Dialects.Contains(SMB2Dialect.SMB311))
            {
                // [MS-SMB2] 3.3.5.4 Hashed into the preauth integrity hash
                negotiateRequest.ReceivedMessageBytes = smb2Message.ToArray();
            }
        }
        finally
        {
            if (decryptedBuffer != null)
            {
                ArrayPool<byte>.Shared.Return(decryptedBuffer);
            }
        }
        int packetLength = packetBytes.Length;
        receiveBuffer.RemovePacket();

        if (state is not SMB2ConnectionState smb2State)
        {
            state.LogToServer(Severity.Verbose, "SMB2 request chain received: {0} requests, First request: {1}, Packet length: {2}", requestChain.Count, requestChain[0].CommandName.ToString(), packetLength);
            try
            {
                ProcessNegotiateRequest(requestChain, ref state);
            }
            catch (Exception ex)
            {
                // This runs on a socket callback, where an exception would end the whole process.
                // Disconnect this client only, as request lanes do (see ProcessRequestLaneAsync).
                state.LogToServer(Severity.Error, "Unhandled exception while processing packet: {0}", ex.ToString());
                m_connectionManager.ReleaseConnection(state);
            }
        }
        else if (!TryProcessCancelRequest(requestChain, smb2State))
        {
            QueueRequestChain(requestChain, smb2State);
        }
        return true;
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.2.1.1 Decrypts a message with the key of the session its transform header names, into a pooled
    /// buffer that the caller gives back.
    /// </summary>
    /// <returns>false if the message is not valid, its session is unknown or has no key (a guest session), or it does
    /// not decrypt</returns>
    private static bool TryDecrypt(ReadOnlySpan<byte> message, SMB2ConnectionState state, [NotNullWhen(true)] out byte[]? decryptedBuffer, out int decryptedLength)
    {
        decryptedBuffer = null;
        decryptedLength = 0;
        if (!SMB2Cipher.TryReadTransformHeader(message, out ulong sessionID, out int originalMessageSize))
        {
            return false;
        }
        SMB2Cipher? decryptor = state.GetSession(sessionID)?.Decryptor;
        if (decryptor == null)
        {
            return false;
        }
        byte[] buffer = ArrayPool<byte>.Shared.Rent(originalMessageSize);
        if (!decryptor.TryDecrypt(message, buffer.AsSpan(0, originalMessageSize)))
        {
            ArrayPool<byte>.Shared.Return(buffer);
            return false;
        }
        decryptedBuffer = buffer;
        decryptedLength = originalMessageSize;
        return true;
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.2.1.1 The first request is of the session, and so is each later one: a related request by being
    /// related, or by naming the session.
    /// </summary>
    private static bool IsChainOfSession(List<SMB2Command> requestChain, ulong sessionID)
    {
        for (int index = 0; index < requestChain.Count; index++)
        {
            SMB2Header header = requestChain[index].Header;
            bool related = index > 0 && header.IsRelatedOperations;
            if (header.SessionID != sessionID && !(related && header.SessionID == UInt64.MaxValue))
            {
                return false;
            }
            if (index == 0 && header.IsRelatedOperations)
            {
                return false;
            }
        }
        return true;
    }
    private bool AcceptSMB2(ConnectionState state)
    {
        return (state.Dialect == SMBDialect.NotSet || state.Dialect == SMBDialect.SMB300 || state.Dialect == SMBDialect.SMB311);
    }

    private void ProcessPacket(SessionPacket packet, ref ConnectionState state)
    {
        if (packet is SessionMessagePacket)
        {
            // SMB2 messages are processed by TryProcessSMB2Packet. The only SMB1 message accepted is the
            // SMB_COM_NEGOTIATE that a client uses to move to SMB2 ([MS-SMB2] 3.3.5.3).
            if (SMB2.NegotiateHelper.IsSMB1Message(packet.Trailer))
            {
                List<string> smb2Dialects = (state.Dialect == SMBDialect.NotSet) ? SMB2.NegotiateHelper.FindSMB2Dialects(packet.Trailer) : new List<string>();
                if (smb2Dialects.Contains(SMB2.NegotiateHelper.SMB2xxxDialect))
                {
                    state.LogToServer(Severity.Verbose, "SMB1 negotiate received, moving to SMB2");
                    SMB2Command response = SMB2.NegotiateHelper.GetWildcardNegotiateResponse(m_securityProvider, state, m_transport, m_serverGuid, m_serverStartTime);
                    EnqueueResponse(state, response);
                    return;
                }

                // [MS-SMB2] 3.3.5.3.2 If the string is not present in the dialect list and the server does not implement SMB,
                // the server MUST disconnect the connection [..] without sending a response.
                state.LogToServer(Severity.Verbose, "Rejected SMB1 message");
                m_connectionManager.ReleaseConnection(state);
            }
            else
            {
                state.LogToServer(Severity.Warning, "Invalid SMB message");
                m_connectionManager.ReleaseConnection(state);
            }
        }
        else if (packet is SessionRequestPacket && m_transport == SMBTransportType.NetBiosOverTCP)
        {
            PositiveSessionResponsePacket response = new PositiveSessionResponsePacket();
            state.SendQueue.Enqueue(response);
        }
        else if (packet is SessionKeepAlivePacket && m_transport == SMBTransportType.NetBiosOverTCP)
        {
            // [RFC 1001] NetBIOS session keep alives do not require a response from the NetBIOS peer
        }
        else
        {
            state.LogToServer(Severity.Warning, "Inappropriate NetBIOS session packet");
            m_connectionManager.ReleaseConnection(state);
            return;
        }
    }

    /// <summary>
    /// Sends the connection's packets in order until its send queue is closed. A failed send closes the socket, which
    /// ends the receive loop, and the receive loop releases the connection.
    /// </summary>
    private static async Task ProcessSendQueueAsync(ConnectionState state)
    {
        try
        {
            await foreach (SessionPacket packet in state.SendQueue.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                try
                {
                    await packet.SendAsync(state.ClientSocket).ConfigureAwait(false);
                }
                catch (SocketException ex)
                {
                    state.LogToServer(Severity.Debug, "Failed to send packet. SocketException: {0}", ex.Message);
                    SocketUtils.ReleaseSocket(state.ClientSocket);
                    return;
                }
                catch (ObjectDisposedException)
                {
                    state.LogToServer(Severity.Debug, "Failed to send packet. ObjectDisposedException.");
                    return;
                }
                state.UpdateLastSendDT();
            }
        }
        catch (Exception ex)
        {
            // This runs on its own, so an exception would go unseen. Disconnect this client only.
            state.LogToServer(Severity.Error, "Unhandled exception while sending: {0}", ex.ToString());
            SocketUtils.ReleaseSocket(state.ClientSocket);
        }
        finally
        {
            // Packets queued from now on are dropped, and those still queued give back their buffers
            state.SendQueue.Close();
            state.SendQueue.DiscardQueued();
        }
    }
    public List<SessionInformation> GetSessionsInformation()
    {
        return m_connectionManager.GetSessionsInformation();
    }

    public void TerminateConnection(IPEndPoint clientEndPoint)
    {
        m_connectionManager.ReleaseConnection(clientEndPoint);
    }

    private void Log(Severity severity, string message)
    {
        // To be thread-safe we must capture the delegate reference first
        EventHandler<LogEntry>? handler = LogEntryAdded;
        if (handler != null)
        {
            handler(this, new LogEntry(DateTime.Now, severity, "SMB Server", message));
        }
    }

    private void Log(Severity severity, string message, params object[] args)
    {
        Log(severity, String.Format(message, args));
    }
}
