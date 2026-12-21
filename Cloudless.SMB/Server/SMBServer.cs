/* Copyright (C) 2014-2024 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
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
    private static readonly int InactivityMonitoringInterval = 30000; // Check every 30 seconds

    private SMBShareCollection m_shares; // e.g. Shared folders
    private GSSProvider m_securityProvider;
    private NamedPipeShare m_services; // Named pipes
    private Guid m_serverGuid;

    private ConnectionManager m_connectionManager;
    private Thread? m_sendSMBKeepAliveThread;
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
    /// Starts the server. It serves SMB 3.0; SMB1, SMB 2.0.2 and SMB 2.1 are not supported.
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
            m_listenerSocket.BeginAccept(ConnectRequestCallback, m_listenerSocket);

            if (connectionInactivityTimeout.HasValue)
            {
                m_sendSMBKeepAliveCancellationTokenSource = new CancellationTokenSource();
                m_sendSMBKeepAliveThread = new Thread(delegate()
                {
                    while (m_listening)
                    {
                        bool cancelled = m_sendSMBKeepAliveCancellationTokenSource.Token.WaitHandle.WaitOne(InactivityMonitoringInterval);
                        if (cancelled)
                        {
                            return;
                        }
                        m_connectionManager.SendSMBKeepAlive(connectionInactivityTimeout.Value);
                    }
                });
                m_sendSMBKeepAliveThread.IsBackground = true;
                m_sendSMBKeepAliveThread.Start();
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
        if (m_sendSMBKeepAliveThread != null)
        {
            m_sendSMBKeepAliveCancellationTokenSource?.Cancel();
        }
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

    // This method accepts new connections
    private void ConnectRequestCallback(IAsyncResult ar)
    {
        Socket listenerSocket = (Socket)ar.AsyncState!;

        Socket clientSocket;
        try
        {
            clientSocket = listenerSocket.EndAccept(ar);
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        catch (SocketException ex)
        {
            const int WSAECONNRESET = 10054; // The client may have closed the connection before we start to process the connection request.
            const int WSAETIMEDOUT = 10060; // The client did not properly respond after a period of time.
            // When we get WSAECONNRESET or WSAETIMEDOUT, we have to continue to accept other connection requests.
            // See http://stackoverflow.com/questions/7704417/socket-endaccept-error-10054
            if (ex.ErrorCode == WSAECONNRESET || ex.ErrorCode == WSAETIMEDOUT)
            {
                AcceptNextConnection(listenerSocket);
            }
            Log(Severity.Debug, "Connection request error {0}", ex.ErrorCode);
            return;
        }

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

        if (acceptConnection)
        {
            ConnectionState state = new ConnectionState(clientSocket, clientEndPoint, Log);
            state.LogToServer(Severity.Verbose, "New connection request accepted");
            Thread senderThread = new Thread(delegate()
            {
                ProcessSendQueue(state);
            });
            senderThread.IsBackground = true;
            senderThread.Start();

            try
            {
                // Direct TCP transport packet is actually an NBT Session Message Packet,
                // So in either case (NetBios over TCP or Direct TCP Transport) we will receive an NBT packet.
                clientSocket.BeginReceive(state.ReceiveBuffer.Buffer, state.ReceiveBuffer.WriteOffset, state.ReceiveBuffer.AvailableLength, 0, ReceiveCallback, state);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (SocketException)
            {
            }
        }
        else
        {
            Log(Severity.Verbose, "[{0}:{1}] New connection request rejected", clientEndPoint.Address, clientEndPoint.Port);
            clientSocket.Close();
        }

        AcceptNextConnection(listenerSocket);
    }

    private void AcceptNextConnection(Socket listenerSocket)
    {
        try
        {
            listenerSocket.BeginAccept(ConnectRequestCallback, listenerSocket);
        }
        catch (ObjectDisposedException)
        {
            // Stop closed the listener while this connection was being accepted. Before, this exception was thrown on a
            // thread pool thread, which ended the whole process.
        }
    }

    private void ReceiveCallback(IAsyncResult result)
    {
        ConnectionState state = (ConnectionState)result.AsyncState!;
        Socket clientSocket = state.ClientSocket;

        lock (state.ReceiveBuffer)
        {
            if (!m_listening)
            {
                clientSocket.Close();
                return;
            }

            int numberOfBytesReceived;
            try
            {
                numberOfBytesReceived = clientSocket.EndReceive(result);
            }
            catch (ObjectDisposedException)
            {
                state.LogToServer(Severity.Debug, "The connection was terminated");
                m_connectionManager.ReleaseConnection(state);
                return;
            }
            catch (SocketException ex)
            {
                const int WSAECONNRESET = 10054;
                if (ex.ErrorCode == WSAECONNRESET)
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

            if (numberOfBytesReceived == 0)
            {
                state.LogToServer(Severity.Debug, "The client closed the connection");
                m_connectionManager.ReleaseConnection(state);
                return;
            }

            state.UpdateLastReceiveDT();
            NBTConnectionReceiveBuffer receiveBuffer = state.ReceiveBuffer;
            receiveBuffer.SetNumberOfBytesReceived(numberOfBytesReceived);
            ProcessConnectionBuffer(ref state);

            // ProcessConnectionBuffer releases the connection when it rejects a packet; there is nothing more to receive then.
            if (!state.IsReleased && clientSocket.Connected)
            {
                try
                {
                    clientSocket.BeginReceive(state.ReceiveBuffer.Buffer, state.ReceiveBuffer.WriteOffset, state.ReceiveBuffer.AvailableLength, 0, ReceiveCallback, state);
                }
                catch (ObjectDisposedException)
                {
                    m_connectionManager.ReleaseConnection(state);
                }
                catch (SocketException)
                {
                    m_connectionManager.ReleaseConnection(state);
                }
            }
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
    /// Processes the next packet if it is an SMB2 message. The request chain is read straight from the receive buffer,
    /// so the message is not copied first. Each request copies the data it keeps.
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
        if (!SMB2Header.IsValidSMB2Header(message))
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
        try
        {
            requestChain = SMB2Command.ReadRequestChain(message, 0);
        }
        catch (Exception ex)
        {
            state.LogToServer(Severity.Warning, "Invalid SMB2 request chain: " + ex.Message);
            m_connectionManager.ReleaseConnection(state);
            return true;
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

    private bool AcceptSMB2(ConnectionState state)
    {
        return (state.Dialect == SMBDialect.NotSet || state.Dialect == SMBDialect.SMB300);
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

    private void ProcessSendQueue(ConnectionState state)
    {
        state.LogToServer(Severity.Trace, "Entering ProcessSendQueue");
        while (true)
        {
            SessionPacket? response;
            if (!state.SendQueue.TryDequeue(out response))
            {
                return;
            }
            Socket clientSocket = state.ClientSocket;
            try
            {
                response.Send(clientSocket);
            }
            catch (SocketException ex)
            {
                state.LogToServer(Severity.Debug, "Failed to send packet. SocketException: {0}", ex.Message);
                // Note: m_connectionManager contains SMB2ConnectionState instances that were constructed from the initial
                // ConnectionState instance given to this method. for this reason, we must use state.ClientEndPoint to find and release the connection.
                m_connectionManager.ReleaseConnection(state.ClientEndPoint);
                return;
            }
            catch (ObjectDisposedException)
            {
                state.LogToServer(Severity.Debug, "Failed to send packet. ObjectDisposedException.");
                m_connectionManager.ReleaseConnection(state.ClientEndPoint);
                return;
            }
            state.UpdateLastSendDT();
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
