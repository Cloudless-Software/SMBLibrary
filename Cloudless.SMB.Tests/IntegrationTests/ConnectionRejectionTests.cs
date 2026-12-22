/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.Server;
using Cloudless.SMB.SMB2;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// A client that sends a packet the server rejects must be disconnected, and the server must keep running.
/// </summary>
[TestClass]
public class ConnectionRejectionTests
{
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        SMBShareCollection shares = new SMBShareCollection();
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider((username) => "password"));
        m_server = new SMBServer(shares, gssProvider);
        m_server.Start(IPAddress.Loopback, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    [TestMethod]
    public async Task RejectedPacket_FollowedByMoreData_DisconnectsOnlyThatClient()
    {
        // A NetBIOS keep-alive is not allowed on the direct TCP transport, so the first packet is rejected.
        // The second packet arrives in the same read. Before the fix, the server went on reading the buffer it
        // had just disposed, which threw on the receive thread and ended the whole process.
        byte[] twoKeepAlives = new byte[] { 0x85, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00 };
        AssertServerDisconnects(twoKeepAlives);
        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public async Task InvalidSMB2RequestChain_FollowedByMoreData_DisconnectsOnlyThatClient()
    {
        // A session message with a valid SMB2 protocol id but a truncated header.
        byte[] invalidSMB2 = new byte[] { 0x00, 0x00, 0x00, 0x06, 0xFE, (byte)'S', (byte)'M', (byte)'B', 0x40, 0x00 };
        byte[] keepAlive = new byte[] { 0x85, 0x00, 0x00, 0x00 };
        AssertServerDisconnects(Cloudless.SMB.Utilities.ByteUtils.Concatenate(invalidSMB2, keepAlive));
        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public async Task SessionSetup_WithSPNEGOResponseWithoutToken_IsRefusedAndServerKeepsRunning()
    {
        // Before the fix, this token made session setup throw on the receive thread, which ended the whole process.
        using Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Connect(IPAddress.Loopback, m_serverPort);
        socket.ReceiveTimeout = 5000;

        NegotiateRequest negotiate = new NegotiateRequest();
        negotiate.Dialects.Add(SMB2Dialect.SMB300);
        negotiate.ClientStartTime = DateTime.UtcNow;
        SendSMB2(socket, negotiate);
        ReceivePacket(socket);

        // First leg: a normal negTokenInit with an NTLM negotiate message, so the server has a security context.
        NegotiateMessage ntlmNegotiate = new NegotiateMessage();
        ntlmNegotiate.NegotiateFlags = NegotiateFlags.UnicodeEncoding | NegotiateFlags.NTLMSessionSecurity | NegotiateFlags.ExtendedSessionSecurity;
        SimpleProtectedNegotiationTokenInit tokenInit = new SimpleProtectedNegotiationTokenInit();
        tokenInit.MechanismTypeList = new List<byte[]> { NTLMAuthenticationProviderBase.NTLMSSPIdentifier };
        tokenInit.MechanismToken = ntlmNegotiate.GetBytes();
        SessionSetupRequest firstLeg = new SessionSetupRequest();
        firstLeg.Header.MessageID = 1;
        firstLeg.SecurityBuffer = tokenInit.GetBytes(true);
        SendSMB2(socket, firstLeg);
        SMB2Command firstResponse = SMB2Command.ReadResponse(ReceivePacket(socket).Trailer, 0);
        Assert.AreEqual(NTStatus.STATUS_MORE_PROCESSING_REQUIRED, firstResponse.Header.Status);

        // Second leg: a negTokenResp without its responseToken.
        SimpleProtectedNegotiationTokenResponse tokenWithoutResponseToken = new SimpleProtectedNegotiationTokenResponse();
        tokenWithoutResponseToken.NegState = NegState.AcceptIncomplete;
        SessionSetupRequest sessionSetup = new SessionSetupRequest();
        sessionSetup.Header.MessageID = 2;
        sessionSetup.Header.SessionID = firstResponse.Header.SessionID;
        sessionSetup.SecurityBuffer = tokenWithoutResponseToken.GetBytes();
        SendSMB2(socket, sessionSetup);
        SessionPacket reply = ReceivePacket(socket);
        SMB2Command response = SMB2Command.ReadResponse(reply.Trailer, 0);
        Assert.AreNotEqual(NTStatus.STATUS_SUCCESS, response.Header.Status);
        Assert.AreNotEqual(NTStatus.STATUS_MORE_PROCESSING_REQUIRED, response.Header.Status);

        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public async Task SMB1Negotiate_ListingOnlySMB2002_IsDisconnected()
    {
        // [MS-SMB2] 3.3.5.3.1 A client that lists "SMB 2.002" but not "SMB 2.???" can only speak SMB 2.0.2, which is not supported
        AssertServerDisconnects(CreateSMB1Message(0x72, CreateDialects("NT LM 0.12", "SMB 2.002")));
        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public void SMB2Negotiate_OfferingOnlySMB2x_FailsWithNotSupported()
    {
        using Socket socket = ConnectRaw();
        NegotiateRequest negotiate = new NegotiateRequest();
        negotiate.Dialects.Add(SMB2Dialect.SMB202);
        negotiate.Dialects.Add(SMB2Dialect.SMB210);
        negotiate.ClientStartTime = DateTime.UtcNow;
        SendSMB2(socket, negotiate);

        // [MS-SMB2] 3.3.5.4 No common dialect: SMB 3.0 is the minimum
        SMB2Command response = SMB2Command.ReadResponse(ReceivePacket(socket).Trailer, 0);
        Assert.IsInstanceOfType<ErrorResponse>(response);
        Assert.AreEqual(NTStatus.STATUS_NOT_SUPPORTED, response.Header.Status);
    }

    [TestMethod]
    public void SMB1Negotiate_ListingSMB2Wildcard_LeadsToAnSMB2Negotiate()
    {
        using Socket socket = ConnectRaw();
        socket.Send(CreateSMB1Message(0x72, CreateDialects("NT LM 0.12", "SMB 2.002", "SMB 2.???")));

        // [MS-SMB2] 3.3.5.3.1 The server answers with dialect 0x02FF, and the client then sends an SMB2 negotiate
        NegotiateResponse wildcardResponse = (NegotiateResponse)SMB2Command.ReadResponse(ReceivePacket(socket).Trailer, 0);
        Assert.AreEqual(SMB2Dialect.SMB2xx, wildcardResponse.DialectRevision);
        NegotiateRequest negotiate = new NegotiateRequest();
        negotiate.Header.MessageID = 1;
        negotiate.Dialects.Add(SMB2Dialect.SMB300);
        negotiate.ClientStartTime = DateTime.UtcNow;
        SendSMB2(socket, negotiate);
        NegotiateResponse response = (NegotiateResponse)SMB2Command.ReadResponse(ReceivePacket(socket).Trailer, 0);
        Assert.AreEqual(SMB2Dialect.SMB300, response.DialectRevision);
    }

    [TestMethod]
    public async Task NetBiosSessionRequest_IsDisconnected()
    {
        // The server serves Direct TCP only ([MS-SMB2] 2.1), which has no NetBIOS session setup
        SessionRequestPacket request = new SessionRequestPacket();
        request.CalledName = NetBiosUtils.GetMSNetBiosName("*SMBSERVER", NetBiosSuffix.FileServerService);
        request.CallingName = NetBiosUtils.GetMSNetBiosName("CLIENT", NetBiosSuffix.WorkstationService);
        AssertServerDisconnects(request.GetBytes());
        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public async Task SMB1Negotiate_WithoutSMB2Dialects_IsDisconnected()
    {
        AssertServerDisconnects(CreateSMB1Message(0x72, CreateDialects("PC NETWORK PROGRAM 1.0", "NT LM 0.12")));
        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public async Task OtherSMB1Command_IsDisconnected()
    {
        // SMB_COM_ECHO with the dialect strings as its data: only SMB_COM_NEGOTIATE is read
        AssertServerDisconnects(CreateSMB1Message(0x2B, CreateDialects("SMB 2.???")));
        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public async Task SMB1Negotiate_WithByteCountPastTheEnd_IsDisconnected()
    {
        byte[] dialects = CreateDialects("SMB 2.???");
        byte[] packet = CreateSMB1Message(0x72, dialects);
        // ByteCount sits after the 4-byte NetBIOS header, the 32-byte SMB1 header and WordCount
        packet[4 + 32 + 1] = (byte)(dialects.Length + 10);
        AssertServerDisconnects(packet);
        await AssertServerStillAcceptsLogonsAsync();
    }

    [TestMethod]
    public async Task ServerStopsWhileClientsConnect_ProcessKeepsRunning()
    {
        // Before the fix, a connection accepted just as the server stopped made the server accept again on the
        // closed listener, which threw on a thread pool thread and ended the whole process (the test host here).
        for (int index = 0; index < 200; index++)
        {
            // A port the system says is free, rather than a random one that may be in use
            TcpListener freePort = new TcpListener(IPAddress.Loopback, 0);
            freePort.Start();
            int port = ((IPEndPoint)freePort.LocalEndpoint).Port;
            freePort.Stop();
            SMBServer server = new SMBServer(new SMBShareCollection(), new GSSProvider(new IndependentNTLMAuthenticationProvider((username) => "password")));
            server.Start(IPAddress.Loopback, port, null);
            using Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            Task connect = socket.ConnectAsync(IPAddress.Loopback, port);
            server.Stop();
            try
            {
                connect.Wait(1000);
            }
            catch (AggregateException)
            {
                // Refused when the listener closed first
            }
        }
        // Give any accept callback still running time to finish
        Thread.Sleep(500);
        await AssertServerStillAcceptsLogonsAsync();
    }

    private Socket ConnectRaw()
    {
        Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Connect(IPAddress.Loopback, m_serverPort);
        socket.ReceiveTimeout = 5000;
        return socket;
    }

    /// <summary>
    /// [MS-CIFS] 2.2.4.52.1 Each dialect is the buffer format 0x02 and a null-terminated string.
    /// </summary>
    private static byte[] CreateDialects(params string[] dialects)
    {
        List<byte> data = new List<byte>();
        foreach (string dialect in dialects)
        {
            data.Add(0x02);
            data.AddRange(System.Text.Encoding.ASCII.GetBytes(dialect));
            data.Add(0x00);
        }
        return data.ToArray();
    }

    /// <summary>
    /// A NetBIOS session message holding an SMB1 message with no parameter words ([MS-CIFS] 2.2.3.1).
    /// </summary>
    private static byte[] CreateSMB1Message(byte command, byte[] data)
    {
        byte[] message = new byte[32 + 1 + 2 + data.Length];
        message[0] = 0xFF;
        message[1] = (byte)'S';
        message[2] = (byte)'M';
        message[3] = (byte)'B';
        message[4] = command;
        message[13] = 0x18; // Flags: case insensitive, canonicalized paths
        message[32] = 0; // WordCount
        message[33] = (byte)data.Length;
        message[34] = (byte)(data.Length >> 8);
        data.CopyTo(message, 35);
        SessionMessagePacket packet = new SessionMessagePacket();
        packet.Trailer = message;
        return packet.GetBytes();
    }

    private static void SendSMB2(Socket socket, SMB2Command command)
    {
        SessionMessagePacket packet = new SessionMessagePacket();
        packet.Trailer = command.GetBytes();
        socket.Send(packet.GetBytes());
    }

    private static SessionPacket ReceivePacket(Socket socket)
    {
        byte[] header = ReceiveExactly(socket, 4);
        int length = SessionPacket.GetSessionPacketLength(header, 0);
        byte[] packetBytes = Cloudless.SMB.Utilities.ByteUtils.Concatenate(header, ReceiveExactly(socket, length - 4));
        return SessionPacket.GetSessionPacket(packetBytes, 0);
    }

    private static byte[] ReceiveExactly(Socket socket, int count)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int bytesReceived = socket.Receive(buffer, offset, count - offset, SocketFlags.None);
            if (bytesReceived == 0)
            {
                throw new EndOfStreamException("The server closed the connection");
            }
            offset += bytesReceived;
        }
        return buffer;
    }

    [TestMethod]
    public void RejectedConnections_DoNotLeaveThreadsBehind()
    {
        // Each connection has a sender thread that waits on its send queue. A rejected connection used to be closed
        // without stopping that queue, so its thread waited forever.
        int threadsBefore = System.Diagnostics.Process.GetCurrentProcess().Threads.Count;
        for (int index = 0; index < 100; index++)
        {
            AssertServerDisconnects(new byte[] { 0x85, 0x00, 0x00, 0x00 });
        }
        Thread.Sleep(500);
        int threadsAfter = System.Diagnostics.Process.GetCurrentProcess().Threads.Count;
        Assert.IsTrue(threadsAfter - threadsBefore < 50, $"Threads grew from {threadsBefore} to {threadsAfter}");
    }

    private void AssertServerDisconnects(byte[] bytes)
    {
        using Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Connect(IPAddress.Loopback, m_serverPort);
        socket.Send(bytes);
        socket.ReceiveTimeout = 5000;
        byte[] buffer = new byte[64];
        int bytesReceived;
        try
        {
            bytesReceived = socket.Receive(buffer);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
        {
            bytesReceived = 0;
        }
        Assert.AreEqual(0, bytesReceived, "The server should close the connection without a reply");
    }

    private async Task AssertServerStillAcceptsLogonsAsync()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        client.Disconnect();
    }
}
