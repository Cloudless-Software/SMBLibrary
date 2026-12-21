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
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, false, true, false, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    [TestMethod]
    public void RejectedPacket_FollowedByMoreData_DisconnectsOnlyThatClient()
    {
        // A NetBIOS keep-alive is not allowed on the direct TCP transport, so the first packet is rejected.
        // The second packet arrives in the same read. Before the fix, the server went on reading the buffer it
        // had just disposed, which threw on the receive thread and ended the whole process.
        byte[] twoKeepAlives = new byte[] { 0x85, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00 };
        AssertServerDisconnects(twoKeepAlives);
        AssertServerStillAcceptsLogons();
    }

    [TestMethod]
    public void InvalidSMB2RequestChain_FollowedByMoreData_DisconnectsOnlyThatClient()
    {
        // A session message with a valid SMB2 protocol id but a truncated header.
        byte[] invalidSMB2 = new byte[] { 0x00, 0x00, 0x00, 0x06, 0xFE, (byte)'S', (byte)'M', (byte)'B', 0x40, 0x00 };
        byte[] keepAlive = new byte[] { 0x85, 0x00, 0x00, 0x00 };
        AssertServerDisconnects(Cloudless.SMB.Utilities.ByteUtils.Concatenate(invalidSMB2, keepAlive));
        AssertServerStillAcceptsLogons();
    }

    [TestMethod]
    public void SessionSetup_WithSPNEGOResponseWithoutToken_IsRefusedAndServerKeepsRunning()
    {
        // Before the fix, this token made session setup throw on the receive thread, which ended the whole process.
        using Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Connect(IPAddress.Loopback, m_serverPort);
        socket.ReceiveTimeout = 5000;

        NegotiateRequest negotiate = new NegotiateRequest();
        negotiate.Dialects.Add(SMB2Dialect.SMB202);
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

        AssertServerStillAcceptsLogons();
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

    private void AssertServerStillAcceptsLogons()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        client.Disconnect();
    }
}
