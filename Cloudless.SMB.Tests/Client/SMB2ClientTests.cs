/* Copyright (C) 2024-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Client;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.Client;

[TestClass]
public class SMB2ClientTests
{
    private static readonly int s_minPort = 1025;
    private static readonly int s_maxPort = 50000;
    private static int s_nextServerPort = s_minPort + new Random().Next(s_maxPort - s_minPort);

    private int m_serverPort;
    private TcpListener m_tcpListener;
    private bool m_clientConnected;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = Interlocked.Increment(ref s_nextServerPort);
        m_tcpListener = new TcpListener(IPAddress.Loopback, m_serverPort);
        m_tcpListener.Start();
    }

    private void AcceptTcpClient_DoNotReply(IAsyncResult ar)
    {
        TcpClient client = m_tcpListener.EndAcceptTcpClient(ar);
        m_clientConnected = true;
    }

    private void AcceptTcpClient_SendNonSmbData(IAsyncResult ar)
    {
        TcpClient client = m_tcpListener.EndAcceptTcpClient(ar);
        m_clientConnected = true;
        byte[] buffer = new byte[4];
        client.Client.Send(buffer);
    }

    [TestMethod]
    public async Task When_SMB2ClientConnectsAndServerDoesNotReply_ShouldReachTimeout()
    {
        m_tcpListener.BeginAcceptTcpClient(AcceptTcpClient_DoNotReply, null);

        int timeoutInMilliseconds = 1000;
        SMB2Client client = new SMB2Client(timeoutInMilliseconds);

        Stopwatch stopwatch = Stopwatch.StartNew();
        bool isConnected = await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None);
        stopwatch.Stop();

        Assert.IsTrue(m_clientConnected);
        Assert.IsFalse(isConnected);
        Assert.IsGreaterThanOrEqualTo(timeoutInMilliseconds - 100, stopwatch.ElapsedMilliseconds);
    }

    [TestMethod]
    public async Task When_SMB2ClientConnectsAndServerSendNonSmbData_ShouldNotReachTimeout()
    {
        m_tcpListener.BeginAcceptTcpClient(AcceptTcpClient_SendNonSmbData, null);
        int timeoutInMilliseconds = 1000;
        SMB2Client client = new SMB2Client(timeoutInMilliseconds);

        Stopwatch stopwatch = Stopwatch.StartNew();
        bool isConnected = await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None);
        stopwatch.Stop();

        Assert.IsTrue(m_clientConnected);
        Assert.IsFalse(isConnected);
        Assert.IsLessThan(timeoutInMilliseconds / 2, stopwatch.ElapsedMilliseconds);
    }
}