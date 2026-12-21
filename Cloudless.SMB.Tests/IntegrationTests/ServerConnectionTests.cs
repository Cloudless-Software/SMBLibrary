/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Diagnostics;
using System.Net;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.Server;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// How the server holds its connections: no thread of its own for each, and all of them closed when it stops.
/// </summary>
[TestClass]
public class ServerConnectionTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider((username) => "password"));
        m_server = new SMBServer(new SMBShareCollection(), gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    /// <summary>
    /// Before, the server started a sender thread for every connection, which waited there for as long as the
    /// connection was open.
    /// </summary>
    [TestMethod]
    public async Task ManyIdleConnections_DoNotEachHoldAThread()
    {
        const int ConnectionCount = 100;
        int threadsBefore = Process.GetCurrentProcess().Threads.Count;

        List<SMB2Client> clients = new List<SMB2Client>();
        for (int index = 0; index < ConnectionCount; index++)
        {
            SMB2Client client = new SMB2Client();
            Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
            clients.Add(client);
        }
        int threadsAfter = Process.GetCurrentProcess().Threads.Count;

        foreach (SMB2Client client in clients)
        {
            client.Disconnect();
        }
        Assert.IsLessThan(ConnectionCount / 2, threadsAfter - threadsBefore, $"{threadsAfter - threadsBefore} more threads for {ConnectionCount} connections");
    }

    [TestMethod]
    public async Task Stop_ClosesConnectedClients()
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        await m_server.StopAsync().WaitAsync(Timeout);

        Stopwatch stopwatch = Stopwatch.StartNew();
        while (client.IsConnected && stopwatch.Elapsed < Timeout)
        {
            await Task.Delay(10);
        }
        Assert.IsFalse(client.IsConnected);
        Assert.AreEqual(0, m_server.GetSessionsInformation().Count);
    }
}
