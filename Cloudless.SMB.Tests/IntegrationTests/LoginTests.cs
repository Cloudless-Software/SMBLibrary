/* Copyright (C) 2024-2025 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.Server;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

[TestClass]
public class LoginTests
{
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        SMBShareCollection shares = new SMBShareCollection();
        IGSSMechanism gssMechanism = new IndependentNTLMAuthenticationProvider((username) => "password");
        GSSProvider gssProvider = new GSSProvider(gssMechanism);
        m_server = new SMBServer(shares, gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    [TestMethod]
    public async Task When_ValidCredentialsProvided_LoginSucceed()
    {
        // Arrange
        SMB2Client client = new SMB2Client();
        await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None);

        // Act
        NTStatus status = await client.LoginAsync("", "John", "password", CancellationToken.None);

        // Assert
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
    }

    [TestMethod]
    public async Task When_ClientDisconnectAndReconnect_LoginSucceed()
    {
        // Arrange
        SMB2Client client = new SMB2Client();
        await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None);

        // Act
        NTStatus status = await client.LoginAsync("", "John", "password", CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        status = await client.LogoffAsync(CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        client.Disconnect();
        await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None);
        status = await client.LoginAsync("", "John", "password", CancellationToken.None);

        // Assert
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
    }

    [TestMethod]
    public async Task When_InvalidCredentialsProvided_LoginFails()
    {
        // Arrange
        SMB2Client client = new SMB2Client();
        await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None);

        // Act
        NTStatus status = await client.LoginAsync("", "John", "Password", CancellationToken.None);

        // Assert
        Assert.AreEqual(NTStatus.STATUS_LOGON_FAILURE, status);
    }
}
