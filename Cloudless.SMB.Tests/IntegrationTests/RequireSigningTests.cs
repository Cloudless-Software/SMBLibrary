/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Net;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.Server;
using Cloudless.SMB.SMB2;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// SMB2Client.RequireSigning against a server that does not require signing.
/// </summary>
[TestClass]
public class RequireSigningTests
{
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;

    [TestInitialize]
    public async Task Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        // John has a password; any other user name is logged on as a guest
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider(userName => userName == "John" ? "password" : (userName == "Guest" ? String.Empty : null)));
        m_server = new SMBServer(new SMBShareCollection(), gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public async Task Cleanup()
    {
        m_server.Stop();
    }

    [TestMethod]
    public async Task RequireSigning_SignsRequestsAndChecksSignedReplies()
    {
        SMB2Client client = await ConnectAsync(requireSigning: true);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        TreeConnectRequest request = new TreeConnectRequest();
        request.Path = @"\\127.0.0.1\IPC$";
        SMB2Command response = await client.SendRequestAsync(request, CancellationToken.None);

        Assert.IsTrue(request.Header.IsSigned);
        // A reply whose signature does not check out is discarded, and the request then ends with STATUS_IO_TIMEOUT
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, response.Header.Status);
        Assert.IsTrue(response.Header.IsSigned);
        client.Disconnect();
    }

    [TestMethod]
    public async Task WithoutRequireSigning_RequestsAreNotSigned()
    {
        SMB2Client client = await ConnectAsync(requireSigning: false);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        TreeConnectRequest request = new TreeConnectRequest();
        request.Path = @"\\127.0.0.1\IPC$";
        SMB2Command response = await client.SendRequestAsync(request, CancellationToken.None);

        Assert.IsFalse(request.Header.IsSigned);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, response.Header.Status);
        client.Disconnect();
    }

    [TestMethod]
    public async Task RequireSigning_GuestSessionStaysUnsignedAndWorks()
    {
        SMB2Client client = await ConnectAsync(requireSigning: true);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "Visitor", "anything", CancellationToken.None));

        TreeConnectRequest request = new TreeConnectRequest();
        request.Path = @"\\127.0.0.1\IPC$";
        SMB2Command response = await client.SendRequestAsync(request, CancellationToken.None);

        Assert.IsFalse(request.Header.IsSigned);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, response.Header.Status);
        client.Disconnect();
    }

    [TestMethod]
    public async Task RequireSigning_SetWhileLoggedIn_Throws()
    {
        SMB2Client client = await ConnectAsync(requireSigning: false);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        Assert.ThrowsExactly<InvalidOperationException>(() => client.RequireSigning = true);
        client.Disconnect();
    }

    private async Task<SMB2Client> ConnectAsync(bool requireSigning)
    {
        SMB2Client client = new SMB2Client();
        client.RequireSigning = requireSigning;
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, CancellationToken.None));
        return client;
    }
}
