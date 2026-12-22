/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.Server;
using Cloudless.SMB.SMB2;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// Message signing: the server requires it for every session that is not a guest session, and checks the signature
/// of every request it receives. SMB2Client.RequireSigning makes the client require it too.
/// </summary>
[TestClass]
public class RequireSigningTests
{
    private const ushort TreeConnectCommand = 0x0003;
    private const int FlagsOffset = 16;
    private const uint SignedFlag = 0x00000008;
    private static Random s_seedGenerator = new Random();

    private int m_serverPort;
    private SMBServer m_server;

    [TestInitialize]
    public void Initialize()
    {
        m_serverPort = 1000 + new Random(s_seedGenerator.Next()).Next(50000);
        // John has a password; any other user name is logged on as a guest
        GSSProvider gssProvider = new GSSProvider(new IndependentNTLMAuthenticationProvider(userName => userName == "John" ? "password" : (userName == "Guest" ? String.Empty : null)));
        m_server = new SMBServer(new SMBShareCollection(), gssProvider);
        m_server.Start(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, m_serverPort, null);
    }

    [TestCleanup]
    public void Cleanup()
    {
        m_server.Stop();
    }

    [TestMethod]
    public async Task RequireSigning_SignsRequestsAndChecksSignedReplies()
    {
        SMB2Client client = await ConnectAsync(m_serverPort, requireSigning: true);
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

    /// <summary>
    /// Before, the server signed only when the client asked for it, so a client that did not ask sent everything
    /// unsigned.
    /// </summary>
    [TestMethod]
    public async Task WithoutRequireSigning_ServerStillRequiresSignedRequests()
    {
        SMB2Client client = await ConnectAsync(m_serverPort, requireSigning: false);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        TreeConnectRequest request = new TreeConnectRequest();
        request.Path = @"\\127.0.0.1\IPC$";
        SMB2Command response = await client.SendRequestAsync(request, CancellationToken.None);

        Assert.IsTrue(request.Header.IsSigned);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, response.Header.Status);
        Assert.IsTrue(response.Header.IsSigned);
        // The LOGOFF response is signed too, although its session has ended
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LogoffAsync(CancellationToken.None));
        client.Disconnect();
    }

    [TestMethod]
    public async Task GuestSession_StaysUnsignedAndWorks()
    {
        SMB2Client client = await ConnectAsync(m_serverPort, requireSigning: false);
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
        SMB2Client client = await ConnectAsync(m_serverPort, requireSigning: false);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        Assert.ThrowsExactly<InvalidOperationException>(() => client.RequireSigning = true);
        client.Disconnect();
    }

    /// <summary>
    /// Before, the server never checked the signature of a request, so a request changed on the way was carried out.
    /// </summary>
    [TestMethod]
    public async Task RequestChangedOnTheWay_FailsWithAccessDenied()
    {
        using TamperingProxy proxy = new TamperingProxy(m_serverPort, message =>
        {
            // Changes the share name of the first signed TREE_CONNECT from IPC$ to IPD$, and leaves its signature
            if (IsSignedTreeConnect(message))
            {
                int index = message.AsSpan().IndexOf(Encoding.Unicode.GetBytes("IPC$"));
                message[index + 4] = (byte)'D';
                return true;
            }
            return false;
        });
        SMB2Client client = await ConnectAsync(proxy.Port, requireSigning: false);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("IPC$", CancellationToken.None);

        Assert.IsTrue(proxy.Tampered);
        Assert.AreEqual(NTStatus.STATUS_ACCESS_DENIED, share.Status);
        client.Disconnect();
    }

    /// <summary>
    /// Before, the server carried out an unsigned request on a session that had agreed to sign every message.
    /// </summary>
    [TestMethod]
    public async Task SignatureRemovedOnTheWay_FailsWithAccessDenied()
    {
        using TamperingProxy proxy = new TamperingProxy(m_serverPort, message =>
        {
            if (IsSignedTreeConnect(message))
            {
                uint flags = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(FlagsOffset));
                BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(FlagsOffset), flags & ~SignedFlag);
                message.AsSpan(SMB2Header.SignatureOffset, SMB2Header.SignatureLength).Clear();
                return true;
            }
            return false;
        });
        SMB2Client client = await ConnectAsync(proxy.Port, requireSigning: false);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("IPC$", CancellationToken.None);

        Assert.IsTrue(proxy.Tampered);
        Assert.AreEqual(NTStatus.STATUS_ACCESS_DENIED, share.Status);
        // The connection still works
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, (await client.TreeConnectAsync("IPC$", CancellationToken.None)).Status);
        client.Disconnect();
    }

    private static bool IsSignedTreeConnect(byte[] message)
    {
        return message.Length >= SMB2Header.Length &&
               BinaryPrimitives.ReadUInt16LittleEndian(message.AsSpan(12)) == TreeConnectCommand &&
               (BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(FlagsOffset)) & SignedFlag) != 0;
    }

    private static async Task<SMB2Client> ConnectAsync(int port, bool requireSigning)
    {
        SMB2Client client = new SMB2Client();
        client.RequireSigning = requireSigning;
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, port, CancellationToken.None));
        return client;
    }

    /// <summary>
    /// Passes one connection through to the server, and lets the test change the first client message it picks.
    /// </summary>
    private sealed class TamperingProxy : IDisposable
    {
        private readonly TcpListener m_listener;
        private readonly int m_serverPort;
        // Changes the message in place and returns true, or returns false to leave it alone
        private readonly Func<byte[], bool> m_tamper;
        private volatile bool m_tampered;

        public TamperingProxy(int serverPort, Func<byte[], bool> tamper)
        {
            m_serverPort = serverPort;
            m_tamper = tamper;
            m_listener = new TcpListener(IPAddress.Loopback, 0);
            m_listener.Start();
            Port = ((IPEndPoint)m_listener.LocalEndpoint).Port;
            _ = RunAsync();
        }

        public int Port { get; }

        public bool Tampered => m_tampered;

        public void Dispose()
        {
            m_listener.Stop();
        }

        private async Task RunAsync()
        {
            try
            {
                using Socket client = await m_listener.AcceptSocketAsync();
                using Socket server = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await server.ConnectAsync(IPAddress.Loopback, m_serverPort);
                using NetworkStream clientStream = new NetworkStream(client);
                using NetworkStream serverStream = new NetworkStream(server);
                Task requests = ForwardRequestsAsync(clientStream, serverStream);
                Task responses = serverStream.CopyToAsync(clientStream);
                await Task.WhenAny(requests, responses);
            }
            catch (Exception ex) when (ex is IOException || ex is SocketException || ex is ObjectDisposedException)
            {
                // A side closed the connection
            }
        }

        private async Task ForwardRequestsAsync(NetworkStream clientStream, NetworkStream serverStream)
        {
            byte[] header = new byte[4];
            while (true)
            {
                await clientStream.ReadExactlyAsync(header);
                // Direct TCP: a 24-bit length ([MS-SMB2] 2.1)
                int length = (header[1] << 16) | (header[2] << 8) | header[3];
                byte[] message = new byte[length];
                await clientStream.ReadExactlyAsync(message);
                if (!m_tampered && m_tamper(message))
                {
                    m_tampered = true;
                }
                await serverStream.WriteAsync(header);
                await serverStream.WriteAsync(message);
            }
        }
    }
}
