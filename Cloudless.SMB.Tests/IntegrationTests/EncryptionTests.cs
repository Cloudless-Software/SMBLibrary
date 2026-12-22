/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.Server;
using Cloudless.SMB.SMB2;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.IntegrationTests;

/// <summary>
/// SMB 3.1.1 between the client and the server: the NEGOTIATE, preauth integrity, and encrypted sessions. A proxy
/// between them shows what goes over the wire, and changes it on the way.
/// </summary>
[TestClass]
public class EncryptionTests
{
    private const ushort NegotiateCommand = 0x0000;
    private const ushort TreeConnectCommand = 0x0003;
    private static readonly byte[] EncryptedProtocolId = { 0xFD, (byte)'S', (byte)'M', (byte)'B' };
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
    public async Task Negotiate_ChoosesSMB311AndAesGcm()
    {
        using MessageProxy proxy = new MessageProxy(m_serverPort);
        SMB2Client client = await ConnectAsync(proxy.Port);

        byte[] response = proxy.ServerMessages.First();
        Assert.AreEqual((ushort)SMB2Dialect.SMB311, BinaryPrimitives.ReadUInt16LittleEndian(response.AsSpan(SMB2Header.Length + 4)));
        NegotiateResponse negotiateResponse = (NegotiateResponse)SMB2Command.ReadResponse(response, 0);
        EncryptionCapabilities cipher = negotiateResponse.NegotiateContextList.OfType<EncryptionCapabilities>().Single();
        CollectionAssert.AreEqual(new[] { CipherAlgorithm.Aes128Gcm }, cipher.Ciphers);
        Assert.AreEqual(1, negotiateResponse.NegotiateContextList.OfType<PreAuthIntegrityCapabilities>().Count());
        client.Disconnect();
    }

    [TestMethod]
    public async Task EncryptData_EveryMessageAfterTheSessionSetupIsEncrypted()
    {
        m_server.EncryptData = true;
        using MessageProxy proxy = new MessageProxy(m_serverPort);
        SMB2Client client = await ConnectAsync(proxy.Port);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        int clientMessagesBefore = proxy.ClientMessages.Count;
        int serverMessagesBefore = proxy.ServerMessages.Count;

        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("IPC$", CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LogoffAsync(CancellationToken.None));

        List<byte[]> clientMessages = proxy.ClientMessages.Skip(clientMessagesBefore).ToList();
        List<byte[]> serverMessages = proxy.ServerMessages.Skip(serverMessagesBefore).ToList();
        Assert.AreEqual(2, clientMessages.Count);
        Assert.AreEqual(2, serverMessages.Count);
        Assert.IsTrue(clientMessages.Concat(serverMessages).All(message => message.AsSpan().StartsWith(EncryptedProtocolId)));
        client.Disconnect();
    }

    [TestMethod]
    public async Task EncryptData_GuestSessionIsNotEncrypted()
    {
        m_server.EncryptData = true;
        using MessageProxy proxy = new MessageProxy(m_serverPort);
        SMB2Client client = await ConnectAsync(proxy.Port);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "Visitor", "anything", CancellationToken.None));

        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("IPC$", CancellationToken.None);

        // [MS-SMB2] 3.3.5.5.3 A guest session has no keys to encrypt with
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        Assert.IsFalse(proxy.ClientMessages.Last().AsSpan().StartsWith(EncryptedProtocolId));
        client.Disconnect();
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.2.1.1 An encrypted message that does not decrypt disconnects the connection.
    /// </summary>
    [TestMethod]
    public async Task EncryptedRequestChangedOnTheWay_DisconnectsTheConnection()
    {
        m_server.EncryptData = true;
        using MessageProxy proxy = new MessageProxy(m_serverPort, message =>
        {
            if (message.AsSpan().StartsWith(EncryptedProtocolId))
            {
                message[message.Length - 1] ^= 0x01;
                return true;
            }
            return false;
        });
        SMB2Client client = await ConnectAsync(proxy.Port);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("IPC$", CancellationToken.None);

        Assert.IsTrue(proxy.Tampered);
        Assert.AreEqual(NTStatus.STATUS_CONNECTION_DISCONNECTED, share.Status);
        client.Disconnect();
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.2.9 On a session that must be encrypted, a request that is not encrypted fails with
    /// STATUS_ACCESS_DENIED.
    /// </summary>
    [TestMethod]
    public async Task EncryptData_UnencryptedRequestFailsWithAccessDenied()
    {
        m_server.EncryptData = true;
        SMB2Client client = await ConnectAsync(m_serverPort);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));

        TreeConnectRequest request = new TreeConnectRequest();
        request.Path = @"\\127.0.0.1\IPC$";
        // Sent as a request of an unencrypted share, so the client does not encrypt it
        SMB2Command response = await client.SendRequestAsync(request, false, false, null, CancellationToken.None);

        Assert.AreEqual(NTStatus.STATUS_ACCESS_DENIED, response.Header.Status);
        client.Disconnect();
    }

    /// <summary>
    /// [MS-SMB2] 3.2.5.3.1 The SMB 3.1.1 keys are made from a hash of every NEGOTIATE and SESSION_SETUP message, and the
    /// final SESSION_SETUP response is signed with them. A NEGOTIATE changed on the way, here to take AES-GCM away,
    /// gives the two sides different keys, and the client refuses the session.
    /// </summary>
    [TestMethod]
    public async Task NegotiateChangedOnTheWay_ClientRefusesTheSession()
    {
        using MessageProxy proxy = new MessageProxy(m_serverPort, message =>
        {
            if (BinaryPrimitives.ReadUInt16LittleEndian(message.AsSpan(12)) == NegotiateCommand)
            {
                // The encryption context's cipher list: 2 ciphers, AES-128-GCM then AES-128-CCM. GCM becomes CCM.
                byte[] ciphers = { 0x02, 0x00, 0x02, 0x00, 0x01, 0x00 };
                int index = message.AsSpan().IndexOf(ciphers);
                message[index + 2] = 0x01;
                return true;
            }
            return false;
        });
        SMB2Client client = await ConnectAsync(proxy.Port);

        NTStatus status = await client.LoginAsync("", "John", "password", CancellationToken.None);

        Assert.IsTrue(proxy.Tampered);
        Assert.AreEqual(NTStatus.STATUS_ACCESS_DENIED, status);
        client.Disconnect();
    }

    private static async Task<SMB2Client> ConnectAsync(int port)
    {
        SMB2Client client = new SMB2Client();
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, port, CancellationToken.None));
        return client;
    }

    /// <summary>
    /// Passes one connection through to the server, keeps a copy of every message each side sends, and lets the test
    /// change the first client message it picks.
    /// </summary>
    private sealed class MessageProxy : IDisposable
    {
        private readonly TcpListener m_listener;
        private readonly int m_serverPort;
        // Changes the message in place and returns true, or returns false to leave it alone
        private readonly Func<byte[], bool> m_tamper;
        private volatile bool m_tampered;

        public MessageProxy(int serverPort, Func<byte[], bool> tamper = null)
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

        public ConcurrentQueue<byte[]> ClientMessages { get; } = new ConcurrentQueue<byte[]>();

        public ConcurrentQueue<byte[]> ServerMessages { get; } = new ConcurrentQueue<byte[]>();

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
                Task requests = ForwardAsync(clientStream, serverStream, ClientMessages, m_tamper);
                Task responses = ForwardAsync(serverStream, clientStream, ServerMessages, null);
                await Task.WhenAny(requests, responses);
            }
            catch (Exception ex) when (ex is IOException || ex is SocketException || ex is ObjectDisposedException)
            {
                // A side closed the connection
            }
        }

        private async Task ForwardAsync(NetworkStream from, NetworkStream to, ConcurrentQueue<byte[]> messages, Func<byte[], bool> tamper)
        {
            byte[] header = new byte[4];
            while (true)
            {
                await from.ReadExactlyAsync(header);
                // Direct TCP: a 24-bit length ([MS-SMB2] 2.1)
                int length = (header[1] << 16) | (header[2] << 8) | header[3];
                byte[] message = new byte[length];
                await from.ReadExactlyAsync(message);
                messages.Enqueue(message.ToArray());
                if (tamper != null && !m_tampered && tamper(message))
                {
                    m_tampered = true;
                }
                await to.WriteAsync(header);
                await to.WriteAsync(message);
            }
        }
    }
}
