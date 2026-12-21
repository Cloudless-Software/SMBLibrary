/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Cloudless.SMB.Authentication.NTLM;
using Cloudless.SMB.Client;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.SMB2;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests.Client;

/// <summary>
/// The client against a scripted server that sends replies a real server would not.
/// </summary>
[TestClass]
public class SMB2ClientResponseTests
{
    [TestMethod]
    public void When_ServerSendsEncryptedMessageBeforeSessionSetup_ClientDisconnects()
    {
        using ScriptedSMB2Server server = new ScriptedSMB2Server(request => request is NegotiateRequest ? CreateNegotiateResponse(SMB2Dialect.SMB300) : null);
        SMB2Client client = new SMB2Client(2000);
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port));

        SMB2TransformHeader transformHeader = new SMB2TransformHeader();
        transformHeader.OriginalMessageSize = 64;
        transformHeader.SessionId = 1;
        byte[] message = new byte[SMB2TransformHeader.Length + 64];
        transformHeader.WriteBytes(message, 0);
        server.SendMessage(message);

        // Before the fix, the client threw on its receive thread, which ended the whole process.
        Assert.IsTrue(WaitUntil(() => !client.IsConnected, 5000));
    }

    [TestMethod]
    public void When_ServerSendsMoreDataThanAskedFor_ReadFileFails()
    {
        using ScriptedSMB2Server server = new ScriptedSMB2Server(request =>
        {
            if (request is ReadRequest)
            {
                ReadResponse response = new ReadResponse();
                response.Data = new byte[10];
                return response;
            }
            return AnswerLoginAndTreeConnect(request);
        });
        ISMBFileStore share = LoginAndTreeConnect(server, out SMB2Client client);

        byte[] buffer = new byte[5];
        NTStatus status = share.ReadFile(out int numberOfBytesRead, new FileID(), 0, buffer);

        // The reply cannot fit in the buffer that was asked for
        Assert.AreEqual(NTStatus.STATUS_INVALID_SMB, status);
        Assert.AreEqual(0, numberOfBytesRead);
        client.Disconnect();
    }

    [TestMethod]
    public void When_ServerChoosesSMB21_ConnectFails()
    {
        // SMB 2.1 was not offered: it has no encryption. Before, the client offered 2.0.2 and 2.1 and accepted them.
        using ScriptedSMB2Server server = new ScriptedSMB2Server(request => request is NegotiateRequest ? CreateNegotiateResponse(SMB2Dialect.SMB210) : null);
        SMB2Client client = new SMB2Client(2000);
        Assert.IsFalse(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port));
        Assert.IsFalse(client.IsConnected);
    }

    private static int s_sessionSetupCount;

    private static SMB2Command AnswerLoginAndTreeConnect(SMB2Command request)
    {
        switch (request)
        {
            case NegotiateRequest:
                s_sessionSetupCount = 0;
                return CreateNegotiateResponse(SMB2Dialect.SMB300);
            case SessionSetupRequest:
                s_sessionSetupCount++;
                SessionSetupResponse sessionSetupResponse = new SessionSetupResponse();
                sessionSetupResponse.Header.SessionID = 1;
                if (s_sessionSetupCount == 1)
                {
                    sessionSetupResponse.Header.Status = NTStatus.STATUS_MORE_PROCESSING_REQUIRED;
                    sessionSetupResponse.SecurityBuffer = CreateChallengeMessage();
                }
                return sessionSetupResponse;
            case TreeConnectRequest:
                TreeConnectResponse treeConnectResponse = new TreeConnectResponse();
                treeConnectResponse.Header.TreeID = 1;
                return treeConnectResponse;
            default:
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_NOT_SUPPORTED);
        }
    }

    private static ISMBFileStore LoginAndTreeConnect(ScriptedSMB2Server server, out SMB2Client client)
    {
        client = new SMB2Client(2000, false, false);
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        ISMBFileStore share = client.TreeConnect("Share", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);
        return share;
    }

    [TestMethod]
    public void When_ServerAnswersCreateWithSuccessButNoCreateResponse_CreateFileFails()
    {
        int sessionSetupCount = 0;
        using ScriptedSMB2Server server = new ScriptedSMB2Server(request =>
        {
            switch (request)
            {
                case NegotiateRequest:
                    return CreateNegotiateResponse(SMB2Dialect.SMB300);
                case SessionSetupRequest:
                    sessionSetupCount++;
                    SessionSetupResponse sessionSetupResponse = new SessionSetupResponse();
                    sessionSetupResponse.Header.SessionID = 1;
                    if (sessionSetupCount == 1)
                    {
                        sessionSetupResponse.Header.Status = NTStatus.STATUS_MORE_PROCESSING_REQUIRED;
                        sessionSetupResponse.SecurityBuffer = CreateChallengeMessage();
                    }
                    return sessionSetupResponse;
                case TreeConnectRequest:
                    TreeConnectResponse treeConnectResponse = new TreeConnectResponse();
                    treeConnectResponse.Header.TreeID = 1;
                    return treeConnectResponse;
                case CreateRequest:
                    // A success status with an error body: the reply carries no file handle
                    return new ErrorResponse(SMB2CommandName.Create, NTStatus.STATUS_SUCCESS);
                default:
                    return new ErrorResponse(request.CommandName, NTStatus.STATUS_NOT_SUPPORTED);
            }
        });
        SMB2Client client = new SMB2Client(2000, false, false);
        Assert.IsTrue(client.Connect(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, client.Login("", "John", "password"));
        ISMBFileStore share = client.TreeConnect("Share", out NTStatus status);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, status);

        status = share.CreateFile(out object handle, out FileStatus fileStatus, "File.txt", AccessMask.GENERIC_READ, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN, 0, null);

        // Before the fix, the client reported success with no file handle.
        Assert.AreEqual(NTStatus.STATUS_INVALID_SMB, status);
        Assert.IsNull(handle);
        client.Disconnect();
    }

    private static NegotiateResponse CreateNegotiateResponse(SMB2Dialect dialect)
    {
        NegotiateResponse response = new NegotiateResponse();
        response.SecurityMode = SecurityMode.SigningEnabled;
        response.DialectRevision = dialect;
        response.ServerGuid = Guid.NewGuid();
        response.MaxTransactSize = 65536;
        response.MaxReadSize = 65536;
        response.MaxWriteSize = 65536;
        response.SystemTime = DateTime.Now;
        response.ServerStartTime = DateTime.Now;
        return response;
    }

    private static byte[] CreateChallengeMessage()
    {
        ChallengeMessage challenge = new ChallengeMessage();
        challenge.NegotiateFlags = NegotiateFlags.UnicodeEncoding | NegotiateFlags.NTLMSessionSecurity | NegotiateFlags.ExtendedSessionSecurity | NegotiateFlags.TargetInfo;
        challenge.TargetName = "TEST";
        challenge.TargetInfo.Add(AVPairKey.NbComputerName, Encoding.Unicode.GetBytes("TEST"));
        challenge.TargetInfo.Add(AVPairKey.NbDomainName, Encoding.Unicode.GetBytes("TEST"));
        return challenge.GetBytes();
    }

    private static bool WaitUntil(Func<bool> condition, int timeoutInMilliseconds)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        while (stopwatch.ElapsedMilliseconds < timeoutInMilliseconds)
        {
            if (condition())
            {
                return true;
            }
            Thread.Sleep(10);
        }
        return condition();
    }

    /// <summary>
    /// Accepts one connection and answers each request with whatever the script returns for it.
    /// </summary>
    private class ScriptedSMB2Server : IDisposable
    {
        private readonly TcpListener m_listener;
        private readonly Func<SMB2Command, SMB2Command> m_script;
        private readonly ManualResetEvent m_accepted = new ManualResetEvent(false);
        private Socket m_socket;

        public ScriptedSMB2Server(Func<SMB2Command, SMB2Command> script)
        {
            m_script = script;
            m_listener = new TcpListener(IPAddress.Loopback, 0);
            m_listener.Start();
            Port = ((IPEndPoint)m_listener.LocalEndpoint).Port;
            new Thread(Run) { IsBackground = true }.Start();
        }

        public int Port { get; }

        public void SendMessage(byte[] messageBytes)
        {
            Assert.IsTrue(m_accepted.WaitOne(5000));
            SessionMessagePacket packet = new SessionMessagePacket();
            packet.Trailer = messageBytes;
            m_socket.Send(packet.GetBytes());
        }

        public void Dispose()
        {
            m_listener.Stop();
            m_socket?.Close();
        }

        private void Run()
        {
            try
            {
                m_socket = m_listener.AcceptSocket();
                m_accepted.Set();
                while (true)
                {
                    byte[] messageBytes = ReadPacket();
                    if (messageBytes == null)
                    {
                        return;
                    }

                    SMB2Command request = SMB2Command.ReadRequest(messageBytes, 0);
                    SMB2Command response = m_script(request);
                    if (response != null)
                    {
                        response.Header.IsResponse = true;
                        response.Header.MessageID = request.Header.MessageID;
                        response.Header.Credits = 1;
                        SendMessage(response.GetBytes());
                    }
                }
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private byte[] ReadPacket()
        {
            byte[] header = ReadExactly(4);
            if (header == null)
            {
                return null;
            }
            int length = ((header[1] & 0x01) << 16) | (header[2] << 8) | header[3];
            return ReadExactly(length);
        }

        private byte[] ReadExactly(int count)
        {
            byte[] buffer = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int received = m_socket.Receive(buffer, offset, count - offset, SocketFlags.None);
                if (received == 0)
                {
                    return null;
                }
                offset += received;
            }
            return buffer;
        }
    }
}
