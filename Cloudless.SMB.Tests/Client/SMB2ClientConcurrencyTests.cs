/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Collections.Concurrent;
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
/// Several requests at once on one connection, and requests that are cancelled, time out or lose their connection,
/// against a server that answers when the test says.
/// </summary>
[TestClass]
public class SMB2ClientConcurrencyTests
{
    [TestMethod]
    public async Task ParallelReads_RepliesInReverseOrder_EachCallerGetsItsOwnData()
    {
        const int ReadCount = 8;
        List<SMB2Command> heldReads = new List<SMB2Command>();
        using ControlledSMB2Server server = new ControlledSMB2Server((request, s) =>
        {
            if (request is ReadRequest)
            {
                lock (heldReads)
                {
                    heldReads.Add(request);
                    if (heldReads.Count == ReadCount)
                    {
                        // Every read is on the wire before any is answered, and the answers come last first
                        for (int index = heldReads.Count - 1; index >= 0; index--)
                        {
                            ReadRequest read = (ReadRequest)heldReads[index];
                            ReadResponse response = new ReadResponse();
                            response.Data = BitConverter.GetBytes(read.Offset);
                            s.Reply(read, response);
                        }
                    }
                }
                return null;
            }
            return AnswerLoginAndTreeConnect(request);
        });
        (SMB2Client client, ISMBFileStore share) = await LoginAndTreeConnectAsync(server, 5000);

        Task<(NTStatus Status, long Value)>[] reads = new Task<(NTStatus, long)>[ReadCount];
        for (int index = 0; index < ReadCount; index++)
        {
            long offset = index * 1000;
            reads[index] = Task.Run(async () =>
            {
                byte[] buffer = new byte[8];
                NTResult<int> read = await share.ReadFileAsync(new FileID(), offset, buffer, CancellationToken.None);
                return (read.Status, BitConverter.ToInt64(buffer, 0));
            });
        }

        await Task.WhenAll(reads).WaitAsync(TimeSpan.FromSeconds(10));
        for (int index = 0; index < ReadCount; index++)
        {
            Assert.AreEqual(NTStatus.STATUS_SUCCESS, reads[index].Result.Status);
            Assert.AreEqual(index * 1000L, reads[index].Result.Value);
        }
        client.Disconnect();
    }

    [TestMethod]
    public async Task CancelledRequest_SendsCancelWithItsMessageID_AndTakesNoMessageID()
    {
        using ControlledSMB2Server server = new ControlledSMB2Server((request, s) => request is EchoRequest || request is CancelRequest ? null : AnswerLoginAndTreeConnect(request));
        (SMB2Client client, _) = await LoginAndTreeConnectAsync(server, 30000);

        using CancellationTokenSource cancellation = new CancellationTokenSource();
        Task<NTStatus> echo = client.EchoAsync(cancellation.Token);
        SMB2Command heldEcho = server.WaitForRequest(SMB2CommandName.Echo);
        cancellation.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => echo);
        SMB2Command cancel = server.WaitForRequest(SMB2CommandName.Cancel);
        Assert.AreEqual(heldEcho.Header.MessageID, cancel.Header.MessageID);
        Assert.IsFalse(cancel.Header.IsAsync);
        Assert.AreEqual(heldEcho.Header.SessionID, cancel.Header.SessionID);

        // [MS-SMB2] 3.3.5.16 The server ends the cancelled request; the client no longer waits for that reply
        server.Reply(heldEcho, new ErrorResponse(SMB2CommandName.Echo, NTStatus.STATUS_CANCELLED));
        Task<NTStatus> nextEcho = client.EchoAsync(CancellationToken.None);
        SMB2Command next = server.WaitForRequest(SMB2CommandName.Echo);
        Assert.AreEqual(heldEcho.Header.MessageID + 1, next.Header.MessageID);
        server.Reply(next, new EchoResponse());
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await nextEcho);
        client.Disconnect();
    }

    [TestMethod]
    public async Task CancelledRequest_AfterInterimReply_SendsAsyncCancel()
    {
        using ControlledSMB2Server server = new ControlledSMB2Server((request, s) => request is EchoRequest || request is CancelRequest ? null : AnswerLoginAndTreeConnect(request));
        (SMB2Client client, _) = await LoginAndTreeConnectAsync(server, 30000);

        using CancellationTokenSource cancellation = new CancellationTokenSource();
        Task<NTStatus> echo = client.EchoAsync(cancellation.Token);
        SMB2Command heldEcho = server.WaitForRequest(SMB2CommandName.Echo);
        server.ReplyInterim(heldEcho, 77);
        // Give the interim reply time to arrive before the request is cancelled
        await Task.Delay(200);
        cancellation.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => echo);
        SMB2Command cancel = server.WaitForRequest(SMB2CommandName.Cancel);
        Assert.IsTrue(cancel.Header.IsAsync);
        Assert.AreEqual(77UL, cancel.Header.AsyncID);
        Assert.AreEqual(heldEcho.Header.MessageID, cancel.Header.MessageID);
        client.Disconnect();
    }

    [TestMethod]
    public async Task NoReply_RequestTimesOut()
    {
        using ControlledSMB2Server server = new ControlledSMB2Server((request, s) => request is EchoRequest ? null : AnswerLoginAndTreeConnect(request));
        (SMB2Client client, _) = await LoginAndTreeConnectAsync(server, 500);

        Stopwatch stopwatch = Stopwatch.StartNew();
        NTStatus status = await client.EchoAsync(CancellationToken.None);

        Assert.AreEqual(NTStatus.STATUS_IO_TIMEOUT, status);
        Assert.IsTrue(stopwatch.ElapsedMilliseconds >= 400, stopwatch.ElapsedMilliseconds.ToString());
        client.Disconnect();
    }

    [TestMethod]
    public async Task InterimReply_RequestWaitsPastTheTimeoutForTheFinalReply()
    {
        using ControlledSMB2Server server = new ControlledSMB2Server((request, s) => request is EchoRequest ? null : AnswerLoginAndTreeConnect(request));
        (SMB2Client client, _) = await LoginAndTreeConnectAsync(server, 500);

        Task<NTStatus> echo = client.EchoAsync(CancellationToken.None);
        SMB2Command heldEcho = server.WaitForRequest(SMB2CommandName.Echo);
        server.ReplyInterim(heldEcho, 5);
        await Task.Delay(1500);
        Assert.IsFalse(echo.IsCompleted);

        EchoResponse response = new EchoResponse();
        response.Header.IsAsync = true;
        response.Header.AsyncID = 5;
        server.Reply(heldEcho, response);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await echo.WaitAsync(TimeSpan.FromSeconds(5)));
        client.Disconnect();
    }

    [TestMethod]
    public async Task ConnectionDrops_WaitingRequestsEndAtOnce()
    {
        using ControlledSMB2Server server = new ControlledSMB2Server((request, s) => request is EchoRequest ? null : AnswerLoginAndTreeConnect(request));
        (SMB2Client client, _) = await LoginAndTreeConnectAsync(server, 30000);

        Task<NTStatus> first = client.EchoAsync(CancellationToken.None);
        Task<NTStatus> second = client.EchoAsync(CancellationToken.None);
        server.WaitForRequest(SMB2CommandName.Echo);
        server.WaitForRequest(SMB2CommandName.Echo);
        server.CloseConnection();

        // Well before the 30 second response timeout
        Assert.AreEqual(NTStatus.STATUS_CONNECTION_DISCONNECTED, await first.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.AreEqual(NTStatus.STATUS_CONNECTION_DISCONNECTED, await second.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.IsFalse(client.IsConnected);
    }

    [TestMethod]
    public async Task NoCreditsLeft_NextRequestWaitsForAReply()
    {
        // The server grants one credit for each request and never more, so only one request can be outstanding
        using ControlledSMB2Server server = new ControlledSMB2Server((request, s) => request is EchoRequest ? null : AnswerLoginAndTreeConnect(request));
        server.MaxCreditsGranted = 1;
        (SMB2Client client, _) = await LoginAndTreeConnectAsync(server, 30000);

        Task<NTStatus> first = client.EchoAsync(CancellationToken.None);
        SMB2Command firstEcho = server.WaitForRequest(SMB2CommandName.Echo);
        Task<NTStatus> second = client.EchoAsync(CancellationToken.None);
        await Task.Delay(300);
        Assert.IsFalse(server.HasRequest(SMB2CommandName.Echo), "Sent without a credit");

        server.Reply(firstEcho, new EchoResponse());
        SMB2Command secondEcho = server.WaitForRequest(SMB2CommandName.Echo);
        server.Reply(secondEcho, new EchoResponse());
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await first);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await second);
        client.Disconnect();
    }

    private static int s_sessionSetupCount;

    private static SMB2Command AnswerLoginAndTreeConnect(SMB2Command request)
    {
        switch (request)
        {
            case NegotiateRequest:
                s_sessionSetupCount = 0;
                return CreateNegotiateResponse();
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

    private static async Task<(SMB2Client, ISMBFileStore)> LoginAndTreeConnectAsync(ControlledSMB2Server server, int responseTimeoutInMilliseconds)
    {
        SMB2Client client = new SMB2Client(responseTimeoutInMilliseconds, false, false);
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("Share", CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        return (client, share.Value);
    }

    private static NegotiateResponse CreateNegotiateResponse()
    {
        NegotiateResponse response = new NegotiateResponse();
        response.SecurityMode = SecurityMode.SigningEnabled;
        response.DialectRevision = SMB2Dialect.SMB300;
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

    /// <summary>
    /// Accepts one connection. Each request goes to the script, which answers it at once or returns null to hold it;
    /// a held request can be answered later with Reply. Every request is also kept for the test to look at.
    /// Like a real server, it grants the credits each request asks for.
    /// </summary>
    private class ControlledSMB2Server : IDisposable
    {
        private readonly TcpListener m_listener;
        private readonly Func<SMB2Command, ControlledSMB2Server, SMB2Command> m_script;
        private readonly ManualResetEvent m_accepted = new ManualResetEvent(false);
        private readonly BlockingCollection<SMB2Command> m_requests = new BlockingCollection<SMB2Command>();
        private readonly List<SMB2Command> m_skippedRequests = new List<SMB2Command>();
        private readonly object m_sendLock = new object();
        private Socket m_socket;

        public ControlledSMB2Server(Func<SMB2Command, ControlledSMB2Server, SMB2Command> script)
        {
            m_script = script;
            m_listener = new TcpListener(IPAddress.Loopback, 0);
            m_listener.Start();
            Port = ((IPEndPoint)m_listener.LocalEndpoint).Port;
            new Thread(Run) { IsBackground = true }.Start();
        }

        public int Port { get; }

        public ushort MaxCreditsGranted { get; set; } = ushort.MaxValue;

        /// <summary>
        /// The next request with this command that the client sent, in the order sent.
        /// </summary>
        public SMB2Command WaitForRequest(SMB2CommandName commandName)
        {
            lock (m_skippedRequests)
            {
                int index = m_skippedRequests.FindIndex(request => request.CommandName == commandName);
                if (index >= 0)
                {
                    SMB2Command skipped = m_skippedRequests[index];
                    m_skippedRequests.RemoveAt(index);
                    return skipped;
                }
                while (m_requests.TryTake(out SMB2Command request, 5000))
                {
                    if (request.CommandName == commandName)
                    {
                        return request;
                    }
                    m_skippedRequests.Add(request);
                }
            }
            throw new AssertFailedException("No " + commandName.ToString() + " request");
        }

        public bool HasRequest(SMB2CommandName commandName)
        {
            lock (m_skippedRequests)
            {
                while (m_requests.TryTake(out SMB2Command request))
                {
                    m_skippedRequests.Add(request);
                }
                return m_skippedRequests.Exists(request => request.CommandName == commandName);
            }
        }

        public void Reply(SMB2Command request, SMB2Command response)
        {
            response.Header.IsResponse = true;
            response.Header.MessageID = request.Header.MessageID;
            response.Header.SessionID = request.Header.SessionID;
            response.Header.Credits = Math.Min(Math.Max((ushort)1, request.Header.Credits), MaxCreditsGranted);
            SendMessage(response.GetBytes());
        }

        /// <summary>
        /// [MS-SMB2] 3.3.4.2 Answers STATUS_PENDING, giving the request an async ID; the final reply comes later.
        /// </summary>
        public void ReplyInterim(SMB2Command request, ulong asyncID)
        {
            ErrorResponse response = new ErrorResponse(request.CommandName, NTStatus.STATUS_PENDING);
            response.Header.IsAsync = true;
            response.Header.AsyncID = asyncID;
            Reply(request, response);
            // The credits the request asked for were granted with the interim reply
            request.Header.Credits = 0;
        }

        public void CloseConnection()
        {
            Assert.IsTrue(m_accepted.WaitOne(5000));
            m_socket.Shutdown(SocketShutdown.Both);
            m_socket.Close();
        }

        public void Dispose()
        {
            m_listener.Stop();
            m_socket?.Close();
        }

        private void SendMessage(byte[] messageBytes)
        {
            Assert.IsTrue(m_accepted.WaitOne(5000));
            SessionMessagePacket packet = new SessionMessagePacket();
            packet.Trailer = messageBytes;
            lock (m_sendLock)
            {
                m_socket.Send(packet.GetBytes());
            }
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
                    m_requests.Add(request);
                    SMB2Command response = m_script(request, this);
                    if (response != null)
                    {
                        Reply(request, response);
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
