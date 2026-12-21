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
    public async Task When_ServerSendsEncryptedMessageBeforeSessionSetup_ClientDisconnects()
    {
        using ScriptedSMB2Server server = new ScriptedSMB2Server(request => request is NegotiateRequest ? CreateNegotiateResponse(SMB2Dialect.SMB300) : null);
        SMB2Client client = new SMB2Client(2000);
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port, CancellationToken.None));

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
    public async Task When_ServerSendsMoreDataThanAskedFor_ReadFileFails()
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
        (SMB2Client client, ISMBFileStore share) = await LoginAndTreeConnectAsync(server);

        byte[] buffer = new byte[5];
        NTResult<int> read = await share.ReadFileAsync(new FileID(), 0, buffer, CancellationToken.None);

        // The reply cannot fit in the buffer that was asked for
        Assert.AreEqual(NTStatus.STATUS_INVALID_SMB, read.Status);
        Assert.AreEqual(0, read.Value);
        client.Disconnect();
    }

    [TestMethod]
    public async Task When_ServerChoosesSMB21_ConnectFails()
    {
        // SMB 2.1 was not offered: it has no encryption. Before, the client offered 2.0.2 and 2.1 and accepted them.
        using ScriptedSMB2Server server = new ScriptedSMB2Server(request => request is NegotiateRequest ? CreateNegotiateResponse(SMB2Dialect.SMB210) : null);
        SMB2Client client = new SMB2Client(2000);
        Assert.IsFalse(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port, CancellationToken.None));
        Assert.IsFalse(client.IsConnected);
    }

    /// <summary>
    /// When the caller stops waiting for a CREATE, the server may still open the file. Nobody else knows the handle, so
    /// the client closes it when the reply comes.
    /// </summary>
    [TestMethod]
    public async Task When_CreateIsCancelledAndTheServerOpensTheFileAnyway_ClientClosesTheHandle()
    {
        FileID openedFile = new FileID { Persistent = 7, Volatile = 8 };
        TaskCompletionSource<CreateRequest> createReceived = new TaskCompletionSource<CreateRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<CancelRequest> cancelReceived = new TaskCompletionSource<CancelRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<CloseRequest> closeReceived = new TaskCompletionSource<CloseRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        using ScriptedSMB2Server server = new ScriptedSMB2Server(request =>
        {
            switch (request)
            {
                case CreateRequest createRequest:
                    // Answered later, after the CANCEL
                    createReceived.TrySetResult(createRequest);
                    return null;
                case CancelRequest cancelRequest:
                    // [MS-SMB2] 3.3.5.16 A CANCEL gets no reply
                    cancelReceived.TrySetResult(cancelRequest);
                    return null;
                case CloseRequest closeRequest:
                    closeReceived.TrySetResult(closeRequest);
                    return new CloseResponse();
                default:
                    return AnswerLoginAndTreeConnect(request);
            }
        });
        (SMB2Client client, ISMBFileStore share) = await LoginAndTreeConnectAsync(server);
        using CancellationTokenSource cancellation = new CancellationTokenSource();
        Task<NTResult<CreatedFile>> create = share.CreateFileAsync("File.txt", AccessMask.GENERIC_READ, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN, 0, null, cancellation.Token).AsTask();
        CreateRequest request = await createReceived.Task.WaitAsync(TimeSpan.FromSeconds(10));

        cancellation.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => create);
        Assert.AreEqual(request.Header.MessageID, (await cancelReceived.Task.WaitAsync(TimeSpan.FromSeconds(10))).Header.MessageID);
        CreateResponse lateResponse = new CreateResponse();
        lateResponse.Header.IsResponse = true;
        lateResponse.Header.MessageID = request.Header.MessageID;
        lateResponse.Header.Credits = 1;
        lateResponse.FileId = openedFile;
        server.SendMessage(lateResponse.GetBytes());

        CloseRequest close = await closeReceived.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.AreEqual(openedFile.Persistent, close.FileId.Persistent);
        Assert.AreEqual(openedFile.Volatile, close.FileId.Volatile);
        client.Disconnect();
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

    private static async Task<(SMB2Client, ISMBFileStore)> LoginAndTreeConnectAsync(ScriptedSMB2Server server)
    {
        SMB2Client client = new SMB2Client(2000, false, false);
        Assert.IsTrue(await client.ConnectAsync(IPAddress.Loopback, SMBTransportType.DirectTCPTransport, server.Port, CancellationToken.None));
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, await client.LoginAsync("", "John", "password", CancellationToken.None));
        NTResult<ISMBFileStore> share = await client.TreeConnectAsync("Share", CancellationToken.None);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, share.Status);
        return (client, share.Value);
    }

    [TestMethod]
    public async Task When_ServerAnswersCreateWithSuccessButNoCreateResponse_CreateFileFails()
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
        (SMB2Client client, ISMBFileStore share) = await LoginAndTreeConnectAsync(server);

        NTResult<CreatedFile> file = await share.CreateFileAsync("File.txt", AccessMask.GENERIC_READ, 0, ShareAccess.Read, CreateDisposition.FILE_OPEN, 0, null, CancellationToken.None);

        // Before the fix, the client reported success with no file handle.
        Assert.AreEqual(NTStatus.STATUS_INVALID_SMB, file.Status);
        Assert.IsNull(file.Value.Handle);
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
