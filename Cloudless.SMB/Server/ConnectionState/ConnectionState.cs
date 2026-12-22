/* Copyright (C) 2014-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.NetBios;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

internal delegate void LogDelegate(Severity severity, string message);

internal class ConnectionState
{
    private Socket m_clientSocket;
    private IPEndPoint m_clientEndPoint;
    private NBTConnectionReceiveBuffer m_receiveBuffer;
    private PacketSendQueue m_sendQueue;
    // Shared by every copy of the state, so the connection is released once
    private ReleaseFlag m_releaseFlag;
    private DateTime m_creationDT;
    private DateTime m_lastReceiveDT;
    private Reference<DateTime> m_lastSendDTRef; // A reference, because the sender keeps using the original ConnectionState object
    private LogDelegate LogToServerHandler;
    public SMBDialect Dialect;
    public GSSContext? AuthenticationContext;
    /// <summary>The largest SMB2 READ the client may ask for, as negotiated</summary>
    public uint MaxReadSize;
    /// <summary>The largest SMB2 WRITE the client may send, as negotiated</summary>
    public uint MaxWriteSize;
    /// <summary>The cipher the connection's sessions encrypt with, as negotiated, or null when the client cannot encrypt</summary>
    public Cloudless.SMB.SMB2.CipherAlgorithm? Cipher;
    /// <summary>SMB 3.1.1: the hash of the NEGOTIATE request and response, which each session setup starts from</summary>
    public byte[]? PreauthIntegrityHashValue;

    public ConnectionState(Socket clientSocket, IPEndPoint clientEndPoint, LogDelegate logToServerHandler)
    {
        m_clientSocket = clientSocket;
        m_clientEndPoint = clientEndPoint;
        m_receiveBuffer = new NBTConnectionReceiveBuffer();
        m_sendQueue = new PacketSendQueue();
        m_releaseFlag = new ReleaseFlag();
        m_creationDT = DateTime.UtcNow;
        m_lastReceiveDT = DateTime.UtcNow;
        m_lastSendDTRef = DateTime.UtcNow;
        LogToServerHandler = logToServerHandler;
        Dialect = SMBDialect.NotSet;
    }

    public ConnectionState(ConnectionState state)
    {
        m_clientSocket = state.ClientSocket;
        m_clientEndPoint = state.ClientEndPoint;
        m_receiveBuffer = state.ReceiveBuffer;
        m_sendQueue = state.SendQueue;
        m_releaseFlag = state.m_releaseFlag;
        m_creationDT = state.CreationDT;
        m_lastReceiveDT = state.LastReceiveDT;
        m_lastSendDTRef = state.LastSendDTRef;
        LogToServerHandler = state.LogToServerHandler;
        Dialect = state.Dialect;
        MaxReadSize = state.MaxReadSize;
        MaxWriteSize = state.MaxWriteSize;
        Cipher = state.Cipher;
        PreauthIntegrityHashValue = state.PreauthIntegrityHashValue;
    }

    /// <summary>
    /// Free all resources used by the active sessions in this connection. Their open files are closed in the
    /// background: <see cref="SessionsClosed"/> completes once they are.
    /// </summary>
    public virtual void CloseSessions()
    {
    }

    public virtual Task SessionsClosed
    {
        get
        {
            return Task.CompletedTask;
        }
    }

    public virtual List<SessionInformation> GetSessionsInformation()
    {
        return new List<SessionInformation>();
    }

    public void LogToServer(Severity severity, string message)
    {
        message = String.Format("[{0}] {1}", ConnectionIdentifier, message);
        if (LogToServerHandler != null)
        {
            LogToServerHandler(severity, message);
        }
    }

    public void LogToServer(Severity severity, string message, params object?[] args)
    {
        LogToServer(severity, String.Format(message, args));
    }

    public Socket ClientSocket
    {
        get
        {
            return m_clientSocket;
        }
    }

    public IPEndPoint ClientEndPoint
    {
        get
        {
            return m_clientEndPoint;
        }
    }

    public NBTConnectionReceiveBuffer ReceiveBuffer
    {
        get
        {
            return m_receiveBuffer;
        }
    }

    public PacketSendQueue SendQueue
    {
        get
        {
            return m_sendQueue;
        }
    }

    public DateTime CreationDT
    {
        get
        {
            return m_creationDT;
        }
    }

    public DateTime LastReceiveDT
    {
        get
        {
            return m_lastReceiveDT;
        }
    }

    public DateTime LastSendDT
    {
        get
        {
            return LastSendDTRef.Value;
        }
    }

    internal Reference<DateTime> LastSendDTRef
    {
        get
        {
            return m_lastSendDTRef;
        }
    }

    public void UpdateLastReceiveDT()
    {
        m_lastReceiveDT = DateTime.UtcNow;
    }

    public void UpdateLastSendDT()
    {
        m_lastSendDTRef.Value = DateTime.UtcNow;
    }

    /// <summary>
    /// True once ConnectionManager.ReleaseConnection has run for this connection, through any copy of the state
    /// (ConnectionState, SMB2ConnectionState).
    /// </summary>
    public bool IsReleased
    {
        get
        {
            return Volatile.Read(ref m_releaseFlag.Value) != 0;
        }
    }

    /// <returns>true the first time, false if the connection was already released</returns>
    internal bool TryMarkReleased()
    {
        return Interlocked.Exchange(ref m_releaseFlag.Value, 1) == 0;
    }

    public string ConnectionIdentifier
    {
        get
        {
            if (ClientEndPoint != null)
            {
                return ClientEndPoint.Address + ":" + ClientEndPoint.Port;
            }
            return String.Empty;
        }
    }

    private sealed class ReleaseFlag
    {
        public int Value;
    }
}
