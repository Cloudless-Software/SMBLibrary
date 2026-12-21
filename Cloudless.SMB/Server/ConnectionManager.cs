/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

internal class ConnectionManager
{
    private List<ConnectionState> m_activeConnections = new List<ConnectionState>();
    // Released connections whose open files are still being closed
    private HashSet<Task> m_sessionsClosing = new HashSet<Task>();

    public void AddConnection(ConnectionState connection)
    {
        lock (m_activeConnections)
        {
            m_activeConnections.Add(connection);
        }
    }

    public bool RemoveConnection(ConnectionState connection)
    {
        lock (m_activeConnections)
        {
            int connectionIndex = m_activeConnections.IndexOf(connection);
            if (connectionIndex >= 0)
            {
                m_activeConnections.RemoveAt(connectionIndex);
                return true;
            }
            return false;
        }
    }

    /// <summary>
    /// Closes the connection and its sessions. The receive buffer is left to the connection's receive loop, which
    /// disposes it once its receive has ended. Releasing a connection again does nothing.
    /// </summary>
    public void ReleaseConnection(ConnectionState connection)
    {
        if (!connection.TryMarkReleased())
        {
            return;
        }
        connection.SendQueue.Close();
        SocketUtils.ReleaseSocket(connection.ClientSocket);
        connection.CloseSessions();
        RemoveConnection(connection);
        TrackSessionsClosing(connection.SessionsClosed);
    }

    private void TrackSessionsClosing(Task sessionsClosed)
    {
        if (sessionsClosed.IsCompleted)
        {
            return;
        }
        lock (m_sessionsClosing)
        {
            m_sessionsClosing.Add(sessionsClosed);
        }
        sessionsClosed.ContinueWith(task =>
        {
            lock (m_sessionsClosing)
            {
                m_sessionsClosing.Remove(task);
            }
        }, TaskContinuationOptions.ExecuteSynchronously);
    }

    /// <summary>
    /// Completes once the open files of every released connection are closed.
    /// </summary>
    public Task WaitForSessionsClosedAsync()
    {
        Task[] tasks;
        lock (m_sessionsClosing)
        {
            tasks = m_sessionsClosing.ToArray();
        }
        return Task.WhenAll(tasks);
    }

    public void ReleaseConnection(IPEndPoint clientEndPoint)
    {
        ConnectionState? connection = FindConnection(clientEndPoint);
        if (connection != null)
        {
            ReleaseConnection(connection);
        }
    }

    /// <summary>
    /// Some broken NATs will reply to TCP KeepAlive even after the client initiating the connection has long gone,
    /// This methods prevent such connections from hanging around indefinitely by sending an unsolicited ECHO response to make sure the connection is still alive.
    /// </summary>
    public void SendSMBKeepAlive(TimeSpan inactivityDuration)
    {
        List<ConnectionState> connections;
        // A connection that ends at the same time removes itself from the list
        lock (m_activeConnections)
        {
            connections = new List<ConnectionState>(m_activeConnections);
        }
        foreach (ConnectionState connection in connections)
        {
            if (connection.LastReceiveDT.Add(inactivityDuration) < DateTime.UtcNow &&
                connection.LastSendDT.Add(inactivityDuration) < DateTime.UtcNow)
            {
                if (connection is SMB2ConnectionState)
                {
                    Cloudless.SMB.SMB2.EchoResponse echoResponse = SMB2.EchoHelper.GetUnsolicitedEchoResponse();
                    SMBServer.EnqueueResponse(connection, echoResponse);
                }
            }
        }
    }

    public void ReleaseAllConnections()
    {
        List<ConnectionState> connections;
        // A connection that ends at the same time removes itself from the list
        lock (m_activeConnections)
        {
            connections = new List<ConnectionState>(m_activeConnections);
        }
        foreach (ConnectionState connection in connections)
        {
            ReleaseConnection(connection);
        }
    }

    private ConnectionState? FindConnection(IPEndPoint clientEndPoint)
    {
        lock (m_activeConnections)
        {
            for (int index = 0; index < m_activeConnections.Count; index++)
            {
                if (m_activeConnections[index].ClientEndPoint.Equals(clientEndPoint))
                {
                    return m_activeConnections[index];
                }
            }
        }
        return null;
    }

    public List<SessionInformation> GetSessionsInformation()
    {
        List<SessionInformation> result = new List<SessionInformation>();
        lock (m_activeConnections)
        {
            foreach (ConnectionState connection in m_activeConnections)
            {
                List<SessionInformation> sessions = connection.GetSessionsInformation();
                result.AddRange(sessions);
            }
        }
        return result;
    }
}
