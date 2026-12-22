/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB2;

namespace Cloudless.SMB.Server;

/// <summary>
/// A request that goes on after its interim (STATUS_PENDING) response, such as CHANGE_NOTIFY.
/// </summary>
internal sealed class SMB2AsyncContext : IDisposable
{
    private readonly CancellationTokenSource m_cancellation;
    private readonly TaskCompletionSource m_interimResponseQueued = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    private volatile bool m_isCleanup;

    /// <param name="requestCancellation">
    /// Cancelled by an SMB2 CANCEL that names the request by its MessageID while the request is still in its lane
    /// </param>
    public SMB2AsyncContext(SMB2ConnectionState connection, ulong asyncID, ulong messageID, FileID fileID, ulong sessionID, uint treeID, bool isEncrypted, CancellationToken requestCancellation, CancellationToken connectionClosing)
    {
        IsEncrypted = isEncrypted;
        Connection = connection;
        AsyncID = asyncID;
        MessageID = messageID;
        FileID = fileID;
        SessionID = sessionID;
        TreeID = treeID;
        m_cancellation = CancellationTokenSource.CreateLinkedTokenSource(requestCancellation, connectionClosing);
    }

    /// <summary>
    /// The request's MessageID, which its final response carries too
    /// </summary>
    public ulong MessageID { get; }

    public SMB2ConnectionState Connection { get; }

    public ulong AsyncID { get; }

    public FileID FileID { get; }

    public ulong SessionID { get; }

    public uint TreeID { get; }

    /// <summary>
    /// The request came encrypted, so its final response goes encrypted
    /// </summary>
    public bool IsEncrypted { get; }

    public CancellationToken CancellationToken
    {
        get
        {
            return m_cancellation.Token;
        }
    }

    /// <summary>
    /// True when the request was ended by closing its file, rather than by SMB2 CANCEL
    /// </summary>
    public bool IsCleanup
    {
        get
        {
            return m_isCleanup;
        }
    }

    /// <summary>
    /// Completes once the interim response has been queued, after which the final response may follow it
    /// </summary>
    public Task InterimResponseQueued
    {
        get
        {
            return m_interimResponseQueued.Task;
        }
    }

    public void SetInterimResponseQueued()
    {
        m_interimResponseQueued.TrySetResult();
    }

    /// <summary>
    /// SMB2 CANCEL
    /// </summary>
    public void Cancel()
    {
        try
        {
            m_cancellation.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The request completed while the CANCEL was on its way
        }
    }

    /// <summary>
    /// Its file is closing
    /// </summary>
    public void Cleanup()
    {
        m_isCleanup = true;
        Cancel();
    }

    public void Dispose()
    {
        m_cancellation.Dispose();
    }
}
