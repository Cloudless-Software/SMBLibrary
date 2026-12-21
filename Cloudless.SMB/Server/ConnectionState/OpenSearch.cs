/* Copyright (C) 2014-2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

/// <summary>
/// A directory listing in progress. It reads entries from the file store as they are sent, so that only the next entry
/// is held, not the whole directory.
/// </summary>
/// <remarks>
/// Requests for one file come in order on its tree's lane, but a logoff or a disconnect ends the listing from another
/// lane, so every step holds the lock.
/// </remarks>
internal sealed class OpenSearch : IAsyncDisposable
{
    private readonly SemaphoreSlim m_lock = new SemaphoreSlim(1, 1);
    // Cancels the enumeration: the listing ends when a request reading it is cancelled
    private readonly CancellationTokenSource m_cancellation = new CancellationTokenSource();
    private readonly IAsyncEnumerator<QueryDirectoryFileInformation> m_entries;
    private QueryDirectoryFileInformation? m_next;
    private bool m_isAtEnd;
    private NTStatusException? m_failure;
    private bool m_isDisposed;
    private int m_disposeStarted;

    public OpenSearch(IAsyncEnumerable<QueryDirectoryFileInformation> entries, FileInformationClass fileInformationClass)
    {
        m_entries = entries.GetAsyncEnumerator(m_cancellation.Token);
        FileInformationClass = fileInformationClass;
    }

    public FileInformationClass FileInformationClass { get; }

    /// <summary>
    /// True once the listing has been ended, as when its file is closed
    /// </summary>
    public bool IsEnded
    {
        get
        {
            return Volatile.Read(ref m_disposeStarted) != 0;
        }
    }

    /// <returns>The next entry to send, or null at the end. It stays the next entry until <see cref="Advance"/> is called.</returns>
    /// <exception cref="NTStatusException">The file store could not read the rest of the listing.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled. The listing cannot go on, and must be ended.</exception>
    public async ValueTask<QueryDirectoryFileInformation?> PeekAsync(CancellationToken cancellationToken)
    {
        await m_lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(m_isDisposed, this);
            if (m_failure != null)
            {
                // An enumerator that has thrown reports its end next, which would cut the listing short
                throw new NTStatusException(m_failure.Status, "The listing failed earlier");
            }
            if (m_next == null && !m_isAtEnd)
            {
                // The enumerator was given its token when the listing started, so the request's token reaches it this way
                using CancellationTokenRegistration registration = cancellationToken.Register(m_cancellation.Cancel);
                try
                {
                    if (await m_entries.MoveNextAsync().ConfigureAwait(false))
                    {
                        m_next = m_entries.Current;
                    }
                    else
                    {
                        m_isAtEnd = true;
                    }
                }
                catch (NTStatusException ex)
                {
                    m_failure = ex;
                    throw;
                }
            }
            return m_next;
        }
        finally
        {
            m_lock.Release();
        }
    }

    /// <summary>
    /// The entry <see cref="PeekAsync"/> returned has been sent.
    /// </summary>
    public void Advance()
    {
        m_next = null;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref m_disposeStarted, 1) != 0)
        {
            return;
        }
        // A read in progress is cancelled, then waited for: the enumerator must not be disposed while it reads
        m_cancellation.Cancel();
        await m_lock.WaitAsync().ConfigureAwait(false);
        try
        {
            m_isDisposed = true;
            m_next = null;
            await m_entries.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            m_lock.Release();
            m_cancellation.Dispose();
        }
    }
}
