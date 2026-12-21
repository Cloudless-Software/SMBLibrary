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
internal sealed class OpenSearch : IDisposable
{
    private readonly object m_lock = new object();
    private readonly IEnumerator<QueryDirectoryFileInformation> m_entries;
    private readonly Action? m_onDispose;
    private QueryDirectoryFileInformation? m_next;
    private bool m_isAtEnd;
    private NTStatusException? m_failure;
    private bool m_isDisposed;

    /// <param name="onDispose">Run once the listing is disposed, such as closing the directory it reads.</param>
    public OpenSearch(IEnumerable<QueryDirectoryFileInformation> entries, FileInformationClass fileInformationClass, Action? onDispose)
    {
        m_entries = entries.GetEnumerator();
        FileInformationClass = fileInformationClass;
        m_onDispose = onDispose;
    }

    public FileInformationClass FileInformationClass { get; }

    /// <returns>The next entry to send, or null at the end. It stays the next entry until <see cref="Advance"/> is called.</returns>
    /// <exception cref="NTStatusException">The file store could not read the rest of the listing.</exception>
    public QueryDirectoryFileInformation? Peek()
    {
        lock (m_lock)
        {
            ObjectDisposedException.ThrowIf(m_isDisposed, this);
            if (m_failure != null)
            {
                // An enumerator that has thrown reports its end next, which would cut the listing short
                throw new NTStatusException(m_failure.Status, "The listing failed earlier");
            }
            if (m_next == null && !m_isAtEnd)
            {
                try
                {
                    if (m_entries.MoveNext())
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
    }

    /// <summary>
    /// The entry <see cref="Peek"/> returned has been sent.
    /// </summary>
    public void Advance()
    {
        lock (m_lock)
        {
            m_next = null;
        }
    }

    public void Dispose()
    {
        lock (m_lock)
        {
            if (m_isDisposed)
            {
                return;
            }
            m_isDisposed = true;
            m_next = null;
            try
            {
                m_entries.Dispose();
            }
            finally
            {
                m_onDispose?.Invoke();
            }
        }
    }
}