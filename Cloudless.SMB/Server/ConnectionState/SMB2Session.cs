/* Copyright (C) 2014-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server;

internal class SMB2Session
{
    private SMB2ConnectionState m_connection;
    private ulong m_sessionID;
    private byte[]? m_sessionKey;
    private SecurityContext m_securityContext;
    private DateTime m_creationDT;
    private bool m_signingRequired;
    private byte[]? m_signingKey;
    private SMB2Cipher? m_encryptor;
    private SMB2Cipher? m_decryptor;
    private bool m_encryptData;

    // Key is TreeID
    private Dictionary<uint, ISMBShare> m_connectedTrees = new Dictionary<uint, ISMBShare>();
    private uint m_nextTreeID = 1; // TreeID uniquely identifies a tree connect within the scope of the session

    // Key is the volatile portion of the FileID
    private Dictionary<ulong, OpenFileObject> m_openFiles = new Dictionary<ulong, OpenFileObject>();
    private ulong m_nextVolatileFileID = 1;

    // Key is the volatile portion of the FileID
    private Dictionary<ulong, OpenSearch> m_openSearches = new Dictionary<ulong, OpenSearch>();


    public SMB2Session(SMB2ConnectionState connection, ulong sessionID, string userName, string? machineName, byte[]? sessionKey, object? accessToken, bool signingRequired, byte[]? signingKey, SMB2Cipher? encryptor, SMB2Cipher? decryptor, bool encryptData)
    {
        m_encryptor = encryptor;
        m_decryptor = decryptor;
        m_encryptData = encryptData;
        m_connection = connection;
        m_sessionID = sessionID;
        m_sessionKey = sessionKey;
        m_securityContext = new SecurityContext(userName, machineName, connection.ClientEndPoint, connection.AuthenticationContext, accessToken);
        m_creationDT = DateTime.UtcNow;
        m_signingRequired = signingRequired;
        m_signingKey = signingKey;
    }

    private uint? AllocateTreeID()
    {
        for (uint offset = 0; offset < UInt32.MaxValue; offset++)
        {
            uint treeID = (uint)(m_nextTreeID + offset);
            if (treeID == 0 || treeID == 0xFFFFFFFF)
            {
                continue;
            }
            if (!m_connectedTrees.ContainsKey(treeID))
            {
                m_nextTreeID = (uint)(treeID + 1);
                return treeID;
            }
        }
        return null;
    }

    public uint? AddConnectedTree(ISMBShare share)
    {
        lock (m_connectedTrees)
        {
            uint? treeID = AllocateTreeID();
            if (treeID.HasValue)
            {
                m_connectedTrees.Add(treeID.Value, share);
            }
            return treeID;
        }
    }

    public ISMBShare? GetConnectedTree(uint treeID)
    {
        ISMBShare? result;
        lock (m_connectedTrees)
        {
            m_connectedTrees.TryGetValue(treeID, out result);
        }
        return result;
    }

    /// <summary>
    /// Closes the files opened on the tree, then removes it. Once started it is not cancelled: a file left half closed
    /// would stay open in the store with nothing to close it.
    /// </summary>
    public async Task DisconnectTreeAsync(uint treeID)
    {
        ISMBShare? share = GetConnectedTree(treeID);
        if (share == null)
        {
            return;
        }
        List<KeyValuePair<ulong, OpenFileObject>> openFiles = new List<KeyValuePair<ulong, OpenFileObject>>();
        lock (m_openFiles)
        {
            foreach (KeyValuePair<ulong, OpenFileObject> openFile in m_openFiles)
            {
                if (openFile.Value.TreeID == treeID)
                {
                    openFiles.Add(openFile);
                }
            }
            // Removed before they are closed, so no other request uses them meanwhile
            foreach (KeyValuePair<ulong, OpenFileObject> openFile in openFiles)
            {
                m_openFiles.Remove(openFile.Key);
            }
        }
        foreach (KeyValuePair<ulong, OpenFileObject> openFile in openFiles)
        {
            await CloseOpenFileAsync(share, new FileID { Volatile = openFile.Key }, openFile.Value).ConfigureAwait(false);
        }
        lock (m_connectedTrees)
        {
            m_connectedTrees.Remove(treeID);
        }
    }

    /// <summary>
    /// Closes a file that has been removed from the open files. A failure is logged: the client is not waiting for an
    /// answer, as it disconnected the tree, logged off or dropped the connection.
    /// </summary>
    private async Task CloseOpenFileAsync(ISMBShare share, FileID fileID, OpenFileObject openFile)
    {
        NTStatus status;
        try
        {
            // A listing in progress reads through the handle, and a change notification waits on it, so both end first
            await EndOpenFileActivityAsync(fileID).ConfigureAwait(false);
            status = await share.FileStore.CloseFileAsync(openFile.Handle, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            m_connection.LogToServer(Severity.Error, "Closing '{0}{1}' failed: {2}", share.Name, openFile.Path, ex.ToString());
            return;
        }
        if (status != NTStatus.STATUS_SUCCESS)
        {
            m_connection.LogToServer(Severity.Warning, "Closing '{0}{1}' failed. NTStatus: {2}.", share.Name, openFile.Path, status);
        }
    }
    public bool IsTreeConnected(uint treeID)
    {
        lock (m_connectedTrees)
        {
            return m_connectedTrees.ContainsKey(treeID);
        }
    }

    // VolatileFileID MUST be unique for all volatile handles within the scope of a session
    private ulong? AllocateVolatileFileID()
    {
        for (ulong offset = 0; offset < UInt64.MaxValue; offset++)
        {
            ulong volatileFileID = (ulong)(m_nextVolatileFileID + offset);
            if (volatileFileID == 0 || volatileFileID == 0xFFFFFFFFFFFFFFFF)
            {
                continue;
            }
            if (!m_openFiles.ContainsKey(volatileFileID))
            {
                m_nextVolatileFileID = (ulong)(volatileFileID + 1);
                return volatileFileID;
            }
        }
        return null;
    }

    public FileID? AddOpenFile(uint treeID, string shareName, string relativePath, object handle, FileAccess fileAccess)
    {
        lock (m_openFiles)
        {
            ulong? volatileFileID = AllocateVolatileFileID();
            if (volatileFileID.HasValue)
            {
                FileID fileID = new FileID();
                fileID.Volatile = volatileFileID.Value;
                // [MS-SMB2] FileId.Persistent MUST be set to Open.DurableFileId.
                // Note: We don't support durable handles so we use volatileFileID.
                fileID.Persistent = volatileFileID.Value;
                m_openFiles.Add(volatileFileID.Value, new OpenFileObject(treeID, shareName, relativePath, handle, fileAccess));
                return fileID;
            }
        }
        return null;
    }

    public OpenFileObject? GetOpenFileObject(FileID fileID)
    {
        OpenFileObject? result;
        lock (m_openFiles)
        {
            m_openFiles.TryGetValue(fileID.Volatile, out result);
        }
        return result;
    }

    public void RemoveOpenFile(FileID fileID)
    {
        lock (m_openFiles)
        {
            m_openFiles.Remove(fileID.Volatile);
        }
    }

    /// <summary>
    /// Before a file is closed: its listing ends, and its change notifications end with STATUS_NOTIFY_CLEANUP
    /// ([MS-FSA] 2.1.5.4).
    /// </summary>
    public async Task EndOpenFileActivityAsync(FileID fileID)
    {
        await RemoveOpenSearchAsync(fileID).ConfigureAwait(false);
        m_connection.CleanupAsyncContexts(m_sessionID, fileID);
    }

    public List<OpenFileInformation> GetOpenFilesInformation()
    {
        List<OpenFileInformation> result = new List<OpenFileInformation>();
        lock (m_openFiles)
        {
            foreach (OpenFileObject openFile in m_openFiles.Values)
            {
                result.Add(new OpenFileInformation(openFile.ShareName, openFile.Path, openFile.FileAccess, openFile.OpenedDT));
            }
        }
        return result;
    }

    /// <summary>
    /// Starts a listing on the open file. A listing already in progress on it ends.
    /// </summary>
    public async Task AddOpenSearchAsync(FileID fileID, OpenSearch openSearch)
    {
        OpenSearch? previous;
        lock (m_openSearches)
        {
            m_openSearches.Remove(fileID.Volatile, out previous);
            m_openSearches.Add(fileID.Volatile, openSearch);
        }
        if (previous != null)
        {
            await previous.DisposeAsync().ConfigureAwait(false);
        }
    }

    public OpenSearch? GetOpenSearch(FileID fileID)
    {
        OpenSearch? openSearch;
        lock (m_openSearches)
        {
            m_openSearches.TryGetValue(fileID.Volatile, out openSearch);
        }
        return openSearch;
    }

    public async Task RemoveOpenSearchAsync(FileID fileID)
    {
        OpenSearch? openSearch;
        lock (m_openSearches)
        {
            m_openSearches.Remove(fileID.Volatile, out openSearch);
        }
        if (openSearch != null)
        {
            await openSearch.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Closes every open file of the session.
    /// </summary>
    public async Task CloseAsync()
    {
        List<uint> treeIDList;
        lock (m_connectedTrees)
        {
            treeIDList = new List<uint>(m_connectedTrees.Keys);
        }
        foreach (uint treeID in treeIDList)
        {
            await DisconnectTreeAsync(treeID).ConfigureAwait(false);
        }
    }
    public byte[]? SessionKey
    {
        get
        {
            return m_sessionKey;
        }
    }

    public SecurityContext SecurityContext
    {
        get
        {
            return m_securityContext;
        }
    }

    public string UserName
    {
        get
        {
            return m_securityContext.UserName;
        }
    }

    public string? MachineName
    {
        get
        {
            return m_securityContext.MachineName;
        }
    }

    public DateTime CreationDT
    {
        get
        {
            return m_creationDT;
        }
    }

    public bool SigningRequired
    {
        get
        {
            return m_signingRequired;
        }
    }

    public byte[]? SigningKey
    {
        get
        {
            return m_signingKey;
        }
    }

    /// <summary>
    /// Encrypts what the server sends on the session, or null when the session cannot be encrypted (a guest session,
    /// or a client that cannot encrypt)
    /// </summary>
    public SMB2Cipher? Encryptor
    {
        get
        {
            return m_encryptor;
        }
    }

    /// <summary>
    /// Decrypts what the client sends on the session, or null when the session cannot be encrypted
    /// </summary>
    public SMB2Cipher? Decryptor
    {
        get
        {
            return m_decryptor;
        }
    }

    /// <summary>
    /// [MS-SMB2] 3.3.1.8 Session.EncryptData: every request after the session setup must be encrypted, and every
    /// response is
    /// </summary>
    public bool EncryptData
    {
        get
        {
            return m_encryptData;
        }
    }
}
