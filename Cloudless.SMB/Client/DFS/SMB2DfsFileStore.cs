/* Copyright (C) 2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net;
using Cloudless.SMB.DFS;

namespace Cloudless.SMB.Client.DFS;

/// <summary>
/// ISMBFileStore wrapper for a DFS root share.
/// When a CreateFile is not covered by the DFS root (STATUS_PATH_NOT_COVERED), a DFS referral is
/// requested and the operation is retried against a referral target, connecting to another server
/// when necessary (reusing the authentication client via IAuthenticationClient.ResetSecurityContext).
/// </summary>
internal class SMB2DfsFileStore : ISMBFileStore
{
    // Guards against referral loops when chaining interlinks.
    private const int MaxReferralHopCount = 8;

    private SMB2Client m_client;
    private string m_serverName;
    private string m_shareName;
    private ISMBFileStore m_dfsFileStore;
    private bool m_useDfsPaths;
    // The connection to a namespace server, opened on the caller's behalf while resolving a
    // root referral. The caller holds no reference to it, so this store releases it on
    // Disconnect, exactly as it does for the connections opened to follow a link referral.
    private SMB2Client? m_ownedClient;

    // Connections and tree connections established while following referrals to other targets.
    // Only changed while m_connectLock is held; read under a lock on m_targetFileStores.
    private Dictionary<string, SMB2Client> m_targetClients;
    private Dictionary<string, ISMBFileStore> m_targetFileStores;
    // Whether each target above is itself a DFS namespace root, and so expects DFS paths too.
    private Dictionary<string, bool> m_dfsRootTargets;
    // Files may be opened by several callers at once: only one connects to a target at a time, so a target is
    // connected to once
    private readonly SemaphoreSlim m_connectLock = new SemaphoreSlim(1, 1);
    internal SMB2DfsFileStore(SMB2Client client, string serverName, string shareName, ISMBFileStore dfsFileStore)
    {
        m_client = client;
        m_serverName = serverName;
        m_shareName = shareName;
        m_dfsFileStore = dfsFileStore;
        m_targetClients = new Dictionary<string, SMB2Client>(StringComparer.OrdinalIgnoreCase);
        m_targetFileStores = new Dictionary<string, ISMBFileStore>(StringComparer.OrdinalIgnoreCase);
        m_dfsRootTargets = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        // [MS-DFSC] The server normalizes a DFS path against the namespace name, which an IP address can never
        // match. A caller that connected by address therefore keeps using share-relative paths, so that access
        // to a share that happens to carry SMB2_SHAREFLAG_DFS_ROOT keeps working exactly as it did before.
        m_useDfsPaths = !IsIPAddress(serverName);
        SetDfsOperations(m_dfsFileStore, m_useDfsPaths);
    }

    internal void TakeOwnershipOf(SMB2Client client)
    {
        m_ownedClient = client;
    }

    private static bool IsIPAddress(string serverName)
    {
        IPAddress? serverAddress;
        return IPAddress.TryParse(serverName, out serverAddress);
    }

    private static void SetDfsOperations(ISMBFileStore fileStore, bool isDfsOperation)
    {
        SMB2FileStore? smb2FileStore = fileStore as SMB2FileStore;
        if (smb2FileStore != null)
        {
            smb2FileStore.IsDfsOperation = isDfsOperation;
        }
    }

    /// <summary>
    /// A caller may express the share root as an empty string or as a single backslash, and may include a
    /// leading or trailing separator on any path. The CREATE name and the DFS referral path are built from
    /// the same caller-supplied value, so both go through this to stay consistent with each other.
    /// </summary>
    private static string NormalizePathWithinShare(string pathWithinShare)
    {
        if (pathWithinShare == null)
        {
            return String.Empty;
        }
        return pathWithinShare.Trim('\\');
    }

    /// <summary>
    /// [MS-SMB2] 2.2.13 - When SMB2_FLAGS_DFS_OPERATIONS is set the name is subject to DFS name normalization
    /// and must be a full path in the form 'server\share\path', with no leading separator.
    /// </summary>
    private static string GetDfsName(string serverName, string shareName, string pathWithinShare)
    {
        string sharePath = serverName + @"\" + shareName;
        string relativePath = NormalizePathWithinShare(pathWithinShare);
        return (relativePath.Length > 0) ? sharePath + @"\" + relativePath : sharePath;
    }

    public async ValueTask<NTResult<CreatedFile>> CreateFileAsync(string path, AccessMask desiredAccess, FileAttributes fileAttributes, ShareAccess shareAccess, CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext? securityContext, CancellationToken cancellationToken)
    {
        ISMBFileStore fileStore = m_dfsFileStore;
        string currentServer = m_serverName;
        string currentShare = m_shareName;
        string effectivePath = path;
        // This instance only ever wraps a DFS namespace root, so the first hop takes DFS paths unless the
        // caller connected by IP address. A referral target only does when it is a namespace root itself.
        bool currentIsDfsRoot = m_useDfsPaths;

        for (int hopCount = 0; ; hopCount++)
        {
            string name = currentIsDfsRoot ? GetDfsName(currentServer, currentShare, effectivePath) : effectivePath;
            NTResult<CreatedFile> result = await fileStore.CreateFileAsync(name, desiredAccess, fileAttributes, shareAccess, createDisposition, createOptions, securityContext, cancellationToken).ConfigureAwait(false);
            if (result.Status != NTStatus.STATUS_PATH_NOT_COVERED)
            {
                if (result.IsSuccess)
                {
                    return NTResult<CreatedFile>.Success(new CreatedFile(new DfsHandle(fileStore, result.Value.Handle), result.Value.FileStatus));
                }
                return result;
            }

            if (hopCount >= MaxReferralHopCount)
            {
                return result;
            }

            // Same normalization as the CREATE name above: a leading separator here would produce
            // \\server\share\\path and the server would fail to resolve the referral.
            string dfsPath = BuildUncPath(currentServer, currentShare, NormalizePathWithinShare(effectivePath));
            List<DfsPath> targets = await GetReferralTargetsAsync(fileStore, dfsPath, cancellationToken).ConfigureAwait(false);
            if (targets.Count == 0)
            {
                return result;
            }

            // MS-DFSC 3.1.5.4.3: targets are listed in order of preference, try the next target when a target is unreachable
            ConnectedTarget? connectedTarget = null;
            DfsPath? target = null;
            // GetReferralTargets only lists targets that name a share
            foreach (DfsPath referralTarget in targets)
            {
                connectedTarget = await GetOrConnectFileStoreAsync(referralTarget.ServerName, referralTarget.ShareName!, cancellationToken).ConfigureAwait(false);
                if (connectedTarget != null)
                {
                    target = referralTarget;
                    break;
                }
            }

            if (connectedTarget == null || target == null)
            {
                return result;
            }

            fileStore = connectedTarget.FileStore;
            currentServer = target.ServerName;
            currentShare = target.ShareName!;
            effectivePath = target.PathWithinShare;
            currentIsDfsRoot = connectedTarget.IsDfsRoot;
        }
    }

    /// <returns>The targets the referral names, or none when there is no usable referral.</returns>
    private static async Task<List<DfsPath>> GetReferralTargetsAsync(ISMBFileStore fileStore, string dfsPath, CancellationToken cancellationToken)
    {
        List<DfsPath> targets = new List<DfsPath>();
        ResponseGetDfsReferral referralResponse;
        try
        {
            NTResult<ResponseGetDfsReferral> referral = await DfsReferralHelper.GetDfsReferralAsync(fileStore, dfsPath, cancellationToken).ConfigureAwait(false);
            if (!referral.IsSuccess || referral.Value == null)
            {
                return targets;
            }
            referralResponse = referral.Value;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // e.g. a malformed referral response buffer
            return targets;
        }

        DfsPath requestedPath = new DfsPath(dfsPath);
        foreach (DfsReferralEntry referralEntry in referralResponse.ReferralEntries)
        {
            // A STATUS_PATH_NOT_COVERED referral is always a V1-V4 link/root referral; only V3/V4 are handled.
            DfsReferralEntryV3? entry = referralEntry as DfsReferralEntryV3;
            if (entry == null || String.IsNullOrEmpty(entry.DfsPath) || String.IsNullOrEmpty(entry.NetworkAddress))
            {
                continue;
            }

            DfsPath target = requestedPath.ReplacePrefix(new DfsPath(entry.DfsPath), new DfsPath(entry.NetworkAddress));
            // ReplacePrefix returns the path unchanged when the referral does not cover it
            if (ReferenceEquals(target, requestedPath) ||
                String.IsNullOrEmpty(target.ShareName) ||
                String.Equals(target.ToUncPath(), requestedPath.ToUncPath(), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            targets.Add(target);
        }

        return targets;
    }

    private async Task<ConnectedTarget?> GetOrConnectFileStoreAsync(string serverName, string shareName, CancellationToken cancellationToken)
    {
        string key = BuildUncPath(serverName, shareName, null);
        await m_connectLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ISMBFileStore? fileStore;
            if (m_targetFileStores.TryGetValue(key, out fileStore))
            {
                return new ConnectedTarget(fileStore, m_dfsRootTargets[key]);
            }

            fileStore = await ConnectToTargetAsync(serverName, shareName, cancellationToken).ConfigureAwait(false);
            if (fileStore == null)
            {
                return null;
            }

            bool isDfsRoot = false;
            if (fileStore is SMB2DfsFileStore dfsFileStore)
            {
                // Use the underlying file store, referrals from the target are followed (and hop-limited) by this instance.
                // The target is a namespace root of its own, so it expects DFS paths just like the root we started from,
                // unless it decided otherwise (a target addressed by IP).
                isDfsRoot = dfsFileStore.m_useDfsPaths;
                fileStore = dfsFileStore.m_dfsFileStore;
            }

            lock (m_targetFileStores)
            {
                m_targetFileStores.Add(key, fileStore);
                m_dfsRootTargets.Add(key, isDfsRoot);
            }
            return new ConnectedTarget(fileStore, isDfsRoot);
        }
        finally
        {
            m_connectLock.Release();
        }
    }

    /// <summary>
    /// Tree connects to a referral target share, reusing an existing connection to the target server when possible.
    /// </summary>
    protected virtual async Task<ISMBFileStore?> ConnectToTargetAsync(string serverName, string shareName, CancellationToken cancellationToken)
    {
        SMB2Client? client = await GetOrConnectClientAsync(serverName, cancellationToken).ConfigureAwait(false);
        if (client == null)
        {
            return null;
        }

        // A referral is already being followed here, so a target share that is not found is a
        // dead end to move past rather than the start of another referral chain.
        NTResult<ISMBFileStore> fileStore = await client.TreeConnectAsync(shareName, false, cancellationToken).ConfigureAwait(false);
        if (!fileStore.IsSuccess)
        {
            return null;
        }
        return fileStore.Value;
    }

    private async Task<SMB2Client?> GetOrConnectClientAsync(string serverName, CancellationToken cancellationToken)
    {
        if (String.Equals(serverName, m_serverName, StringComparison.OrdinalIgnoreCase))
        {
            return m_client;
        }

        SMB2Client? client;
        if (m_targetClients.TryGetValue(serverName, out client))
        {
            return client;
        }

        client = await m_client.ConnectAndLoginToDfsTargetAsync(serverName, cancellationToken).ConfigureAwait(false);
        if (client == null)
        {
            return null;
        }

        lock (m_targetFileStores)
        {
            m_targetClients.Add(serverName, client);
        }
        return client;
    }

    private static string BuildUncPath(string serverName, string shareName, string? pathWithinShare)
    {
        string uncPath = @"\\" + serverName + @"\" + shareName;
        if (!String.IsNullOrEmpty(pathWithinShare))
        {
            uncPath += @"\" + pathWithinShare;
        }
        return uncPath;
    }

    public ValueTask<NTStatus> CloseFileAsync(object handle, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.CloseFileAsync(dfsHandle.Handle, cancellationToken);
    }

    public ValueTask<NTResult<int>> ReadFileAsync(object handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.ReadFileAsync(dfsHandle.Handle, offset, buffer, cancellationToken);
    }

    public ValueTask<NTResult<int>> WriteFileAsync(object handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.WriteFileAsync(dfsHandle.Handle, offset, data, cancellationToken);
    }

    public ValueTask<NTStatus> FlushFileBuffersAsync(object handle, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.FlushFileBuffersAsync(dfsHandle.Handle, cancellationToken);
    }

    public ValueTask<NTStatus> LockFileAsync(object handle, long byteOffset, long length, bool exclusiveLock, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.LockFileAsync(dfsHandle.Handle, byteOffset, length, exclusiveLock, cancellationToken);
    }

    public ValueTask<NTStatus> UnlockFileAsync(object handle, long byteOffset, long length, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.UnlockFileAsync(dfsHandle.Handle, byteOffset, length, cancellationToken);
    }

    public ValueTask<NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>>> QueryDirectoryAsync(object handle, string fileName, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.QueryDirectoryAsync(dfsHandle.Handle, fileName, informationClass, cancellationToken);
    }

    public ValueTask<NTResult<FileInformation>> GetFileInformationAsync(object handle, FileInformationClass informationClass, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.GetFileInformationAsync(dfsHandle.Handle, informationClass, cancellationToken);
    }

    public ValueTask<NTStatus> SetFileInformationAsync(object handle, FileInformation information, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.SetFileInformationAsync(dfsHandle.Handle, information, cancellationToken);
    }

    public ValueTask<NTResult<FileSystemInformation>> GetFileSystemInformationAsync(FileSystemInformationClass informationClass, CancellationToken cancellationToken)
    {
        return m_dfsFileStore.GetFileSystemInformationAsync(informationClass, cancellationToken);
    }

    public ValueTask<NTStatus> SetFileSystemInformationAsync(FileSystemInformation information, CancellationToken cancellationToken)
    {
        return m_dfsFileStore.SetFileSystemInformationAsync(information, cancellationToken);
    }

    public ValueTask<NTResult<SecurityDescriptor>> GetSecurityInformationAsync(object handle, SecurityInformation securityInformation, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.GetSecurityInformationAsync(dfsHandle.Handle, securityInformation, cancellationToken);
    }

    public ValueTask<NTStatus> SetSecurityInformationAsync(object handle, SecurityInformation securityInformation, SecurityDescriptor securityDescriptor, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.SetSecurityInformationAsync(dfsHandle.Handle, securityInformation, securityDescriptor, cancellationToken);
    }

    public ValueTask<NTResult<byte[]>> NotifyChangeAsync(object handle, NotifyChangeFilter completionFilter, bool watchTree, int outputBufferSize, CancellationToken cancellationToken)
    {
        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.NotifyChangeAsync(dfsHandle.Handle, completionFilter, watchTree, outputBufferSize, cancellationToken);
    }

    public ValueTask<NTResult<byte[]>> DeviceIOControlAsync(object? handle, uint ctlCode, byte[] input, int maxOutputLength, CancellationToken cancellationToken)
    {
        if (handle == null)
        {
            throw new ArgumentNullException(nameof(handle));
        }

        DfsHandle dfsHandle = GetDfsHandle(handle);
        return dfsHandle.FileStore.DeviceIOControlAsync(dfsHandle.Handle, ctlCode, input, maxOutputLength, cancellationToken);
    }

    public async ValueTask<NTStatus> DisconnectAsync(CancellationToken cancellationToken)
    {
        List<ISMBFileStore> targetFileStores;
        List<SMB2Client> targetClients;
        lock (m_targetFileStores)
        {
            targetFileStores = new List<ISMBFileStore>(m_targetFileStores.Values);
            targetClients = new List<SMB2Client>(m_targetClients.Values);
            m_targetFileStores.Clear();
            m_dfsRootTargets.Clear();
            m_targetClients.Clear();
        }

        foreach (ISMBFileStore fileStore in targetFileStores)
        {
            try
            {
                await fileStore.DisconnectAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
                // The connection to the target has already been lost
            }
        }

        foreach (SMB2Client client in targetClients)
        {
            await client.LogoffAndDisconnectAsync().ConfigureAwait(false);
        }

        try
        {
            return await m_dfsFileStore.DisconnectAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // In a finally because the disconnect above throws when the connection is already
            // gone, which is exactly when the client still needs closing.
            if (m_ownedClient != null)
            {
                await m_ownedClient.LogoffAndDisconnectAsync().ConfigureAwait(false);
                m_ownedClient = null;
            }
        }
    }
    private DfsHandle GetDfsHandle(object handle)
    {
        DfsHandle? dfsHandle = handle as DfsHandle;
        if (dfsHandle == null)
        {
            // A handle that did not originate from this instance (e.g. the FileID used for DFS referral requests) is directed to the DFS root file store
            return new DfsHandle(m_dfsFileStore, handle);
        }
        return dfsHandle;
    }

    public uint MaxReadSize
    {
        get
        {
            uint maxReadSize = m_dfsFileStore.MaxReadSize;
            lock (m_targetFileStores)
            {
                foreach (ISMBFileStore fileStore in m_targetFileStores.Values)
                {
                    maxReadSize = Math.Min(maxReadSize, fileStore.MaxReadSize);
                }
            }
            return maxReadSize;
        }
    }

    public uint MaxWriteSize
    {
        get
        {
            uint maxWriteSize = m_dfsFileStore.MaxWriteSize;
            lock (m_targetFileStores)
            {
                foreach (ISMBFileStore fileStore in m_targetFileStores.Values)
                {
                    maxWriteSize = Math.Min(maxWriteSize, fileStore.MaxWriteSize);
                }
            }
            return maxWriteSize;
        }
    }

    private sealed record ConnectedTarget(ISMBFileStore FileStore, bool IsDfsRoot);

    /// <summary>
    /// Associates a handle with the file store that produced it, so that
    /// subsequent operations are routed to the referral target the handle was opened against.
    /// </summary>
    private class DfsHandle
    {
        public readonly ISMBFileStore FileStore;
        public readonly object Handle;

        public DfsHandle(ISMBFileStore fileStore, object handle)
        {
            FileStore = fileStore;
            Handle = handle;
        }
    }
}
