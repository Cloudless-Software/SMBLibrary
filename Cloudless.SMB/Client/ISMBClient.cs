/* Copyright (C) 2017-2025 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net;

namespace Cloudless.SMB.Client;

/// <remarks>
/// Every call that talks to the server is asynchronous. When its token is cancelled, it throws
/// OperationCanceledException, and a request already sent is cancelled on the server too (SMB2 CANCEL).
/// </remarks>
public interface ISMBClient
{
    Task<bool> ConnectAsync(string serverName, SMBTransportType transport, CancellationToken cancellationToken);

    Task<bool> ConnectAsync(IPAddress serverAddress, SMBTransportType transport, CancellationToken cancellationToken);

    void Disconnect();

    Task<NTStatus> LoginAsync(string domainName, string userName, string password, CancellationToken cancellationToken);

    Task<NTStatus> LoginAsync(string domainName, string userName, string password, AuthenticationMethod authenticationMethod, CancellationToken cancellationToken);

    Task<NTStatus> LogoffAsync(CancellationToken cancellationToken);

    Task<NTResult<List<string>>> ListSharesAsync(CancellationToken cancellationToken);

    Task<NTResult<ISMBFileStore>> TreeConnectAsync(string shareName, CancellationToken cancellationToken);

    Task<NTStatus> EchoAsync(CancellationToken cancellationToken);

    uint MaxReadSize
    {
        get;
    }

    uint MaxWriteSize
    {
        get;
    }

    bool IsConnected
    {
        get;
    }
}
