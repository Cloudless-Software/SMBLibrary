/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */

namespace Cloudless.SMB.Client;

public interface ISMBFileStore : INTFileStore
{
    /// <summary>
    /// Disconnects from the share (TREE_DISCONNECT).
    /// </summary>
    ValueTask<NTStatus> DisconnectAsync(CancellationToken cancellationToken);

    uint MaxReadSize
    {
        get;
    }

    uint MaxWriteSize
    {
        get;
    }
}
