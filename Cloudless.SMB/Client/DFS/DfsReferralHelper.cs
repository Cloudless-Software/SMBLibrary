/* Copyright (C) 2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.DFS;
using Cloudless.SMB.SMB2;

namespace Cloudless.SMB.Client.DFS;

public class DfsReferralHelper
{
    // MS-SMB2 §2.2.31: sentinel FileId for DFS referral requests
    public static readonly FileID DfsReferralFileId = new FileID()
    {
        Persistent = 0xFFFFFFFFFFFFFFFF,
        Volatile = 0xFFFFFFFFFFFFFFFF
    };

    public static readonly int MaxOutputBufferSize = 8192;

    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public static async Task<NTResult<ResponseGetDfsReferral>> GetDfsReferralAsync(ISMBFileStore fileStore, string dfsPath, CancellationToken cancellationToken)
    {
        // MS-DFSC §2.2.2: request V4 referrals (highest version)
        RequestGetDfsReferral request = new RequestGetDfsReferral();
        request.MaxReferralLevel = 4;
        request.RequestFileName = dfsPath;
        byte[] inputBytes = request.GetBytes();

        NTResult<byte[]> output = await fileStore.DeviceIOControlAsync(DfsReferralFileId, (uint)IoControlCode.FSCTL_DFS_GET_REFERRALS, inputBytes, MaxOutputBufferSize, cancellationToken).ConfigureAwait(false);
        if (!output.IsSuccess)
        {
            // Including STATUS_BUFFER_OVERFLOW: a referral cut short cannot be read
            return output.Status;
        }
        return NTResult<ResponseGetDfsReferral>.Success(new ResponseGetDfsReferral(output.Value!));
    }
}
