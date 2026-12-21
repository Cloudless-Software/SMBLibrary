/* Copyright (C) 2014-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.RPC;
using Cloudless.SMB.Services;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Client;

public class ServerServiceHelper
{
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public static Task<NTResult<List<string>>> ListSharesAsync(INTFileStore namedPipeShare, ShareType? shareType, CancellationToken cancellationToken)
    {
        return ListSharesAsync(namedPipeShare, "*", shareType, cancellationToken);
    }

    /// <param name="serverName">
    /// When a Windows Server host is using Failover Cluster and Cluster Shared Volumes, each of those CSV file shares is associated
    /// with a specific host name associated with the cluster and is not accessible using the node IP address or node host name.
    /// </param>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public static async Task<NTResult<List<string>>> ListSharesAsync(INTFileStore namedPipeShare, string serverName, ShareType? shareType, CancellationToken cancellationToken)
    {
        NTResult<BoundPipe> pipe = await NamedPipeHelper.BindPipeAsync(namedPipeShare, ServerService.ServicePipeName, ServerService.ServiceInterfaceGuid, ServerService.ServiceVersion, cancellationToken).ConfigureAwait(false);
        if (!pipe.IsSuccess)
        {
            return pipe.Status;
        }

        try
        {
            return await ListSharesAsync(namedPipeShare, pipe.Value, serverName, shareType, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // Before, the pipe was left open when the listing failed
            await namedPipeShare.CloseFileAsync(pipe.Value.Handle, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static async Task<NTResult<List<string>>> ListSharesAsync(INTFileStore namedPipeShare, BoundPipe pipe, string serverName, ShareType? shareType, CancellationToken cancellationToken)
    {
        NetrShareEnumRequest shareEnumRequest = new NetrShareEnumRequest();
        shareEnumRequest.InfoStruct = new ShareEnum();
        shareEnumRequest.InfoStruct.Level = 1;
        shareEnumRequest.InfoStruct.Info = new ShareInfo1Container();
        shareEnumRequest.PreferedMaximumLength = UInt32.MaxValue;
        shareEnumRequest.ServerName = @"\\" + serverName;
        RequestPDU requestPDU = new RequestPDU();
        requestPDU.Flags = PacketFlags.FirstFragment | PacketFlags.LastFragment;
        requestPDU.DataRepresentation.CharacterFormat = CharacterFormat.ASCII;
        requestPDU.DataRepresentation.ByteOrder = ByteOrder.LittleEndian;
        requestPDU.DataRepresentation.FloatingPointRepresentation = FloatingPointRepresentation.IEEE;
        requestPDU.OpNum = (ushort)ServerServiceOpName.NetrShareEnum;
        requestPDU.Data = shareEnumRequest.GetBytes();
        requestPDU.AllocationHint = (uint)requestPDU.Data.Length;
        byte[] input = requestPDU.GetBytes();
        int maxOutputLength = pipe.MaxTransmitFragmentSize;
        NTResult<byte[]> output = await namedPipeShare.DeviceIOControlAsync(pipe.Handle, (uint)IoControlCode.FSCTL_PIPE_TRANSCEIVE, input, maxOutputLength, cancellationToken).ConfigureAwait(false);
        // [MS-SMB2] 3.3.4.4 clarifies that STATUS_BUFFER_OVERFLOW response to a FSCTL_PIPE_TRANSCEIVE request does not indicate an error
        if (output.Status != NTStatus.STATUS_SUCCESS && output.Status != NTStatus.STATUS_BUFFER_OVERFLOW)
        {
            return output.Status;
        }
        ResponsePDU? responsePDU = RPCPDU.GetPDU(output.Value!, 0) as ResponsePDU;
        if (responsePDU == null)
        {
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        byte[] responseData = responsePDU.Data;
        while ((responsePDU.Flags & PacketFlags.LastFragment) == 0)
        {
            byte[] buffer = new byte[maxOutputLength];
            NTResult<int> read = await namedPipeShare.ReadFileAsync(pipe.Handle, 0, buffer, cancellationToken).ConfigureAwait(false);
            if (!read.IsSuccess)
            {
                return read.Status;
            }
            responsePDU = RPCPDU.GetPDU(buffer.AsSpan(0, read.Value).ToArray(), 0) as ResponsePDU;
            if (responsePDU == null)
            {
                return NTStatus.STATUS_NOT_SUPPORTED;
            }
            responseData = ByteUtils.Concatenate(responseData, responsePDU.Data);
        }
        NetrShareEnumResponse shareEnumResponse = new NetrShareEnumResponse(responseData);
        ShareInfo1Container? shareInfo1 = shareEnumResponse.InfoStruct.Info as ShareInfo1Container;
        if (shareInfo1 == null || shareInfo1.Entries == null)
        {
            if (shareEnumResponse.Result == Win32Error.ERROR_ACCESS_DENIED)
            {
                return NTStatus.STATUS_ACCESS_DENIED;
            }
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        List<string> result = new List<string>();
        foreach (ShareInfo1Entry entry in shareInfo1.Entries)
        {
            if (entry.NetName == null)
            {
                // Before, a share without a name threw. It is a malformed reply like the cases above.
                return NTStatus.STATUS_NOT_SUPPORTED;
            }

            if (!shareType.HasValue || shareType.Value == entry.ShareType.ShareType)
            {
                result.Add(entry.NetName.Value);
            }
        }
        return NTResult<List<string>>.Success(result);
    }
}