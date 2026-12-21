/* Copyright (C) 2014-2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.RPC;
using Cloudless.SMB.Services;

namespace Cloudless.SMB.Client;

public class NamedPipeHelper
{
    /// <summary>
    /// Opens the pipe and binds it to the RPC interface.
    /// </summary>
    /// <returns>The open pipe, which the caller must close, and the largest fragment the server accepts. When the bind
    /// fails, the pipe is closed.</returns>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public static async Task<NTResult<BoundPipe>> BindPipeAsync(INTFileStore namedPipeShare, string pipeName, Guid interfaceGuid, uint interfaceVersion, CancellationToken cancellationToken)
    {
        NTResult<CreatedFile> pipe = await namedPipeShare.CreateFileAsync(pipeName, (AccessMask)(FileAccessMask.FILE_READ_DATA | FileAccessMask.FILE_WRITE_DATA), 0, ShareAccess.Read | ShareAccess.Write, CreateDisposition.FILE_OPEN, 0, null, cancellationToken).ConfigureAwait(false);
        if (!pipe.IsSuccess)
        {
            return pipe.Status;
        }
        object pipeHandle = pipe.Value.Handle;
        bool isBound = false;
        try
        {
            NTResult<int> bind = await BindAsync(namedPipeShare, pipeHandle, interfaceGuid, interfaceVersion, cancellationToken).ConfigureAwait(false);
            if (!bind.IsSuccess)
            {
                return bind.Status;
            }
            isBound = true;
            return NTResult<BoundPipe>.Success(new BoundPipe(pipeHandle, bind.Value));
        }
        finally
        {
            if (!isBound)
            {
                // Before, a pipe that failed to bind was left open
                await namedPipeShare.CloseFileAsync(pipeHandle, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private static async Task<NTResult<int>> BindAsync(INTFileStore namedPipeShare, object pipeHandle, Guid interfaceGuid, uint interfaceVersion, CancellationToken cancellationToken)
    {
        BindPDU bindPDU = new BindPDU();
        bindPDU.Flags = PacketFlags.FirstFragment | PacketFlags.LastFragment;
        bindPDU.DataRepresentation.CharacterFormat = CharacterFormat.ASCII;
        bindPDU.DataRepresentation.ByteOrder = ByteOrder.LittleEndian;
        bindPDU.DataRepresentation.FloatingPointRepresentation = FloatingPointRepresentation.IEEE;
        bindPDU.MaxTransmitFragmentSize = 5680;
        bindPDU.MaxReceiveFragmentSize = 5680;

        ContextElement serviceContext = new ContextElement();
        serviceContext.AbstractSyntax = new SyntaxID(interfaceGuid, interfaceVersion);
        serviceContext.TransferSyntaxList.Add(new SyntaxID(RemoteServiceHelper.NDRTransferSyntaxIdentifier, RemoteServiceHelper.NDRTransferSyntaxVersion));

        bindPDU.ContextList.Add(serviceContext);

        byte[] input = bindPDU.GetBytes();
        NTResult<byte[]> output = await namedPipeShare.DeviceIOControlAsync(pipeHandle, (uint)IoControlCode.FSCTL_PIPE_TRANSCEIVE, input, 4096, cancellationToken).ConfigureAwait(false);
        if (!output.IsSuccess)
        {
            return output.Status;
        }
        BindAckPDU? bindAckPDU = RPCPDU.GetPDU(output.Value!, 0) as BindAckPDU;
        if (bindAckPDU == null)
        {
            return NTStatus.STATUS_NOT_SUPPORTED;
        }

        return NTResult<int>.Success(bindAckPDU.MaxTransmitFragmentSize);
    }
}

/// <summary>
/// A named pipe bound to an RPC interface.
/// </summary>
/// <param name="MaxTransmitFragmentSize">The largest fragment the server accepts.</param>
public readonly record struct BoundPipe(object Handle, int MaxTransmitFragmentSize);
