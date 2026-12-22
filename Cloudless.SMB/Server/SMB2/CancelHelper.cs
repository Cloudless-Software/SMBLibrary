/* Copyright (C) 2017-2019 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server.SMB2;

internal class CancelHelper
{
    /// <summary>
    /// [MS-SMB2] 3.3.5.16 Cancels the request the CANCEL names. The CANCEL itself is never answered: the cancelled
    /// request is, with STATUS_CANCELLED, once its file store call has stopped.
    /// </summary>
    internal static void CancelRequest(CancelRequest request, SMB2ConnectionState state)
    {
        if (request.Header.IsAsync)
        {
            // [MS-SMB2] The SMB2 CANCEL Request MUST use an ASYNC header for canceling requests that have received an interim response.
            SMB2AsyncContext? context = state.GetAsyncContext(request.Header.AsyncID);
            if (context == null || context.SessionID != request.Header.SessionID)
            {
                // [MS-SMB2] If a request is not found [..] no response is sent.
                state.LogToServer(Severity.Verbose, "Cancel: No request with AsyncID {0}.", request.Header.AsyncID);
                return;
            }
            state.LogToServer(Severity.Information, "Cancel: Cancelling AsyncID {0}.", context.AsyncID);
            context.Cancel();
        }
        else
        {
            // The client has not had the interim response: the request is waiting in its lane or being processed, or
            // has gone async since. Before, a CANCEL that came after the request went async was lost, and the request
            // went on.
            bool queued = state.CancelQueuedRequest(request.Header.MessageID, request.Header.SessionID);
            bool isAsync = state.CancelAsyncRequest(request.Header.MessageID, request.Header.SessionID);
            if (queued || isAsync)
            {
                state.LogToServer(Severity.Information, "Cancel: Cancelling MessageID {0}.", request.Header.MessageID);
            }
            else
            {
                state.LogToServer(Severity.Verbose, "Cancel: No request with MessageID {0}.", request.Header.MessageID);
            }
        }
    }
}