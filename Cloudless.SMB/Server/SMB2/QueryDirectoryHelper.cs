/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.Authentication;
using Cloudless.SMB.SMB2;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server.SMB2;

internal class QueryDirectoryHelper
{
    internal static async ValueTask<SMB2Command> GetQueryDirectoryResponseAsync(QueryDirectoryRequest request, ISMBShare share, SMB2ConnectionState state, SMB2Session session, CancellationToken cancellationToken)
    {
        OpenFileObject? openFile = session.GetOpenFileObject(request.FileId);
        if (openFile == null)
        {
            state.LogToServer(Severity.Verbose, "Query Directory failed. Invalid FileId. (SessionID: {0}, TreeID: {1}, FileId: {2})", request.Header.SessionID, request.Header.TreeID, request.FileId.Volatile);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
        }

        if (!((FileSystemShare)share).HasReadAccess(session.SecurityContext, openFile.Path))
        {
            state.LogToServer(Severity.Verbose, "Query Directory on '{0}{1}' failed. User '{2}' was denied access.", share.Name, openFile.Path, session.UserName);
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_ACCESS_DENIED);
        }

        FileID fileID = request.FileId;
        OpenSearch? openSearch = session.GetOpenSearch(fileID);
        bool isNewSearch = (openSearch == null || request.Reopen || request.Restart);
        if (isNewSearch)
        {
            // [MS-SMB2] 3.3.5.18: SMB2_RESTART_SCANS and SMB2_REOPEN restart the scan with the search pattern specified
            // A listing in progress on the handle ends before another starts reading through it
            await session.RemoveOpenSearchAsync(fileID).ConfigureAwait(false);
            NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> searchResult = await share.FileStore.QueryDirectoryAsync(openFile.Handle, request.FileName, request.FileInformationClass, cancellationToken).ConfigureAwait(false);
            if (!searchResult.IsSuccess)
            {
                state.LogToServer(Severity.Verbose, "Query Directory on '{0}{1}', Searched for '{2}', NTStatus: {3}", share.Name, openFile.Path, request.FileName, searchResult.Status.ToString());
                return new ErrorResponse(request.CommandName, searchResult.Status);
            }
            state.LogToServer(Severity.Information, "Query Directory on '{0}{1}', Searched for '{2}'", share.Name, openFile.Path, request.FileName);
            openSearch = new OpenSearch(searchResult.Value!, request.FileInformationClass);
            await session.AddOpenSearchAsync(fileID, openSearch).ConfigureAwait(false);
        }
        else if (request.FileInformationClass != openSearch!.FileInformationClass)
        {
            // We do not support changing FileInformationClass during a search (unless SMB2_REOPEN is set).
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_INVALID_PARAMETER);
        }

        List<QueryDirectoryFileInformation> page = new List<QueryDirectoryFileInformation>();
        int pageLength = 0;
        try
        {
            QueryDirectoryFileInformation? fileInformation = await openSearch!.PeekAsync(cancellationToken).ConfigureAwait(false);
            if (fileInformation == null)
            {
                if (isNewSearch)
                {
                    // [MS-SMB2] If there are no entries to return [..] the server MUST fail the request with STATUS_NO_SUCH_FILE.
                    await session.RemoveOpenSearchAsync(fileID).ConfigureAwait(false);
                    return new ErrorResponse(request.CommandName, NTStatus.STATUS_NO_SUCH_FILE);
                }
                return new ErrorResponse(request.CommandName, NTStatus.STATUS_NO_MORE_FILES);
            }

            while (fileInformation != null)
            {
                if (fileInformation.FileInformationClass != request.FileInformationClass)
                {
                    throw new InvalidOperationException("The file store returned " + fileInformation.FileInformationClass.ToString() + " entries when " + request.FileInformationClass.ToString() + " was asked for");
                }

                int entryLength = fileInformation.Length;
                if (pageLength + entryLength > request.OutputBufferLength)
                {
                    break;
                }
                page.Add(fileInformation);
                int paddedLength = (int)Math.Ceiling((double)entryLength / 8) * 8;
                pageLength += paddedLength;
                openSearch.Advance();

                if (request.ReturnSingleEntry)
                {
                    break;
                }
                fileInformation = await openSearch.PeekAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (NTStatusException ex)
        {
            await session.RemoveOpenSearchAsync(fileID).ConfigureAwait(false);
            state.LogToServer(Severity.Verbose, "Query Directory on '{0}{1}' failed while reading entries. NTStatus: {2}", share.Name, openFile.Path, ex.Status.ToString());
            return new ErrorResponse(request.CommandName, ex.Status);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // A read cancelled part way leaves the listing where it cannot go on
            await session.RemoveOpenSearchAsync(fileID).ConfigureAwait(false);
            throw;
        }
        catch (Exception ex) when ((ex is OperationCanceledException || ex is ObjectDisposedException) && openSearch!.IsEnded)
        {
            // A logoff or a tree disconnect closed the file, which ended its listing, while this request read it
            return new ErrorResponse(request.CommandName, NTStatus.STATUS_FILE_CLOSED);
        }
        QueryDirectoryResponse response = new QueryDirectoryResponse();
        response.SetFileInformationList(page);
        return response;
    }
}