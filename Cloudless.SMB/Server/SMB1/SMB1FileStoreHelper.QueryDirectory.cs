/* Copyright (C) 2014-2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Text;
using Cloudless.SMB.SMB1;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Server.SMB1;

internal partial class SMB1FileStoreHelper
{
    // Filename pattern examples:
    // '\Directory' - Get the directory entry
    // '\Directory\*' - List the directory files
    // '\Directory\s*' - List the directory files starting with s (cmd.exe will use this syntax when entering 's' and hitting tab for autocomplete)
    // '\Directory\<.inf' (Update driver will use this syntax)
    // '\Directory\exefile"*' (cmd.exe will use this syntax when entering an exe without its extension, explorer will use this opening a directory from the run menu)
    /// <param name="fileNamePattern">The filename pattern to search for. This field MAY contain wildcard characters</param>
    /// <param name="search">Reads the matching entries as they are sent. It keeps the directory open until it is disposed.</param>
    /// <exception cref="System.UnauthorizedAccessException"></exception>
    internal static NTStatus StartSearch(out OpenSearch? search, INTFileStore fileStore, string fileNamePattern, FileInformationClass fileInformation, SecurityContext securityContext)
    {
        int separatorIndex = fileNamePattern.LastIndexOf('\\');
        if (separatorIndex >= 0)
        {
            string path = fileNamePattern.Substring(0, separatorIndex + 1);
            string fileName = fileNamePattern.Substring(separatorIndex + 1);
            object? handle;
            FileStatus fileStatus;
            DirectoryAccessMask accessMask = DirectoryAccessMask.FILE_LIST_DIRECTORY | DirectoryAccessMask.FILE_TRAVERSE | DirectoryAccessMask.SYNCHRONIZE;
            CreateOptions createOptions = CreateOptions.FILE_DIRECTORY_FILE | CreateOptions.FILE_SYNCHRONOUS_IO_NONALERT;
            NTStatus status = fileStore.CreateFile(out handle, out fileStatus, path, (AccessMask)accessMask, 0, ShareAccess.Read | ShareAccess.Write, CreateDisposition.FILE_OPEN, createOptions, securityContext);
            if (status != NTStatus.STATUS_SUCCESS)
            {
                search = null;
                return status;
            }
            status = fileStore.QueryDirectory(out IEnumerable<QueryDirectoryFileInformation>? entries, handle!, fileName, fileInformation);
            if (status != NTStatus.STATUS_SUCCESS)
            {
                fileStore.CloseFile(handle!);
                search = null;
                return status;
            }
            search = new OpenSearch(entries!, fileInformation, () => fileStore.CloseFile(handle!));
            return status;
        }
        else
        {
            search = null;
            return NTStatus.STATUS_INVALID_PARAMETER;
        }
    }
}
