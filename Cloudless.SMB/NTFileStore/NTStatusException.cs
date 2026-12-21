/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */namespace Cloudless.SMB;

/// <summary>
/// A directory listing failed while its entries were being read, after QueryDirectory had succeeded.
/// </summary>
public class NTStatusException : Exception
{
    public NTStatusException(NTStatus status, string message) : base(message + " (" + status.ToString() + ")")
    {
        Status = status;
    }

    public NTStatus Status { get; }
}