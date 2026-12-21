/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */

namespace Cloudless.SMB;

/// <summary>
/// The status of a file store call, and what it returns.
/// </summary>
/// <remarks>
/// <see cref="Value"/> is set when <see cref="Status"/> is STATUS_SUCCESS, and for the few calls whose documentation
/// says so, for another status too (DeviceIOControlAsync: STATUS_BUFFER_OVERFLOW). Otherwise it is the default, and
/// callers must not use it.
/// A status converts to a result without a value, so a store can write <c>return NTStatus.STATUS_NOT_SUPPORTED;</c>.
/// </remarks>
public readonly struct NTResult<T>
{
    public NTResult(NTStatus status, T? value)
    {
        Status = status;
        Value = value;
    }

    public NTStatus Status { get; }

    public T? Value { get; }

    public bool IsSuccess => Status == NTStatus.STATUS_SUCCESS;

    public static NTResult<T> Success(T value)
    {
        return new NTResult<T>(NTStatus.STATUS_SUCCESS, value);
    }

    /// <exception cref="ArgumentException">The status is STATUS_SUCCESS, which needs a value.</exception>
    public static implicit operator NTResult<T>(NTStatus status)
    {
        if (status == NTStatus.STATUS_SUCCESS)
        {
            throw new ArgumentException("A successful result needs a value: use NTResult.Success", nameof(status));
        }
        return new NTResult<T>(status, default);
    }

    public override string ToString()
    {
        return Status.ToString();
    }
}

/// <summary>
/// The handle CreateFileAsync opened, and what it did to the file.
/// </summary>
public readonly record struct CreatedFile(object Handle, FileStatus FileStatus);
