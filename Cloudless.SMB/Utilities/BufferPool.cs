/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Buffers;

namespace Cloudless.SMB.Utilities;

/// <summary>
/// The pool for message data buffers.
/// </summary>
/// <remarks>
/// ArrayPool&lt;byte&gt;.Shared keeps returned arrays per thread first. The server processes each tree's requests on a
/// thread that ends when the tree has no more requests, so arrays returned there were lost and a new one was allocated
/// for almost every request. This pool keeps returned arrays in one place for every thread.
/// </remarks>
internal static class BufferPool
{
    /// <summary>The largest message data: 1 MB reads and writes, rounded up by the pool to 2 MB.</summary>
    private const int MaxArrayLength = 2 * 1024 * 1024;
    private const int MaxArraysPerBucket = 32;

    public static readonly ArrayPool<byte> Shared = ArrayPool<byte>.Create(MaxArrayLength, MaxArraysPerBucket);
}
