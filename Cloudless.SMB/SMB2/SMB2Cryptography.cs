/* Copyright (C) 2020-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Security.Cryptography;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.SMB2;

internal class SMB2Cryptography
{
    public static byte[] CalculateSignature(byte[] signingKey, SMB2Dialect dialect, ReadOnlySpan<byte> buffer, int offset, int paddedLength)
    {
        RequireSMB3(dialect);
        ReadOnlySpan<byte> message = buffer.Slice(offset, paddedLength);
        // [MS-SMB2] 3.1.4.1 SMB 3.x signs with AES-128-CMAC
        byte[] hash = AesCmac.CalculateAesCmac(signingKey, message);

        // [MS-SMB2] The first 16 bytes of the hash MUST be copied into the 16-byte signature field of the SMB2 Header.
        return ByteReader.ReadBytes(hash, 0, SMB2Header.SignatureLength);
    }

    /// <summary>
    /// [MS-SMB2] 3.1.5.1 Checks the signature of one message: from its SMB2 header to the next message of the chain,
    /// or to the end. The message is read in place and is not changed.
    /// </summary>
    public static bool VerifySignature(ReadOnlySpan<byte> messageBytes, SMB2Dialect dialect, byte[] signingKey)
    {
        RequireSMB3(dialect);
        if (messageBytes.Length < SMB2Header.Length)
        {
            return false;
        }
        // The signature is computed with the signature field set to zero. The header is a whole number of AES blocks,
        // so a copy of it is read first and the rest of the message in place.
        Span<byte> header = stackalloc byte[SMB2Header.Length];
        messageBytes.Slice(0, SMB2Header.Length).CopyTo(header);
        header.Slice(SMB2Header.SignatureOffset, SMB2Header.SignatureLength).Clear();
        byte[] mac = AesCmac.CalculateAesCmac(signingKey, header, messageBytes.Slice(SMB2Header.Length));
        return CryptographicOperations.FixedTimeEquals(mac.AsSpan(0, SMB2Header.SignatureLength), messageBytes.Slice(SMB2Header.SignatureOffset, SMB2Header.SignatureLength));
    }

    public static byte[] GenerateSigningKey(byte[] sessionKey, SMB2Dialect dialect, byte[]? preauthIntegrityHashValue)
    {
        RequireSMB3(dialect);
        string labelString = (dialect == SMB2Dialect.SMB311) ? "SMBSigningKey" : "SMB2AESCMAC";
        byte[] label = GetNullTerminatedAnsiString(labelString);
        byte[] context = (dialect == SMB2Dialect.SMB311) ? preauthIntegrityHashValue ?? throw new ArgumentNullException(nameof(preauthIntegrityHashValue)) : GetNullTerminatedAnsiString("SmbSign");

        using HMACSHA256 hmac = new HMACSHA256(sessionKey);
        return SP800_1008.DeriveKey(hmac, label, context, 128);
    }

    /// <summary>
    /// SMB 2.0.2 and 2.1 (HMAC-SHA256 signing, no encryption) are not supported.
    /// </summary>
    private static void RequireSMB3(SMB2Dialect dialect)
    {
        if (dialect < SMB2Dialect.SMB300)
        {
            throw new ArgumentException("SMB " + dialect.ToString() + " is not supported, SMB 3.0 is the minimum", nameof(dialect));
        }
    }

    /// <summary>
    /// [MS-SMB2] 3.2.5.3.1 / 3.3.5.5.3 The key of the messages the client sends: the client's EncryptionKey and the
    /// server's DecryptionKey.
    /// </summary>
    public static byte[] GenerateClientToServerCipherKey(byte[] sessionKey, SMB2Dialect dialect, byte[]? preauthIntegrityHashValue)
    {
        return GenerateCipherKey(sessionKey, dialect, preauthIntegrityHashValue, "SMBC2SCipherKey", "ServerIn ");
    }

    /// <summary>
    /// [MS-SMB2] 3.2.5.3.1 / 3.3.5.5.3 The key of the messages the server sends: the server's EncryptionKey and the
    /// client's DecryptionKey.
    /// </summary>
    public static byte[] GenerateServerToClientCipherKey(byte[] sessionKey, SMB2Dialect dialect, byte[]? preauthIntegrityHashValue)
    {
        return GenerateCipherKey(sessionKey, dialect, preauthIntegrityHashValue, "SMBS2CCipherKey", "ServerOut");
    }

    /// <param name="smb311Label">The label for SMB 3.1.1, whose context is the preauth integrity hash</param>
    /// <param name="smb30Context">The context for SMB 3.0 and 3.0.2, whose label is "SMB2AESCCM"</param>
    private static byte[] GenerateCipherKey(byte[] sessionKey, SMB2Dialect dialect, byte[]? preauthIntegrityHashValue, string smb311Label, string smb30Context)
    {
        RequireSMB3(dialect);
        byte[] label = GetNullTerminatedAnsiString((dialect == SMB2Dialect.SMB311) ? smb311Label : "SMB2AESCCM");
        byte[] context = (dialect == SMB2Dialect.SMB311) ? preauthIntegrityHashValue ?? throw new ArgumentNullException(nameof(preauthIntegrityHashValue)) : GetNullTerminatedAnsiString(smb30Context);

        // [MS-SMB2] 3.1.4.2 L is 128 for the AES-128 ciphers
        using HMACSHA256 hmac = new HMACSHA256(sessionKey);
        return SP800_1008.DeriveKey(hmac, label, context, 128);
    }
    /// <summary>
    /// [MS-SMB2] 3.2.5.2 / 3.3.5.4 The length of the preauth integrity hash: SHA-512, the only hash defined
    /// </summary>
    public const int PreauthIntegrityHashLength = 64;

    /// <summary>
    /// [MS-SMB2] 3.2.5.2 / 3.3.5.4 SHA-512 of the hash so far followed by the message.
    /// </summary>
    public static byte[] ComputePreauthIntegrityHash(byte[] previousHashValue, ReadOnlySpan<byte> message)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(previousHashValue);
        hash.AppendData(message);
        return hash.GetHashAndReset();
    }

    private static byte[] GetNullTerminatedAnsiString(string value)
    {
        byte[] result = new byte[value.Length + 1];
        ByteWriter.WriteNullTerminatedAnsiString(result, 0, value);
        return result;
    }
}
