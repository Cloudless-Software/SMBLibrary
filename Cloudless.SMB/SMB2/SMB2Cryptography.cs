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
    private const int AesCcmNonceLength = 11;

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

        HMACSHA256 hmac = new HMACSHA256(sessionKey);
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

    public static byte[] GenerateClientEncryptionKey(byte[] sessionKey, SMB2Dialect dialect, byte[]? preauthIntegrityHashValue)
    {
        string labelString = (dialect == SMB2Dialect.SMB311) ? "SMBC2SCipherKey" : "SMB2AESCCM";
        byte[] label = GetNullTerminatedAnsiString(labelString);
        byte[] context = (dialect == SMB2Dialect.SMB311) ? preauthIntegrityHashValue ?? throw new ArgumentNullException(nameof(preauthIntegrityHashValue)) : GetNullTerminatedAnsiString("ServerIn ");

        HMACSHA256 hmac = new HMACSHA256(sessionKey);
        return SP800_1008.DeriveKey(hmac, label, context, 128);
    }

    public static byte[] GenerateClientDecryptionKey(byte[] sessionKey, SMB2Dialect dialect, byte[]? preauthIntegrityHashValue)
    {
        string labelString = (dialect == SMB2Dialect.SMB311) ? "SMBS2CCipherKey" : "SMB2AESCCM";
        byte[] label = GetNullTerminatedAnsiString(labelString);
        byte[] context = (dialect == SMB2Dialect.SMB311) ? preauthIntegrityHashValue ?? throw new ArgumentNullException(nameof(preauthIntegrityHashValue)) : GetNullTerminatedAnsiString("ServerOut");

        HMACSHA256 hmac = new HMACSHA256(sessionKey);
        return SP800_1008.DeriveKey(hmac, label, context, 128);
    }

    /// <summary>
    /// Encyrpt message and prefix with SMB2 TransformHeader
    /// </summary>
    public static byte[] TransformMessage(byte[] key, byte[] message, ulong sessionID)
    {
        byte[] nonce = GenerateAesCcmNonce();
        byte[] signature;
        byte[] encryptedMessage = EncryptMessage(key, nonce, message, sessionID, out signature);
        SMB2TransformHeader transformHeader = CreateTransformHeader(nonce, message.Length, sessionID);
        transformHeader.Signature = signature;

        byte[] buffer = new byte[SMB2TransformHeader.Length + message.Length];
        transformHeader.WriteBytes(buffer, 0);
        ByteWriter.WriteBytes(buffer, SMB2TransformHeader.Length, encryptedMessage);
        return buffer;
    }
    
    public static byte[] EncryptMessage(byte[] key, byte[] nonce, byte[] message, ulong sessionID, out byte[] signature)
    {
        SMB2TransformHeader transformHeader = CreateTransformHeader(nonce, message.Length, sessionID);
        byte[] associatedata = transformHeader.GetAssociatedData();
        return Utilities.AesCcm.Encrypt(key, nonce, message, associatedata, SMB2TransformHeader.SignatureLength, out signature);
    }

    public static byte[] DecryptMessage(byte[] key, SMB2TransformHeader transformHeader, byte[] encryptedMessage)
    {
        byte[] associatedData = transformHeader.GetAssociatedData();
        byte[] aesCcmNonce = ByteReader.ReadBytes(transformHeader.Nonce, 0, AesCcmNonceLength);
        return Utilities.AesCcm.DecryptAndAuthenticate(key, aesCcmNonce, encryptedMessage, associatedData, transformHeader.Signature);
    }

    public static byte[] ComputeHash(HashAlgorithm hashAlgorithm, byte[] buffer)
    {
        if (hashAlgorithm == HashAlgorithm.SHA512)
        {
            return SHA512.Create().ComputeHash(buffer);
        }
        else
        {
            throw new NotSupportedException($"Hash algorithm {hashAlgorithm} is not supported");
        }
    }

    private static SMB2TransformHeader CreateTransformHeader(byte[] nonce, int originalMessageLength, ulong sessionID)
    {
        byte[] nonceWithPadding = new byte[SMB2TransformHeader.NonceLength];
        Array.Copy(nonce, nonceWithPadding, nonce.Length);

        SMB2TransformHeader transformHeader = new SMB2TransformHeader();
        transformHeader.Nonce = nonceWithPadding;
        transformHeader.OriginalMessageSize = (uint)originalMessageLength;
        transformHeader.Flags = SMB2TransformHeaderFlags.Encrypted;
        transformHeader.SessionId = sessionID;

        return transformHeader;
    }

    private static byte[] GenerateAesCcmNonce()
    {
        byte[] aesCcmNonce = new byte[AesCcmNonceLength];
        new Random().NextBytes(aesCcmNonce);
        return aesCcmNonce;
    }

    private static byte[] GetNullTerminatedAnsiString(string value)
    {
        byte[] result = new byte[value.Length + 1];
        ByteWriter.WriteNullTerminatedAnsiString(result, 0, value);
        return result;
    }
}
