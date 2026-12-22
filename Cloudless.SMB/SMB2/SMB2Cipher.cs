/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Cloudless.SMB.SMB2;

/// <summary>
/// [MS-SMB2] 3.1.4.3 Encrypts or decrypts the messages one side of a session sends, with one key: AES-128-GCM or
/// AES-128-CCM, through the operating system's AES (.NET <see cref="System.Security.Cryptography.AesGcm"/> and
/// <see cref="System.Security.Cryptography.AesCcm"/>). Safe to use from several threads at once.
/// </summary>
internal sealed class SMB2Cipher
{
    public const int KeyLength = 16;
    private const int TagLength = 16;
    private const int CcmNonceLength = 11;
    private const int GcmNonceLength = 12;
    // The associated data is the transform header from its Nonce field to its end
    private const int AssociatedDataOffset = 20;
    private const int OriginalMessageSizeOffset = 36;
    private const int FlagsOffset = 42;
    private const int SessionIdOffset = 44;
    private const ushort EncryptedFlag = 0x0001;

    private readonly byte[] m_key;
    // [MS-SMB2] 2.2.41 A nonce MUST NOT be used twice with a key. Each is a random prefix, fixed for the key,
    // followed by a counter, so no two messages sent with the key get the same nonce.
    private readonly byte[] m_noncePrefix;
    private long m_nonceCounter;

    public SMB2Cipher(CipherAlgorithm algorithm, byte[] key)
    {
        if (!IsSupported(algorithm))
        {
            throw new PlatformNotSupportedException("The cipher " + algorithm.ToString() + " is not supported on this platform");
        }
        if (key.Length != KeyLength)
        {
            throw new ArgumentException("The key must be 16 bytes", nameof(key));
        }
        Algorithm = algorithm;
        m_key = key;
        m_noncePrefix = RandomNumberGenerator.GetBytes(NonceLength - sizeof(long));
    }

    public CipherAlgorithm Algorithm { get; }

    private int NonceLength => (Algorithm == CipherAlgorithm.Aes128Gcm) ? GcmNonceLength : CcmNonceLength;

    /// <summary>
    /// True when the cipher can be used here: AES-128-GCM and AES-128-CCM, when the operating system has them
    /// (Windows, Linux and Android have both; iOS and macOS have no AES-CCM).
    /// </summary>
    public static bool IsSupported(CipherAlgorithm algorithm)
    {
        switch (algorithm)
        {
            case CipherAlgorithm.Aes128Gcm:
                return System.Security.Cryptography.AesGcm.IsSupported;
            case CipherAlgorithm.Aes128Ccm:
                return System.Security.Cryptography.AesCcm.IsSupported;
            default:
                return false;
        }
    }

    /// <summary>
    /// The length of the encrypted message: the transform header followed by the encrypted message.
    /// </summary>
    public static int GetEncryptedLength(int messageLength)
    {
        return SMB2TransformHeader.Length + messageLength;
    }

    /// <summary>
    /// Writes the transform header and the encrypted message into destination, which is
    /// <see cref="GetEncryptedLength"/> bytes long.
    /// </summary>
    public void Encrypt(ReadOnlySpan<byte> message, ulong sessionID, Span<byte> destination)
    {
        Span<byte> nonce = stackalloc byte[NonceLength];
        m_noncePrefix.CopyTo(nonce);
        BinaryPrimitives.WriteInt64LittleEndian(nonce.Slice(m_noncePrefix.Length), Interlocked.Increment(ref m_nonceCounter));
        Encrypt(nonce, message, sessionID, destination);
    }

    /// <summary>
    /// Encrypts with the given nonce. Used by tests, to check the cipher against published examples.
    /// </summary>
    internal void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> message, ulong sessionID, Span<byte> destination)
    {
        if (destination.Length != GetEncryptedLength(message.Length))
        {
            throw new ArgumentException("The destination is not the length of the encrypted message", nameof(destination));
        }
        Span<byte> header = destination.Slice(0, SMB2TransformHeader.Length);
        header.Clear();
        SMB2TransformHeader.ProtocolSignature.CopyTo(header);
        nonce.CopyTo(header.Slice(AssociatedDataOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(OriginalMessageSizeOffset), (uint)message.Length);
        // Flags (3.1.1), or EncryptionAlgorithm (3.0): both are 0x0001
        BinaryPrimitives.WriteUInt16LittleEndian(header.Slice(FlagsOffset), EncryptedFlag);
        BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(SessionIdOffset), sessionID);

        ReadOnlySpan<byte> associatedData = header.Slice(AssociatedDataOffset);
        Span<byte> tag = header.Slice(4, TagLength);
        Span<byte> cipherText = destination.Slice(SMB2TransformHeader.Length);
        if (Algorithm == CipherAlgorithm.Aes128Gcm)
        {
            using System.Security.Cryptography.AesGcm aes = new System.Security.Cryptography.AesGcm(m_key, TagLength);
            aes.Encrypt(nonce, message, cipherText, tag, associatedData);
        }
        else
        {
            using System.Security.Cryptography.AesCcm aes = new System.Security.Cryptography.AesCcm(m_key);
            aes.Encrypt(nonce, message, cipherText, tag, associatedData);
        }
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.2.1.1 / 3.2.5.1.1.1 Reads the transform header of an encrypted message.
    /// </summary>
    /// <returns>false if the message is too short, is not marked as encrypted, or its OriginalMessageSize is not the
    /// length of the encrypted message that follows the header</returns>
    public static bool TryReadTransformHeader(ReadOnlySpan<byte> encryptedMessage, out ulong sessionID, out int originalMessageSize)
    {
        sessionID = 0;
        originalMessageSize = 0;
        if (encryptedMessage.Length < SMB2TransformHeader.Length ||
            !encryptedMessage.StartsWith(SMB2TransformHeader.ProtocolSignature) ||
            BinaryPrimitives.ReadUInt16LittleEndian(encryptedMessage.Slice(FlagsOffset)) != EncryptedFlag)
        {
            return false;
        }
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(encryptedMessage.Slice(OriginalMessageSizeOffset));
        if (size != encryptedMessage.Length - SMB2TransformHeader.Length)
        {
            return false;
        }
        sessionID = BinaryPrimitives.ReadUInt64LittleEndian(encryptedMessage.Slice(SessionIdOffset));
        originalMessageSize = (int)size;
        return true;
    }

    /// <summary>
    /// The SessionId of the transform header of a message that <see cref="TryReadTransformHeader"/> accepted
    /// </summary>
    public static ulong ReadTransformSessionID(ReadOnlySpan<byte> encryptedMessage)
    {
        return BinaryPrimitives.ReadUInt64LittleEndian(encryptedMessage.Slice(SessionIdOffset));
    }

    /// <summary>
    /// Decrypts a message that <see cref="TryReadTransformHeader"/> accepted, into destination, which is
    /// OriginalMessageSize bytes long.
    /// </summary>
    /// <returns>false if the message was not encrypted with this key, or was changed on the way</returns>
    public bool TryDecrypt(ReadOnlySpan<byte> encryptedMessage, Span<byte> destination)
    {
        ReadOnlySpan<byte> header = encryptedMessage.Slice(0, SMB2TransformHeader.Length);
        ReadOnlySpan<byte> nonce = header.Slice(AssociatedDataOffset, NonceLength);
        ReadOnlySpan<byte> associatedData = header.Slice(AssociatedDataOffset);
        ReadOnlySpan<byte> tag = header.Slice(4, TagLength);
        ReadOnlySpan<byte> cipherText = encryptedMessage.Slice(SMB2TransformHeader.Length);
        if (destination.Length != cipherText.Length)
        {
            throw new ArgumentException("The destination is not the length of the original message", nameof(destination));
        }
        try
        {
            if (Algorithm == CipherAlgorithm.Aes128Gcm)
            {
                using System.Security.Cryptography.AesGcm aes = new System.Security.Cryptography.AesGcm(m_key, TagLength);
                aes.Decrypt(nonce, cipherText, tag, destination, associatedData);
            }
            else
            {
                using System.Security.Cryptography.AesCcm aes = new System.Security.Cryptography.AesCcm(m_key);
                aes.Decrypt(nonce, cipherText, tag, destination, associatedData);
            }
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            destination.Clear();
            return false;
        }
    }
}
