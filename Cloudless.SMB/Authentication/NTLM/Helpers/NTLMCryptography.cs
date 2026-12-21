/* Copyright (C) 2014-2024 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System;
using System.Security.Cryptography;
using System.Text;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.Authentication.NTLM
{
    public class NTLMCryptography
    {

        public static byte[] ComputeLMv2Response(byte[] serverChallenge, byte[] clientChallenge, string password, string user, string domain)
        {
            byte[] key = LMOWFv2(password, user, domain);
            byte[] bytes = ByteUtils.Concatenate(serverChallenge, clientChallenge);
            HMACMD5 hmac = new HMACMD5(key);
            byte[] hash = hmac.ComputeHash(bytes, 0, bytes.Length);

            return ByteUtils.Concatenate(hash, clientChallenge);
        }

        /// <summary>
        /// [MS-NLMP] https://msdn.microsoft.com/en-us/library/cc236700.aspx
        /// </summary>
        /// <param name="clientChallengeStructurePadded">ClientChallengeStructure with 4 zero bytes padding, a.k.a. temp</param>
        public static byte[] ComputeNTLMv2Proof(byte[] serverChallenge, byte[] clientChallengeStructurePadded, string password, string user, string domain)
        {
            byte[] key = NTOWFv2(password, user, domain);
            byte[] temp = clientChallengeStructurePadded;

            HMACMD5 hmac = new HMACMD5(key);
            byte[] _NTProof = hmac.ComputeHash(ByteUtils.Concatenate(serverChallenge, temp), 0, serverChallenge.Length + temp.Length);
            return _NTProof;
        }

        /// <summary>
        /// LMOWFv2 is identical to NTOWFv2
        /// </summary>
        public static byte[] LMOWFv2(string password, string user, string domain)
        {
            return NTOWFv2(password, user, domain);
        }

        public static byte[] NTOWFv2(string password, string user, string domain)
        {
            byte[] passwordBytes = UnicodeEncoding.Unicode.GetBytes(password);
            byte[] key = new MD4().GetByteHashFromBytes(passwordBytes);
            string text = user.ToUpper() + domain;
            byte[] bytes = UnicodeEncoding.Unicode.GetBytes(text);
            HMACMD5 hmac = new HMACMD5(key);
            return hmac.ComputeHash(bytes, 0, bytes.Length);
        }

        /// <remarks>
        /// Caller must verify that the authenticate message has MIC before calling this method
        /// </remarks>
        public static bool ValidateAuthenticateMessageMIC(byte[] exportedSessionKey, byte[] negotiateMessageBytes, byte[] challengeMessageBytes, byte[] authenticateMessageBytes)
        {
            // https://msdn.microsoft.com/en-us/library/cc236695.aspx
            int micFieldOffset = AuthenticateMessage.GetMicFieldOffset(authenticateMessageBytes);
            byte[] expectedMic = ByteReader.ReadBytes(authenticateMessageBytes, micFieldOffset, AuthenticateMessage.MicFieldLenght);

            ByteWriter.WriteBytes(authenticateMessageBytes, micFieldOffset, new byte[AuthenticateMessage.MicFieldLenght]);
            byte[] temp = ByteUtils.Concatenate(ByteUtils.Concatenate(negotiateMessageBytes, challengeMessageBytes), authenticateMessageBytes);
            byte[] mic = new HMACMD5(exportedSessionKey).ComputeHash(temp);

            return ByteUtils.AreByteArraysEqual(mic, expectedMic);
        }

        public static byte[] ComputeClientSignKey(byte[] exportedSessionKey)
        {
            return ComputeSignKey(exportedSessionKey, true);
        }

        public static byte[] ComputeServerSignKey(byte[] exportedSessionKey)
        {
            return ComputeSignKey(exportedSessionKey, false);
        }

        public static byte[] ComputeSignKey(byte[] exportedSessionKey, bool isClient)
        {
            // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/524cdccb-563e-4793-92b0-7bc321fce096
            string str;
            if (isClient)
            {
                str = "session key to client-to-server signing key magic constant";
            }
            else
            {
                str = "session key to server-to-client signing key magic constant";
            }
            byte[] encodedString = Encoding.GetEncoding(28591).GetBytes(str);
            byte[] nullTerminatedEncodedString = ByteUtils.Concatenate(encodedString, new byte[1]);
            byte[] concatenated = ByteUtils.Concatenate(exportedSessionKey, nullTerminatedEncodedString);
            return MD5.Create().ComputeHash(concatenated);
        }

        public static byte[] ComputeClientSealKey(byte[] exportedSessionKey)
        {
            return ComputeSealKey(exportedSessionKey, true);
        }

        public static byte[] ComputeServerSealKey(byte[] exportedSessionKey)
        {
            return ComputeSealKey(exportedSessionKey, false);
        }

        public static byte[] ComputeSealKey(byte[] exportedSessionKey, bool isClient)
        {
            // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/524cdccb-563e-4793-92b0-7bc321fce096
            string str;
            if (isClient)
            {
                str = "session key to client-to-server sealing key magic constant";
            }
            else
            {
                str = "session key to server-to-client sealing key magic constant";
            }
            byte[] encodedString = Encoding.GetEncoding(28591).GetBytes(str);
            byte[] nullTerminatedEncodedString = ByteUtils.Concatenate(encodedString, new byte[1]);
            byte[] concatenated = ByteUtils.Concatenate(exportedSessionKey, nullTerminatedEncodedString);
            return MD5.Create().ComputeHash(concatenated);
        }

        public static byte[] ComputeMechListMIC(byte[] exportedSessionKey, byte[] message)
        {
            return ComputeMechListMIC(exportedSessionKey, message, 0);
        }

        public static byte[] ComputeMechListMIC(byte[] exportedSessionKey, byte[] message, uint seqNum)
        {
            byte[] signKey = ComputeClientSignKey(exportedSessionKey);
            byte[] sealKey = ComputeClientSealKey(exportedSessionKey);
            RC4KeyState sealKeyState = RC4.InitializeStateFromKey(sealKey);
            return ComputeMessageSignature(signKey, sealKeyState, message, seqNum);
        }

        public static byte[] ComputeMessageSignature(byte[] signKey, RC4KeyState sealKeyState, byte[] message, uint seqNum)
        {
            // [MS-NLMP] 3.4.4.2
            byte[] hash = ComputeMessageHash(signKey, message, seqNum);
            byte[] encryptedHash = RC4.Encrypt(sealKeyState, hash);

            byte[] version = new byte[] { 0x01, 0x00, 0x00, 0x00 };
            byte[] sequenceNumberBytes = LittleEndianConverter.GetBytes(seqNum);
            return ByteUtils.Concatenate(ByteUtils.Concatenate(version, encryptedHash), sequenceNumberBytes);
        }

        public static bool VerifyMessageHash(byte[] signKey, byte[] message, uint seqNum, byte[] expectedHash)
        {
            byte[] hash = ComputeMessageHash(signKey, message, seqNum);
            return ByteUtils.AreByteArraysEqual(hash, expectedHash);
        }

        private static byte[] ComputeMessageHash(byte[] signKey, byte[] message, uint seqNum)
        {
            byte[] sequenceNumberBytes = LittleEndianConverter.GetBytes(seqNum);
            byte[] concatenated = ByteUtils.Concatenate(sequenceNumberBytes, message);
            byte[] fullHash = new HMACMD5(signKey).ComputeHash(concatenated);
            return ByteReader.ReadBytes(fullHash, 0, 8);
        }
    }
}
