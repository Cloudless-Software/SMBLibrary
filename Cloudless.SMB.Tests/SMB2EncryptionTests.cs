/* Copyright (C) 2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using Cloudless.SMB.SMB2;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cloudless.SMB.Tests;

/// <summary>
/// Keys, encryption and decryption checked against Microsoft's published examples:
/// SMB 3.0: https://learn.microsoft.com/en-us/archive/blogs/openspecification/encryption-in-smb-3-0-a-protocol-perspective
/// SMB 3.1.1: https://learn.microsoft.com/en-us/archive/blogs/openspecification/smb-3-1-1-encryption-in-windows-10 and
/// https://learn.microsoft.com/en-us/archive/blogs/openspecification/smb-3-1-1-pre-authentication-integrity-in-windows-10
/// </summary>
[TestClass]
public class SMB2EncryptionTests
{
    private static readonly byte[] SMB30SessionKey = Convert.FromHexString("B4546771B515F766A86735532DD6C4F0");

    [TestMethod]
    public void SMB30_ClientToServerKey()
    {
        byte[] key = SMB2Cryptography.GenerateClientToServerCipherKey(SMB30SessionKey, SMB2Dialect.SMB300, null);
        CollectionAssert.AreEqual(Convert.FromHexString("261B72350558F2E9DCF613070383EDBF"), key);
    }

    [TestMethod]
    public void SMB30_ServerToClientKey()
    {
        byte[] key = SMB2Cryptography.GenerateServerToClientCipherKey(SMB30SessionKey, SMB2Dialect.SMB300, null);
        CollectionAssert.AreEqual(Convert.FromHexString("8FE2B57EC34D2DB5B1A9727F526BBDB5"), key);
    }

    [TestMethod]
    public void SMB30_Encrypt_AesCcm()
    {
        SMB2Cipher cipher = new SMB2Cipher(CipherAlgorithm.Aes128Ccm, Convert.FromHexString("261B72350558F2E9DCF613070383EDBF"));
        byte[] nonce = Convert.FromHexString("66E69A111892584FB5ED52");
        byte[] message = Convert.FromHexString(
            "FE534D4240000100000000000900400008000000000000000400000000000000FFFE0000010000001100001400E40800" +
            "000000000000000000000000000000003100700017000000000000000000000015010000390000020100000039020000" +
            "00000000000000007000000000000000536D623320656E6372797074696F6E2074657374696E67");
        byte[] encrypted = new byte[SMB2Cipher.GetEncryptedLength(message.Length)];

        cipher.Encrypt(nonce, message, 0x8e40014000011, encrypted);

        // The published associated data has non-zero nonce padding, so only the encrypted message is compared
        CollectionAssert.AreEqual(Convert.FromHexString(
            "25C8FEE16605A437832D1CD52DA9F4645333482A175FE5384563F45FCDAFAEF38BC62BA4D5C628979966" +
            "25A44C29BE5658DE2E6117585779E7B59FFD971278D08580D7FA899E410E910EABF5AA1DB43050B33B49182637759AC1" +
            "5D84BFCDF5B6B238993C0F4CF4D6012023F6C627297075D84B7803912D0A963963445359" + "5EF3E33FFE4E7AC2AB"),
            encrypted.AsSpan(SMB2TransformHeader.Length).ToArray());
    }

    [TestMethod]
    public void SMB30_Decrypt_AesCcm()
    {
        SMB2Cipher cipher = new SMB2Cipher(CipherAlgorithm.Aes128Ccm, Convert.FromHexString("8FE2B57EC34D2DB5B1A9727F526BBDB5"));
        byte[] encryptedMessage = Convert.FromHexString(
            "FD534D42A6015530A18F6D9AFFE22AFAE8E66484860000000000000011000014" +
            "00E4080050000000000001001100001400E40800DBF46435C5F14169293CE079" +
            "E344479BF670227E49873F458672C3098DAC467DD5809F369D67409166515787" +
            "1483E01F7BECD02064EAC3E235F913668BBC2F097980D4B378F1993EFF6E60D1" +
            "77309E5B");

        Assert.IsTrue(SMB2Cipher.TryReadTransformHeader(encryptedMessage, out ulong sessionID, out int originalMessageSize));
        byte[] decrypted = new byte[originalMessageSize];
        Assert.IsTrue(cipher.TryDecrypt(encryptedMessage, decrypted));

        Assert.AreEqual(0x8e40014000011UL, sessionID);
        CollectionAssert.AreEqual(Convert.FromHexString(
            "FE534D4240000100000000000900210009000000000000000400000000000000FFFE0000010000001100001400E40800" +
            "0000000000000000000000000000000011000000170000000000000000000000"), decrypted);
    }

    /// <summary>
    /// SMB 3.1.1 keys are made with the hash of the NEGOTIATE and the session setup as context
    /// </summary>
    [TestMethod]
    [DataRow("419FDDF34C1E001909D362AE7FB6AF79",
             "B23F3CBFD69487D9832B79B1594A367CDD950909B774C3A4C412B4FCEA9EDDDBA7DB256BA2EA30E977F11F9B113247578E0E915C6D2A513B8F2FCA5707DC8770",
             "8765949DFEAEE105CE9118B45BE988F0", "A2F5E80E5D59103034F32E52F698E5EC", "748C50868C90F302962A5C35F5F9A8BF")]
    [DataRow("07B7F69C1E2581662DF6987E88F9E891",
             "DECF98A420718718F22090D3580FCC5E484BD310FA1268210C6E86335A8891E767F5BCD99FA5A7859D665AD07A73EA94E1BCDB7CFA69A6962A28A244138340B1",
             "3DCC82C5795AE27F383242761078C59B", "DFAAA31AAE40A2485D47AC4DF09FDA1D", "95C544AEF6072680DA1CE49A68A97FA6")]
    public void SMB311_Keys(string sessionKey, string preauthIntegrityHash, string signingKey, string clientToServerKey, string serverToClientKey)
    {
        byte[] key = Convert.FromHexString(sessionKey);
        byte[] hash = Convert.FromHexString(preauthIntegrityHash);

        CollectionAssert.AreEqual(Convert.FromHexString(signingKey), SMB2Cryptography.GenerateSigningKey(key, SMB2Dialect.SMB311, hash));
        CollectionAssert.AreEqual(Convert.FromHexString(clientToServerKey), SMB2Cryptography.GenerateClientToServerCipherKey(key, SMB2Dialect.SMB311, hash));
        CollectionAssert.AreEqual(Convert.FromHexString(serverToClientKey), SMB2Cryptography.GenerateServerToClientCipherKey(key, SMB2Dialect.SMB311, hash));
    }

    [TestMethod]
    [DataRow("270E1BA896585EEB7AF3472D3B4C75A7",
             "0DD13628CC3ED218EF9DF9772D436D0887AB9814BFAE63A80AA845F36909DB7928622DDDAD522D9751640A459762C5A9D6BB084CBB3CE6BDADEF5D5BCE3C6C01",
             "73FE7A9A77BEF0BDE49C650D8CCB5F76")]
    [DataRow("FD67875E7DF37605F5A9D226991A8782",
             "BD57317658D28E7599C2491165F5D6FB36AD0AD65833774A6684D07F83EF2EBAB8726C1D76704AF325285A70FCBAD053F39EF4C031AE67C56006C50C6D349EC6",
             "D9AE56D84460F692E15673D7AC357904")]
    public void SMB311_SigningKey(string sessionKey, string preauthIntegrityHash, string signingKey)
    {
        byte[] key = SMB2Cryptography.GenerateSigningKey(Convert.FromHexString(sessionKey), SMB2Dialect.SMB311, Convert.FromHexString(preauthIntegrityHash));
        CollectionAssert.AreEqual(Convert.FromHexString(signingKey), key);
    }

    [TestMethod]
    public void SMB311_Encrypt_AesGcm()
    {
        SMB2Cipher cipher = new SMB2Cipher(CipherAlgorithm.Aes128Gcm, Convert.FromHexString("A2F5E80E5D59103034F32E52F698E5EC"));
        byte[] message = Convert.FromHexString(
            "FE534D4240000100000000000900010008000000000000000500000000000000FFFE000001000000250000000010000000000000000000000000000000000000" +
            "310070001700000000000000000000000600000004000000010000000400000000000000000000007000000000000000536D623320656E6372797074696F6E2074657374696E67");
        byte[] encrypted = new byte[SMB2Cipher.GetEncryptedLength(message.Length)];

        cipher.Encrypt(Convert.FromHexString("C7D6822D269CAF48904C664C"), message, 0x100000000025, encrypted);

        CollectionAssert.AreEqual(Convert.FromHexString(
            "FD534D42" + "BD73D97D2BC9001BCAFAC0FDFF5FEEBC" + "C7D6822D269CAF48904C664C00000000" + "87000000" + "0000" + "0100" + "2500000000100000" +
            "6ECDD2A7AFC7B47763057A041B8FD4DAFFE990B70C9E09D36C084E02D14EF247F8BDE38ACF6256F8B1D3B56F77FBDEB312FEA5E92CBCC1ED8FB2EBBFAA75E49A" +
            "4A394BB44576545567C24D4C014D47C9FBDFDAFD2C4F9B72F8D256452620A299F48E29E53D6B61D1C13A19E91AF013F00D17E3ABC2FC3D36C8C1B6B93973253852DBD442E46EE8"),
            encrypted);
    }

    [TestMethod]
    public void SMB311_Decrypt_AesGcm()
    {
        SMB2Cipher cipher = new SMB2Cipher(CipherAlgorithm.Aes128Gcm, Convert.FromHexString("748C50868C90F302962A5C35F5F9A8BF"));
        byte[] encryptedMessage = Convert.FromHexString(
            "FD534D42" + "ACBE1CB7ED343ADF1725EF144D90D4B0" + "E06831DD2E8EB7B40000000000000000" + "50000000" + "0000" + "0100" + "2500000000100000" +
            "26BBBF949983A6C1C796559D0F2C510CB651D1F7B6AC8DED32A2A0B8F2D793A815C6F6B848D69767A215841A42D400AE6DDB5F0B44173A014973321FDD7950DA6179159B82E03C9E18A050FF0EA1C967");

        Assert.IsTrue(SMB2Cipher.TryReadTransformHeader(encryptedMessage, out ulong sessionID, out int originalMessageSize));
        byte[] decrypted = new byte[originalMessageSize];
        Assert.IsTrue(cipher.TryDecrypt(encryptedMessage, decrypted));

        Assert.AreEqual(0x100000000025UL, sessionID);
        // The WRITE response: SMB2 header, then StructureSize 17 and Count 0x17 (23 bytes written)
        CollectionAssert.AreEqual(Convert.FromHexString(
            "FE534D4240000100000000000900010001000000000000000500000000000000FFFE000001000000250000000010000000000000000000000000000000000000" +
            "11000000170000000000000000000000"), decrypted);
    }

    [TestMethod]
    [DataRow(CipherAlgorithm.Aes128Gcm)]
    [DataRow(CipherAlgorithm.Aes128Ccm)]
    public void EncryptedMessage_ChangedOnTheWay_DoesNotDecrypt(CipherAlgorithm algorithm)
    {
        byte[] key = new byte[16];
        new Random(1).NextBytes(key);
        SMB2Cipher cipher = new SMB2Cipher(algorithm, key);
        byte[] message = new byte[200];
        new Random(2).NextBytes(message);
        byte[] encrypted = new byte[SMB2Cipher.GetEncryptedLength(message.Length)];
        cipher.Encrypt(message, 7, encrypted);

        for (int offset = 4; offset < encrypted.Length; offset += 13)
        {
            byte[] changed = encrypted.ToArray();
            changed[offset] ^= 0x01;
            byte[] decrypted = new byte[message.Length];
            bool headerAccepted = SMB2Cipher.TryReadTransformHeader(changed, out _, out _);
            Assert.IsFalse(headerAccepted && cipher.TryDecrypt(changed, decrypted), $"A change at offset {offset} was not detected");
        }
    }

    /// <summary>
    /// [MS-SMB2] 2.2.41 A nonce is never used twice with a key
    /// </summary>
    [TestMethod]
    [DataRow(CipherAlgorithm.Aes128Gcm, 12)]
    [DataRow(CipherAlgorithm.Aes128Ccm, 11)]
    public void Encrypt_GivesEachMessageItsOwnNonce(CipherAlgorithm algorithm, int nonceLength)
    {
        SMB2Cipher cipher = new SMB2Cipher(algorithm, new byte[16]);
        byte[] message = new byte[64];
        HashSet<string> nonces = new HashSet<string>();
        for (int index = 0; index < 1000; index++)
        {
            byte[] encrypted = new byte[SMB2Cipher.GetEncryptedLength(message.Length)];
            cipher.Encrypt(message, 7, encrypted);
            Assert.IsTrue(nonces.Add(Convert.ToHexString(encrypted, 20, nonceLength)));
            // The rest of the 16-byte nonce field is zero
            Assert.IsTrue(encrypted.AsSpan(20 + nonceLength, 16 - nonceLength).IndexOfAnyExcept((byte)0) < 0);

            byte[] decrypted = new byte[message.Length];
            Assert.IsTrue(cipher.TryDecrypt(encrypted, decrypted));
        }
    }

    /// <summary>
    /// Before, the ciphers of an SMB2_ENCRYPTION_CAPABILITIES context were read from its CipherCount field on
    /// </summary>
    [TestMethod]
    public void EncryptionCapabilities_ReadsTheCiphers()
    {
        EncryptionCapabilities context = new EncryptionCapabilities();
        context.Ciphers.Add(CipherAlgorithm.Aes128Gcm);
        context.Ciphers.Add(CipherAlgorithm.Aes128Ccm);
        byte[] buffer = new byte[context.Length];
        context.WriteBytes(buffer, 0);

        EncryptionCapabilities read = (EncryptionCapabilities)NegotiateContext.ReadNegotiateContext(buffer, 0);

        CollectionAssert.AreEqual(new[] { CipherAlgorithm.Aes128Gcm, CipherAlgorithm.Aes128Ccm }, read.Ciphers);
    }
}
