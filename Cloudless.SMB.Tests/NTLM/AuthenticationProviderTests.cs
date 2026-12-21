/* Copyright (C) 2026 Cloudless Software. All rights reserved.
 *
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System.Globalization;
using Cloudless.SMB.Authentication;
using Cloudless.SMB.Authentication.GSSAPI;
using Cloudless.SMB.Authentication.NTLM;
using Microsoft.VisualStudio.TestTools.UnitTesting;

#nullable enable

namespace Cloudless.SMB.Tests.NTLM;

[TestClass]
public class AuthenticationProviderTests
{
    private const string UserName = "admin";
    private const string DomainName = "WORKGROUP";
    private const string Password = "Password1";

    [TestMethod]
    public void NTLMv2Logon_WithTheRightPassword_Succeeds()
    {
        IndependentNTLMAuthenticationProvider provider = CreateProvider();
        object? context = StartLogon(provider, out ChallengeMessage challenge);

        AuthenticateMessage message = CreateNTLMv2AuthenticateMessage(challenge, Password);
        Assert.AreEqual(NTStatus.STATUS_SUCCESS, provider.Authenticate(context, message.GetBytes()));
        Assert.IsNotNull(provider.GetContextAttribute(context, GSSAttributeName.SessionKey));
        Assert.AreEqual(UserName, provider.GetContextAttribute(context, GSSAttributeName.UserName));
    }

    [TestMethod]
    public void NTLMv2Logon_WithTheWrongPassword_Fails()
    {
        IndependentNTLMAuthenticationProvider provider = CreateProvider();
        object? context = StartLogon(provider, out ChallengeMessage challenge);

        AuthenticateMessage message = CreateNTLMv2AuthenticateMessage(challenge, "wrong");
        Assert.AreEqual(NTStatus.STATUS_LOGON_FAILURE, provider.Authenticate(context, message.GetBytes()));
        Assert.IsNull(provider.GetContextAttribute(context, GSSAttributeName.SessionKey));
    }

    [TestMethod]
    public void LMv2Response_WithoutAnNTResponse_IsAFailedLogon()
    {
        // The session key comes from the NT response, so a matching LMv2 response alone cannot log on.
        IndependentNTLMAuthenticationProvider provider = CreateProvider();
        object? context = StartLogon(provider, out ChallengeMessage challenge);

        AuthenticateMessage message = CreateAuthenticateMessage();
        byte[] clientChallenge = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        message.LmChallengeResponse = NTLMCryptography.ComputeLMv2Response(challenge.ServerChallenge, clientChallenge, Password, UserName, DomainName);
        message.NtChallengeResponse = new byte[0];
        Assert.AreEqual(NTStatus.STATUS_LOGON_FAILURE, provider.Authenticate(context, message.GetBytes()));
    }

    [TestMethod]
    public void ServerChallenge_IsDifferentForEachLogon()
    {
        IndependentNTLMAuthenticationProvider provider = CreateProvider();
        StartLogon(provider, out ChallengeMessage first);
        StartLogon(provider, out ChallengeMessage second);
        Assert.AreEqual(8, first.ServerChallenge.Length);
        CollectionAssert.AreNotEqual(first.ServerChallenge, second.ServerChallenge);
    }

    [TestMethod]
    public void NTOWFv2_DoesNotDependOnTheCulture()
    {
        byte[] expected = NTOWFv2InCulture(CultureInfo.InvariantCulture);
        // With a Turkish culture, "i".ToUpper() is a dotted capital I, which is not what Windows hashes.
        CollectionAssert.AreEqual(expected, NTOWFv2InCulture(new CultureInfo("tr-TR")));
    }

    [TestMethod]
    public void GSS_NegTokenRespWithoutResponseToken_IsAnInvalidToken()
    {
        GSSProvider gss = new GSSProvider(CreateProvider());
        GSSContext? context = null;
        SimpleProtectedNegotiationTokenInit init = new SimpleProtectedNegotiationTokenInit();
        init.MechanismTypeList = new List<byte[]> { NTLMAuthenticationProviderBase.NTLMSSPIdentifier };
        init.MechanismToken = CreateNegotiateMessage().GetBytes();
        Assert.AreEqual(NTStatus.SEC_I_CONTINUE_NEEDED, gss.AcceptSecurityContext(ref context, init.GetBytes(true), out _));

        SimpleProtectedNegotiationTokenResponse response = new SimpleProtectedNegotiationTokenResponse();
        response.NegState = NegState.AcceptIncomplete;
        Assert.AreEqual(NTStatus.SEC_E_INVALID_TOKEN, gss.AcceptSecurityContext(ref context, response.GetBytes(), out _));
    }

    [TestMethod]
    public void GSS_NegTokenInitWithoutMechanismTypes_IsAnInvalidToken()
    {
        GSSProvider gss = new GSSProvider(CreateProvider());
        GSSContext? context = null;
        SimpleProtectedNegotiationTokenInit init = new SimpleProtectedNegotiationTokenInit();
        init.MechanismToken = CreateNegotiateMessage().GetBytes();
        Assert.AreEqual(NTStatus.SEC_E_INVALID_TOKEN, gss.AcceptSecurityContext(ref context, init.GetBytes(true), out _));
    }

    [TestMethod]
    public void GSS_NegTokenInitWithoutMechanismToken_AsksForTheNextLeg()
    {
        // RFC 4178: the optimistic mechanism token is optional.
        GSSProvider gss = new GSSProvider(CreateProvider());
        GSSContext? context = null;
        SimpleProtectedNegotiationTokenInit init = new SimpleProtectedNegotiationTokenInit();
        init.MechanismTypeList = new List<byte[]> { NTLMAuthenticationProviderBase.NTLMSSPIdentifier };
        Assert.AreEqual(NTStatus.SEC_I_CONTINUE_NEEDED, gss.AcceptSecurityContext(ref context, init.GetBytes(true), out byte[]? outputToken));
        Assert.IsNotNull(outputToken);
    }

    [TestMethod]
    public void DerLength_TooLongForAnInt_IsInvalidData()
    {
        byte[] buffer = new byte[] { 0x85, 0x01, 0x00, 0x00, 0x00, 0x00 };
        int offset = 0;
        Assert.ThrowsExactly<InvalidDataException>(() => DerEncodingHelper.ReadLength(buffer, ref offset));
        buffer = new byte[] { 0x84, 0xFF, 0xFF, 0xFF, 0xFF };
        offset = 0;
        Assert.ThrowsExactly<InvalidDataException>(() => DerEncodingHelper.ReadLength(buffer, ref offset));
        buffer = new byte[] { 0x82, 0x01, 0x00 };
        offset = 0;
        Assert.AreEqual(256, DerEncodingHelper.ReadLength(buffer, ref offset));
        Assert.AreEqual(3, offset);
    }

    [TestMethod]
    public void LoginCounter_DropsEntriesWhoseWindowHasEnded()
    {
        LoginCounter counter = new LoginCounter(5, TimeSpan.FromMilliseconds(1));
        counter.HasRemainingLoginAttempts("first", true);
        Thread.Sleep(20);
        counter.HasRemainingLoginAttempts("second", true);
        Assert.AreEqual(1, counter.NumberOfEntries);
    }

    [TestMethod]
    public void LoginCounter_LocksOutAfterTheMaximumAttempts()
    {
        LoginCounter counter = new LoginCounter(3, TimeSpan.FromMinutes(20));
        Assert.IsTrue(counter.HasRemainingLoginAttempts("user", true));
        Assert.IsTrue(counter.HasRemainingLoginAttempts("user", true));
        Assert.IsFalse(counter.HasRemainingLoginAttempts("user", true));
        Assert.IsFalse(counter.HasRemainingLoginAttempts("user"));
        Assert.IsTrue(counter.HasRemainingLoginAttempts("other"));
    }

    private static byte[] NTOWFv2InCulture(CultureInfo culture)
    {
        CultureInfo previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = culture;
            return NTLMCryptography.NTOWFv2(Password, UserName, DomainName);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    private static IndependentNTLMAuthenticationProvider CreateProvider()
    {
        return new IndependentNTLMAuthenticationProvider(userName => userName.Equals(UserName, StringComparison.OrdinalIgnoreCase) ? Password : null);
    }

    private static NegotiateMessage CreateNegotiateMessage()
    {
        NegotiateMessage negotiate = new NegotiateMessage();
        negotiate.NegotiateFlags = NegotiateFlags.UnicodeEncoding | NegotiateFlags.NTLMSessionSecurity | NegotiateFlags.ExtendedSessionSecurity;
        return negotiate;
    }

    private static object? StartLogon(IndependentNTLMAuthenticationProvider provider, out ChallengeMessage challenge)
    {
        NTStatus status = provider.GetChallengeMessage(out object? context, CreateNegotiateMessage().GetBytes(), out byte[]? challengeBytes);
        Assert.AreEqual(NTStatus.SEC_I_CONTINUE_NEEDED, status);
        Assert.IsNotNull(challengeBytes);
        challenge = new ChallengeMessage(challengeBytes);
        return context;
    }

    private static AuthenticateMessage CreateAuthenticateMessage()
    {
        AuthenticateMessage message = new AuthenticateMessage();
        message.NegotiateFlags = NegotiateFlags.UnicodeEncoding | NegotiateFlags.NTLMSessionSecurity | NegotiateFlags.ExtendedSessionSecurity;
        message.UserName = UserName;
        message.DomainName = DomainName;
        message.WorkStation = "CLIENT";
        return message;
    }

    private static AuthenticateMessage CreateNTLMv2AuthenticateMessage(ChallengeMessage challenge, string password)
    {
        byte[] clientChallenge = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        NTLMv2ClientChallenge clientChallengeStructure = new NTLMv2ClientChallenge(DateTime.UtcNow, clientChallenge, challenge.TargetInfo);
        byte[] clientChallengeStructurePadded = clientChallengeStructure.GetBytesPadded();
        byte[] ntProofStr = NTLMCryptography.ComputeNTLMv2Proof(challenge.ServerChallenge, clientChallengeStructurePadded, password, UserName, DomainName);

        AuthenticateMessage message = CreateAuthenticateMessage();
        message.NtChallengeResponse = Cloudless.SMB.Utilities.ByteUtils.Concatenate(ntProofStr, clientChallengeStructurePadded);
        return message;
    }
}
