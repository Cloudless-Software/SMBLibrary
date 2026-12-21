# Cloudless.SMB changes

Cloudless.SMB is Cloudless Software's fork of SMBLibrary by Tal Aloni (https://github.com/TalAloni/SMBLibrary),
LGPL-3.0-or-later (License.txt). It starts from upstream master at commit 3c84fd8 (SMBLibrary 1.5.8.1 plus "Handle
immediate SMB2 change notify completion", #374). Cloudless Software maintains it separately from upstream. It has
changed as follows:

## 2.0.0 (not yet released), changes of 2026-12-21

- Version 2.0.0, Cloudless Software's own numbering (major = breaking change, minor = new feature, patch = fix).
  Releases are tagged `vX.Y.Z`.
- License.txt now holds the GNU General Public License version 3 as well as the LGPL, since the LGPL builds on it.
- Readme.md describes Cloudless.SMB as a modified version of SMBLibrary, with build and licence notes. Tal Aloni's
  NuGet, commercial licence, contribution and contact sections were removed, since they apply to his project only.
- Every source file with Tal Aloni's copyright header now also says "Modified by Cloudless Software in 2026 (see
  CHANGES.md)". Project files name both copyright holders.
- Warnings are now errors in every project. Only 1573/1591 (missing XML doc comments) stay switched off.
- Stream readers (`BigEndianReader`, `LittleEndianReader`, `NDRWriter`) use `Stream.ReadExactly`, so a short read
  throws `EndOfStreamException` instead of silently returning a value built from missing bytes.
- `AesCcm` and `AesCmac` use `Aes.Create()` instead of the obsolete `RijndaelManaged` (same algorithm, AES-128).
- SMB1 negotiate uses `TimeZoneInfo.Local` instead of the obsolete `TimeZone.CurrentTimeZone`.
- `SocketUtils.SetKeepAlive` sets the TCP keep-alive options by name and no longer has a .NET Framework branch.
- NTLM v1 (LM, NTLM v1 and NTLM v1 Extended Session Security) is removed; only NTLM v2 is supported. The server
  refuses an NTLM v1 logon as a failed logon and never offers the LAN Manager session key. The client's
  `AuthenticationMethod` has only `NTLMv2`. Removed with it: the `ENABLE_NTLMV1` define, the v1 functions in
  `NTLMCryptography` (including the weak-DES reflection workaround) and 8 tests of v1 hashes, responses and MICs.
  Windows logon through Cloudless.SMB.Win32 still follows Windows' own NTLM settings.
- Modern C# style: `.editorconfig` added; all source files use file-scoped namespaces (except the generated
  `ServerUI.Designer.cs`); implicit usings are on, and `using` lines they cover were removed.
- Byte helpers in `Cloudless.SMB.Utilities` (`LittleEndianConverter`, `BigEndianConverter`, the `*Reader` and
  `*Writer` classes, `ByteReader`, `ByteWriter`, `ByteUtils`) use `BinaryPrimitives` and take `Span<byte>` /
  `ReadOnlySpan<byte>`, so they no longer allocate a temporary array per value; `byte[]` callers are unchanged.
  Behaviour changes, all on bad input: reading or writing past the end of a buffer throws
  `ArgumentOutOfRangeException` (was `IndexOutOfRangeException` or a partial write), and `NBTConnectionReceiveBuffer`
  still turns that into `InvalidDataException`; `ByteReader.ReadBytes(Stream, count)` throws `EndOfStreamException`
  on a short stream (it returned fewer bytes); `ReadNullTerminatedAnsiString(Stream)` throws `EndOfStreamException`
  at the end of the stream (it looped forever); a null-terminated string with no terminator throws
  `ArgumentOutOfRangeException`; `ByteUtils.AreByteArraysEqual` compares in constant time and throws
  `ArgumentNullException` on null.
- Nullable reference checks are on for every file in `Utilities` (`#nullable enable`).
- New tests: `ByteUtilsTests` (14 tests of the byte helpers).
- NetBIOS fixes:
  - `SessionRequestPacket`, `NegativeSessionResponsePacket` and `SessionRetargetResponsePacket` read their fields
    from the start of the trailer. They used the packet's offset in the receive buffer, so a packet that was not
    first in the buffer was read wrongly.
  - `NodeStatistics` reads `NumberOfGoodSends` and `NumberOfGoodReceives` as 32-bit values, as RFC 1002 defines
    them and as they were already written. Every field after them was read from the wrong place.
  - `NodeStatusResponse` writes each name as a fixed 16-byte field.
  - A malformed NetBIOS name (label longer than 63 bytes, odd encoded length) throws `InvalidDataException`.
  - `NBTConnectionReceiveBuffer` throws `ObjectDisposedException` when used after `Dispose` (it was a
    `NullReferenceException`), and `InvalidOperationException` if a packet is dequeued before `HasCompletePacket`.
- Nullable reference checks are on for every file in `NetBios`.
- New tests in `NetBiosTests` (9 tests: RFC 1001 name encoding, session packets, receive buffer, node status).
- Code for net20 and pre-.NET Standard 2.0 targets (`#if NET20`, `#if NETSTANDARD2_0_OR_GREATER || NET5_0_OR_GREATER`)
  was removed; the modern branch is kept.
- Renamed to Cloudless.SMB. The namespaces `SMBLibrary.*` are now `Cloudless.SMB.*`, and the `Utilities` namespace is
  now `Cloudless.SMB.Utilities`. Folders: `SMBLibrary` is now `Cloudless.SMB`, `SMBLibrary.Win32` is now
  `Cloudless.SMB.Win32`, `SMBLibrary.Tests` is now `Cloudless.SMB.Tests`, and the `Utilities` sources moved into
  `Cloudless.SMB/Utilities`.
- Build: one solution, `Cloudless.SMB.sln`. `Cloudless.SMB/Cloudless.SMB.csproj` builds a single Cloudless.SMB.dll
  (Utilities compiled in) for net10.0 only. Cloudless.SMB.Win32, the tests and the SMBServer sample target
  net10.0-windows. The net20, net40, netstandard2.0, netcoreapp3.1, net472 and net6.0 targets, the ILRepack step and the
  System.Buffers package are gone.
- Removed SMBLibrary.Adapters.
- `SMB2Cryptography.cs` names `Utilities.AesCcm` in full, because .NET 10 also has a
  `System.Security.Cryptography.AesCcm`.
- Tests use MSTest 4.5.3 and Microsoft.NET.Test.Sdk 18.13.0.

## Earlier

- Server: SMB2 requests of different tree connects (shares) on one connection are processed in parallel, while the
  requests of each tree connect stay in arrival order (`Cloudless.SMB/Server/SMBServer.TreeRequests.cs` and
  `Cloudless.SMB/Server/ConnectionState/TreeRequestQueue.cs`, new; `SMBServer.cs`; `SMB2Session.cs` locks the state
  that trees now share across threads). Test: `Cloudless.SMB.Tests/IntegrationTests/ParallelTreeRequestsTests.cs`.
  This change is offered upstream as TalAloni/SMBLibrary#377.
