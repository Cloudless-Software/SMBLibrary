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
- Authentication fixes:
  - `GSSProvider.AcceptSecurityContext` no longer throws on a SPNEGO negTokenResp without a responseToken or a
    negTokenInit without mechTypes; it returns `SEC_E_INVALID_TOKEN`. A negTokenInit without the optional
    mechToken now gets `SEC_I_CONTINUE_NEEDED` (RFC 4178). Before, all three threw `NullReferenceException` during
    session setup, before the client had logged on, on the server's receive thread, where nothing catches it.
  - The NTLM server challenge comes from `RandomNumberGenerator`; it used `System.Random`, which is predictable.
  - `NTOWFv2` upper-cases the user name with `ToUpperInvariant`, so NTLM v2 logons work whatever the machine's culture
    (with a Turkish culture, a user name with an "i" could never log on). The login counter uses
    `ToLowerInvariant` for the same reason.
  - A matching LMv2 response with an NT response shorter than 16 bytes is a failed logon; it threw
    `ArgumentOutOfRangeException`, because the session key is made from the NT response.
  - `LoginCounter` drops entries whose window has ended when it adds a new user name, so failed logons with ever new
    names no longer grow its table without limit.
  - DER lengths longer than 4 bytes or past `int.MaxValue` throw `InvalidDataException`.
  - `GSSProvider.GetNTLMChallengeMessage` gives a null challenge message when the negotiate message is rejected,
    instead of throwing.
  - `new AuthenticateMessage()` starts with empty LM and NT responses (they were null, so `GetBytes` threw unless both
    were set), and `new ChallengeMessage()` with an empty target name and an 8-byte zero challenge.
  - HMAC-MD5 and MD5 use the static `HashData` methods, so no hash objects are left undisposed.
- Nullable reference checks are on for every file in `Authentication`. Optional fields (`Version`, `MIC`, the SPNEGO
  fields, `AuthContext` values) and the `IGSSMechanism` context and output token are marked nullable.
- Server connection fixes:
  - When the server rejects a packet (invalid NetBIOS or SMB message, wrong dialect state, a second NEGOTIATE) it
    now releases the connection through `ConnectionManager.ReleaseConnection`. It used to close only the socket,
    so the connection's sender thread waited forever on its send queue, its sessions and open files stayed open,
    and an SMB2 connection stayed in the connection list. 100 rejected connections left 100 threads behind.
  - Packets that follow a rejected packet in the same read, and later requests in a rejected SMB2 compound chain,
    are no longer processed.
  - An exception while processing a packet on the receive thread is logged as an error and disconnects that client,
    as tree requests already did. Before, it ended the whole process (it happened with the SPNEGO tokens above).
  - `NBTConnectionReceiveBuffer.IsDisposed` and `ConnectionState.IsReleased` added.
- New tests: `ConnectionRejectionTests` (4 integration tests: rejected packets, the SPNEGO session setup that ended
  the process, threads left by rejected connections).
- Server request fixes:
  - SMB2 CHANGE_NOTIFY and SMB1 NT_TRANSACT_NOTIFY_CHANGE on a file ID that is not open now fail with
    STATUS_FILE_CLOSED (SMB2) or STATUS_INVALID_HANDLE (SMB1). They threw a NullReferenceException, which dropped
    the connection (SMB2) or ended the whole process (SMB1).
  - SMB1 TRANS_WAIT_NMPIPE for a pipe that exists now gets its (empty) response. The server threw, which ended the
    whole process. A pipe name shorter than `\PIPE\` is now refused with STATUS_INVALID_SMB; the server went on
    after refusing it and threw on the short name.
  - SMB2 CANCEL of a request whose tree was disconnected sends no response, as for a request that is not found.
    It threw a NullReferenceException.
  - SMB2 CHANGE_NOTIFY fails with STATUS_INSUFFICIENT_RESOURCES when every async ID is in use. It threw.
  - Every command handler now gets the session from the dispatcher, which already checked it. The handlers used to
    look it up again, so a LOGOFF processed in between could leave them with no session.
  - A logon that is not a guest logon but has no user name or session key now throws InvalidOperationException
    (the security provider is at fault). SMB2 used to fail later, making the signing key from a null key.
  - `NameServer.Stop` before `Start` no longer throws.
- Nullable reference checks are on for every file in `Server`. `SecurityContext.MachineName`,
  `SecurityContext.AccessToken`, `SecurityContext.AuthenticationContext`, `AccessRequestArgs.MachineName`,
  `SessionInformation.MachineName` and the session lookups (`GetSession`, `GetConnectedTree`, `GetOpenFileObject`,
  ...) are marked nullable.
- New tests: `ServerRequestTests` (4 integration tests: notify change on a file that is not open, SMB1 and SMB2;
  wait for a named pipe, with a valid and a short name).
- File store fixes:
  - SMB2 CREATE, SMB1 NT_CREATE_ANDX and SMB1 OPEN_ANDX: when the file opens but its information cannot be read,
    the file is closed and the request fails with the file store's status. The server used to build the response
    from missing information and throw.
  - SMB1 QUERY_INFORMATION (and `SMB1FileStoreHelper.QueryInformation`) returns the file store's status when the
    information cannot be read. It returned STATUS_SUCCESS with no information, and the server threw on the receive
    thread, which ended the whole process.
  - `SMB1FileStoreHelper.SetInformation2` returns the status of reading the file attributes when that fails.
  - SMB1 NT_CANCEL and SMB2 CANCEL wait for a change notification that is still starting, and do not pass a missing
    request to `INTFileStore.Cancel`.
  - `NamedPipeStore.DeviceIOControl` refuses FSCTL_PIPE_TRANSCEIVE without a handle (STATUS_INVALID_HANDLE).
  - A completed SMB2 change notification without a buffer is sent with an empty output buffer.
- `INTFileStore`: the out values (`handle`, `data`, `result`, `ioRequest`, `output`) are nullable, and are set only
  when the method succeeds. `DeviceIOControl` takes a nullable handle (FSCTL_PIPE_WAIT has none), and
  `OnNotifyChangeCompleted` a nullable buffer. Implementations of `INTFileStore` built with nullable checks need
  the same annotations.
- `NTFileStoreHelper.GetNetworkOpenInformation(fileStore, handle)` now returns the status and gives the
  information as an out value. The path overload returns null when the file cannot be opened or read.
- `SMB2Header` read from a message without a signature has an all-zero signature instead of none.
  `SecurityDescriptor` owner, group, SACL and DACL are nullable (they are optional in the descriptor).
- Nullable reference checks are on for every file in `SMB2` and `NTFileStore`.
- New tests in `ServerRequestTests` (2 more: create and query information when the file store cannot read the
  file information).
- Nullable reference checks are on for every file in `SMB1`, `SMB1FileStore`, `Enums`, `Helpers` and `Exceptions`.
  Message fields that a new message leaves empty (names, paths, data, extended attribute lists, DFS referrals) start
  as empty values instead of null. `NTTransactCreateRequest.SecurityDescriptor` and
  `NTTransactQuerySecurityDescriptorResponse.SecurityDescriptor` are nullable (both are optional).
- `SP800_1008.DeriveKey` no longer accepts a null label or context (every caller passes both).
- Nullable reference checks are on for every file in `RPC`, `Services` and `DFS`. NDR full pointers are nullable,
  because null is a valid value on the wire: the string and container fields of the share, server and workstation
  info structures, the `Info` of their unions, and `ServerName` in the requests.
  `NDRParser.ReadEmbeddedStructureFullPointer` now needs a class type. Request and response structures, DFS
  referral strings and `NDRUnicodeString.Value` start as empty values instead of null.
- `BindNakPDU.GetBytes` writes the supported versions only when there are some, which matches its `Length`.
- New tests in `RPCTests` (3: server and workstation info round trips, NDR null pointer round trip).
- Client fixes:
  - `SMB2Client` closes the connection when the server sends an encrypted message that cannot be decrypted, or
    one sent before the session was set up. Before, this threw on the socket's receive thread, which ended the
    whole process.
  - `SMB1FileStore` and `SMB2FileStore` return STATUS_INVALID_SMB when the server answers with success but not
    with the expected reply. Before, they returned STATUS_SUCCESS with no handle, data or information.
  - `NTLMAuthenticationClient` answers SEC_E_INVALID_TOKEN (through `InitializeSecurityContext` returning null)
    when the server's SPNEGO token has no NTLM challenge or no mechanism list. Before, login threw.
  - `ServerServiceHelper.ListShares` returns STATUS_NOT_SUPPORTED when a share in the reply has no name.
    Before, it threw.
  - `SMB2Client` signs only once it has a signing key, so a logoff after a failed login no longer throws.
  - Calling `Login`, `Disconnect` or a request before `Connect` throws `InvalidOperationException` instead
    of `NullReferenceException`.
  - `DeviceIOControl` on the client file stores throws `ArgumentNullException` for a null handle. Before, it
    threw `NullReferenceException`. FSCTL_DFS_GET_REFERRALS and FSCTL_PIPE_WAIT use the all-ones FileId.
- Nullable reference checks are on for every file in `Client`, which completes the library.
  - `ISMBClient.TreeConnect` and `ListShares` return null on failure, and are now marked nullable.
  - `IAuthenticationClient.InitializeSecurityContext` returns null for an invalid security blob, and is
    now marked nullable. `GetSessionKey` throws `InvalidOperationException` before authentication has
    produced a key.
  - `INTFileStore.CreateFile` takes a nullable security context (clients pass none). The client file
    stores match the `INTFileStore` out-value annotations.
  - `NamedPipeHelper.BindPipe`, `DfsReferralHelper.GetDfsReferral` and `DfsPath.ShareName` are nullable
    where they can be empty.
- New tests: `SMB2ClientResponseTests` (2 tests against a scripted server: an encrypted message before
  session setup, and a success reply to CREATE without a create response).
- Nullable reference checks are switched on for the whole project (`<Nullable>enable</Nullable>`), replacing the
  `#nullable enable` line in each file.
- Fewer copies of file data. Measured on one machine moving 256 MB in 64 KB pieces through `SMB2Client` and
  `SMBServer`, the bytes allocated for each byte of file data went from 4 to 2 on write and from 5 to 3 on read,
  signed or not.
  - Session message packets are sent as header and message in one call, without first copying them into one buffer.
  - The server and `SMB2Client` read SMB2 messages in place in their receive buffers instead of copying each message
    out first. Each request or response still copies the data it keeps. Reading stays bounded by the packet, so a
    message that claims more than its packet holds is still rejected.
  - `SMB2Client` serializes a signed request once; it serialized it twice, once to sign it and once to send it.
  - SMB2 SESSION_SETUP and other requests outside a tree are no longer parsed twice by the server.
- The SMB2 message parsers (the command and structure constructors and `SMB2Command.ReadRequest`, `ReadResponse`
  and their chains) take `ReadOnlySpan<byte>`; `byte[]` callers are unchanged. `SMB2Cryptography.VerifySignature`
  takes a `Span<byte>`, and `FileTimeHelper` reads from `ReadOnlySpan<byte>`.
- `AesCmac` is rewritten from RFC 4493 (it was based on code from a Stack Overflow answer). It reads the message in
  place, and no longer changes the caller's array: `CalculateAesCmac(key, data)` XORed the last block of a message of
  whole blocks with a subkey. HMAC-SHA256 signing uses `HMACSHA256.HashData`.
- New tests: `AesCmacTests` (10: RFC 4493 vectors, long messages, the message is not changed) and
  `FileTransferTests` (5: 3 MB written and read back, signed and unsigned, in 1 MB and 1000-byte pieces; a write
  request that claims more data than its packet holds).
- File data is no longer copied into new arrays. On the same measurement, the bytes allocated for each byte of file
  data went from 2 to 0.05 on write and from 3 to 0.05 on read, signed or not; in 1 MB pieces nothing is allocated
  per piece, so 1 MB reads and writes no longer go to the large object heap.
  - `INTFileStore.ReadFile` reads into a buffer the caller gives: `ReadFile(out int numberOfBytesRead, object handle,
    long offset, Memory<byte> buffer)`. It returned a new array.
  - `INTFileStore.WriteFile` takes `ReadOnlyMemory<byte>` (a `byte[]` still converts). A file store must not keep the
    buffer of either call after it returns, because it may be pooled.
  - SMB2 `WriteRequest.Data` and `ReadResponse.Data` are `ReadOnlyMemory<byte>`. Read from a message, they are held in
    pooled buffers, which the server and `SMB2Client` give back once they are done with them.
  - The server and `SMB2Client` write outgoing messages into pooled buffers (`PooledSessionMessagePacket`), cleared
    first so that reserved fields and padding are zero.
  - The pool (`BufferPool`) keeps returned buffers for every thread. `ArrayPool<byte>.Shared` keeps them per thread
    first, and the thread that processes a tree's requests ends when it has none, so its buffers were lost.
- The server fails an SMB2 READ longer than the negotiated maximum read size, and a WRITE longer than the maximum
  write size, with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.12, 3.3.5.13). Before, it asked the file store for
  whatever length the client sent, up to 4 GB.
- `SMB1FileStore.ReadFile` and `SMB2FileStore.ReadFile` return STATUS_INVALID_SMB when the server sends more data than
  was asked for.
- `SMB2Client.RequireSigning`: signs every message of a logged-in session even when the server does not require
  signing. A guest session stays unsigned. It replaces setting the private field `m_signingRequired`.
- New tests: `RequireSigningTests` (4), `FileTransferTests.ReadLongerThanNegotiated_FailsWithInvalidParameter` and
  `SMB2ClientResponseTests.When_ServerSendsMoreDataThanAskedFor_ReadFileFails`.
- Folder listings are read as they are sent, so a large folder is no longer held in memory whole, by the server or by
  the client. Listing 300,000 files through `SMB2Client` and the server in one process grew memory by 96 MB before and
  by 5.5 MB now.
  - `INTFileStore.QueryDirectory` returns `IEnumerable<QueryDirectoryFileInformation>`, read as it is enumerated. Its
    status says whether the listing could start; a later failure throws `NTStatusException`, which carries the status.
  - The server keeps the listing's enumerator and the next entry, not every entry (`OpenSearch`). It ends the listing
    when the file is closed, the tree is disconnected, or another listing starts on the same handle.
  - SMB2_RESTART_SCANS starts the listing again from the file store, with the search pattern of the request, as
    [MS-SMB2] 3.3.5.18 says. Before, it went back to the start of the list it had kept.
  - SMB1 TRANS2_FIND_FIRST2 keeps the directory open until the search ends, instead of reading it whole and closing it.
    `SMB_COM_FIND_CLOSE2` and a tree disconnect close it.
  - `SMB2FileStore.QueryDirectory` and `SMB1FileStore.QueryDirectory` ask for each further page only when the entries
    before it have been read. They return STATUS_SUCCESS; before, the end of a listing came back as
    STATUS_NO_MORE_FILES. A reply with no entries that is not the end fails with STATUS_INVALID_SMB instead of asking
    again forever. `SMB1FileStore` closes a search left before its end.
  - `FindClose2Request` writes its search handle; before, it sent no parameters.
  - `NTDirectoryFileSystem.QueryDirectory` reads 4 KB pages from Windows as they are enumerated.
- The server copied its connection list without the lock when it stopped and when it sent keep-alives, while a
  connection that ended removed itself, so `SMBServer.Stop` could fail with NullReferenceException.
- New tests: `DirectoryListingTests` (7: memory on a 300,000-file folder, listing again, closing during a listing, a
  failure part-way, no match, SMB1 listing, leaving an SMB1 listing).
- `SMB2Client` sends requests from several threads at once on one connection, and each caller waits for its own
  reply without holding a thread. Before, two requests sent at the same time could take the same message ID, so
  a caller could get another caller's reply (the new parallel read test gets the wrong data on the old code), and
  a reply was found by checking a queue every 100 ms. Now a reply wakes its caller as soon as it arrives.
  - Credits ([MS-SMB2] 3.2.4.1.5): a request waits for credits when none are left instead of failing with "Not
    enough credits", for up to the response timeout (then STATUS_IO_TIMEOUT). The client asks for up to 128 credits
    (was 16), also on SMB 2.0.2 connections, so that eight 1 MB requests can be outstanding at once.
  - New methods that take a `CancellationToken`: `ConnectAsync` (3 overloads), `LoginAsync` (3), `LogoffAsync`
    and `EchoAsync`. `Connect`, `Login`, `Logoff` and `Echo` now call them and wait.
  - Cancelling a request that was sent sends an SMB2 CANCEL ([MS-SMB2] 3.2.4.24) with the request's message ID,
    and the async ID once the server answered STATUS_PENDING. The CANCEL takes no message ID or credit. The
    caller gets `OperationCanceledException`. `SMB2FileStore.Cancel` sent its CANCEL with a new message ID, which
    the server could not match to the request.
  - Once the server answers STATUS_PENDING, the request waits for its final reply with no time limit; only the
    caller's token ends it. Before, it timed out after the response timeout like any other request.
  - When the connection drops, every waiting request ends at once with the new status
    `STATUS_CONNECTION_DISCONNECTED` (0xC000020C). Before, each waited for the response timeout.
  - The socket is read with `ReceiveAsync` instead of `BeginReceive`, and requests are sent with `SendAsync`
    (new `SendAsync` on the NetBIOS session packets). `NoDelay` is set, so small requests are not held back.
  - `NameServiceClient.GetServerNameAsync(timeout, token)` replaces `GetServerName`, which waited forever when
    the server did not answer. `SMB2Client.GetNetBiosServerName` is now `GetNetBiosServerNameAsync`.
- New tests: `SMB2ClientConcurrencyTests` (7 against a server that answers when the test says: parallel reads
  answered in reverse order, cancel before and after an interim reply, timeout, no timeout after an interim
  reply, dropped connection, waiting for credits).
- SMB1 (SMB 1.0/CIFS) is removed: the server's SMB1 support, `SMB1Client`, `SMB1FileStore`, the SMB1 message
  classes (`Cloudless.SMB.SMB1`) and the SMB1 file information structures (`Cloudless.SMB.SMB1FileStore`). Windows
  has shipped with SMB1 switched off since 2017, and SMB1 has no encryption and weaker message signing.
  - The server still answers the SMB1 negotiate that a client may open with to move to SMB2 ([MS-SMB2] 3.3.5.3):
    when it lists "SMB 2.002" or "SMB 2.???", the reply is an SMB2 negotiate response. Any other SMB1 message closes
    the connection without a reply. A small reader of that one request replaces the SMB1 message classes.
  - `SMBServer.Start` loses its `enableSMB1` and `enableSMB2` arguments (SMB2 is always on):
    `Start(address, transport)`, `Start(address, transport, enableSMB3)`,
    `Start(address, transport, enableSMB3, connectionInactivityTimeout)`, and the protected
    `Start(address, transport, port, enableSMB3, connectionInactivityTimeout)`.
  - `SMBDialect.NTLM012` and the SMB1-only status codes (`STATUS_SMB_BAD_COMMAND`, `STATUS_SMB_BAD_FID`,
    `STATUS_SMB_BAD_TID`, `STATUS_OS2_INVALID_ACCESS`, `STATUS_OS2_NO_MORE_SIDS`, `STATUS_OS2_INVALID_LEVEL`) are
    removed. The SMBServer sample has no protocol check boxes any more.
  - Removed tests: 6 SMB1 tests in `ServerRequestTests` and `DirectoryListingTests`, and the SMB1 negotiate
    response parsing test. New tests in `ConnectionRejectionTests` (5: SMB1 negotiate with "SMB 2.002", with
    "SMB 2.???" followed by an SMB2 negotiate, without SMB2 dialects, another SMB1 command, and a byte count past
    the end of the message).
- The server could end the whole process when it stopped: a connection accepted just as the listener closed made it
  accept again on the closed listener, which threw on a thread pool thread. It now stops accepting instead. New test:
  `ConnectionRejectionTests.ServerStopsWhileClientsConnect_ProcessKeepsRunning` (crashes the test host on the old code).
- SMB 2.0.2 and SMB 2.1 are removed; SMB 3.0 is the minimum. They have no encryption and sign with HMAC-SHA256 instead of
  AES-CMAC. Windows has spoken SMB 3 since Windows 8 (2012), and so has Samba, which most NAS devices and routers use.
  - The server serves SMB 3.0 only, and fails a negotiate that offers no SMB 3 dialect with STATUS_NOT_SUPPORTED
    ([MS-SMB2] 3.3.5.4). An SMB1 negotiate that lists "SMB 2.???" still gets the 0x02FF answer that leads to an SMB2
    negotiate; one that lists only "SMB 2.002" now closes the connection.
  - `SMBServer.Start` loses `enableSMB3` (SMB 3.0 is always on): `Start(address, transport)`,
    `Start(address, transport, connectionInactivityTimeout)` and the protected
    `Start(address, transport, port, connectionInactivityTimeout)`. `SMBDialect` loses `SMB202` and `SMB210`.
  - `SMB2Client` offers SMB 3.0 and 3.0.2 (and 3.1.1 when enabled), and fails `Connect` when the server picks a
    dialect it did not offer ([MS-SMB2] 3.2.5.2). Before, it offered 2.0.2 and 2.1 as well and took whatever came back.
  - `SMB2Cryptography` signs with AES-CMAC only and refuses a 2.x dialect.
  - Tests: the SMB 2.0.2 and 2.1 signature tests are replaced by `SMB2SigningTests.SMB2xSigning_IsRefused`; tests that
    negotiated 2.0.2 or 2.1 now use 3.0. New: `ConnectionRejectionTests.SMB2Negotiate_OfferingOnlySMB2x_FailsWithNotSupported`,
    `SMB1Negotiate_ListingOnlySMB2002_IsDisconnected` (replaces the 2.002 answer test) and
    `SMB2ClientResponseTests.When_ServerChoosesSMB21_ConnectFails`.
- The file store and the client are asynchronous, and every call can be cancelled. Nothing waits on a thread any more:
  the server no longer holds a thread for each request a file store is busy with, and the client no longer blocks the
  caller while it waits for a reply.
  - `INTFileStore`: every method is `...Async`, returns a `ValueTask` and takes a `CancellationToken`. A method that
    returns a value returns `NTResult<T>` (`Status`, `Value`, `IsSuccess`) instead of an `out` argument;
    `CreateFileAsync` returns a `CreatedFile` (`Handle`, `FileStatus`). `QueryDirectoryAsync` returns an
    `IAsyncEnumerable`. `NotifyChangeAsync` completes with the change buffer when the watch ends, and is ended by its
    token: `Cancel(ioRequest)` and the `OnNotifyChangeCompleted` callback are removed. `LockFileAsync` fails at once
    when the range is locked; it never waits for it.
  - Server: SMB2 CANCEL now reaches any request, not only a change notification. A request that is waiting for its
    turn or for its file store is cancelled, its file store call is cancelled through the token, and it ends with
    STATUS_CANCELLED. A closed connection cancels the store calls of all its requests. Closing a file, a tree
    disconnect and a logoff are never cancelled, so the store always gets its `CloseFileAsync`.
  - Server: a change notification gets its interim STATUS_PENDING response at once and its final response when the
    store completes it. It ends with STATUS_CANCELLED on SMB2 CANCEL and with STATUS_NOTIFY_CLEANUP when its folder is
    closed ([MS-FSA] 2.1.5.4). A store that answers STATUS_NOT_SUPPORTED still gets a watch that stays open until it
    is cancelled, since Windows would otherwise ask again at once.
  - Server: each tree connect's requests run in their own lane (`RequestLane`, replacing the tree request queues), so
    a slow share does not hold up another share on the same connection. A request with the async flag other than
    CANCEL fails with STATUS_NOT_SUPPORTED.
  - New `SMBServer.StopAsync()`: stops the server and completes once every file the clients had open has been closed
    in its file store, so the stores can then be disposed. `Stop()` closes them in the background.
  - Client: `SMB2Client` is asynchronous only. `ConnectAsync`, `LoginAsync`, `LogoffAsync`, `ListSharesAsync`,
    `TreeConnectAsync` and `EchoAsync` replace `Connect`, `Login`, `Logoff`, `ListShares`, `TreeConnect` and `Echo`;
    `TrySendCommand` and `WaitForCommand` are removed. `TreeConnectAsync` and `ListSharesAsync` return `NTResult<T>`.
    `ISMBFileStore.Disconnect()` is now `DisconnectAsync(CancellationToken)`. `Disconnect()` stays synchronous.
  - Client: cancelling a call sends SMB2 CANCEL for its request. If the server opens a file after the caller stopped
    waiting (cancelled or timed out), the client closes the handle when the reply comes, since nobody else knows it.
  - Client: `LockFileAsync`, `UnlockFileAsync` and `SetFileSystemInformationAsync` work; they threw
    `NotImplementedException`. `LockElement` wrote its flags and reserved field as 64-bit values, past the end of its
    24 bytes.
  - Client: `FlushFileBuffersAsync` returns the server's status; a failed flush was reported as STATUS_IO_TIMEOUT.
  - Client: listing shares closes the server service pipe when the listing fails, and a pipe whose bind fails is
    closed.
  - DFS: `SMB2DfsFileStore` is asynchronous; `ConnectToTarget` is now
    `protected virtual Task<ISMBFileStore?> ConnectToTargetAsync(serverName, shareName, cancellationToken)`.
  - Cloudless.SMB.Win32: `NTDirectoryFileSystem` waits for a folder change on a thread of its own and ends the wait by
    alerting that thread when the token is cancelled or the folder is closed. It no longer needs
    `NtCancelSynchronousIoFile` or a Windows version check. Closing the folder ends its watch with
    STATUS_NOTIFY_CLEANUP. `PendingRequestCollection.GetRequestsByHandle` read its list without the lock.
  - Server fix: SET_INFO for security information passed the open file object to the store instead of its handle.
  - Tests: all converted to the async API. New: `ChangeNotifyTests` (5: change reported, folder closed, cancelled,
    client disconnects, store without change notification), `NTFileStoreTests` on a real folder (4: cancelled while
    waiting, cancelled before waiting, folder closed, change reported; replaces `TestCancel`),
    `ParallelTreeRequestsTests` (2: CANCEL and disconnect cancel the store's call), `ServerRequestTests` (2: list
    shares, `StopAsync` waits for open files to close), `DirectoryListingTests.CancelWhileTheStoreReads_EndsTheListing`,
    `FileTransferTests` (2: lock and unlock reach the store, a failed flush returns the server's status) and
    `SMB2ClientResponseTests.When_CreateIsCancelledAndTheServerOpensTheFileAnyway_ClientClosesTheHandle`.
- The server's sockets are asynchronous. It accepts, receives and sends with `AcceptAsync`, `ReceiveAsync` and
  `SendAsync`, so a connection no longer holds a thread of its own: before, every connection had a sender thread
  that waited for as long as the connection was open (100 idle connections took 104 more threads, now 3 or 4). The
  keep-alive check runs on a timer instead of a thread.
  - Each connection's packets go out in order through a send queue (`PacketSendQueue`, replacing `BlockingQueue`,
    which is removed from `Cloudless.SMB.Utilities`). Packets still queued when the connection ends give their
    pooled buffers back.
  - The receive buffer is given back only by the connection's receive loop, once its receive has ended. Before,
    releasing the connection gave it back from whichever thread released it, while a receive could still be
    writing into it.
  - Releasing a connection twice does nothing. A failed send closes the socket, and the receive loop releases the
    connection, so a connection that had not yet negotiated is released too (the sender looked it up in the
    connection list, where it was not yet).
  - New tests: `ServerConnectionTests` (2: 100 idle connections do not each hold a thread, which fails on the old
    code; stopping the server closes its clients).
- The server requires message signing ([MS-SMB2] RequireMessageSigning), and checks the signature of every request.
  Before, it signed only when the client asked for it, and it never checked a request's signature, so a request
  changed on the way was carried out.
  - NEGOTIATE answers with SIGNING_REQUIRED, and every session that is not a guest session is signed, whatever
    the client asked for. A guest session has no key to sign with and stays unsigned, as in [MS-SMB2] 3.3.5.5.3.
  - [MS-SMB2] 3.3.5.2.4: a request with a wrong signature, or an unsigned request on a session that must be signed,
    fails with STATUS_ACCESS_DENIED and the connection stays open; a signed request for an unknown session fails
    with STATUS_USER_SESSION_DELETED, and one on a guest session with STATUS_NOT_SUPPORTED. Such a CANCEL is
    dropped, since a CANCEL gets no response. A signed NEGOTIATE fails with STATUS_INVALID_PARAMETER.
  - Each request of a compound is checked on its own bytes, read in place in the receive buffer.
  - The LOGOFF response is signed with the key of the session it ends.
  - `SMB2Cryptography.VerifySignature` takes a `ReadOnlySpan<byte>` and leaves the message as it is (it used to
    clear the signature field), and compares in constant time. `AesCmac.CalculateAesCmac` has a two-part overload.
  - Tests: `RequireSigningTests` (3 new, which fail on the old code: a client that does not require signing still
    signs, a request changed on the way and a request with its signature removed both fail with
    STATUS_ACCESS_DENIED; plus a guest session stays unsigned) and `AesCmacTests` (7 cases: two parts give the MAC
    of the whole message).
- SMB 3.1.1 and encryption ([MS-SMB2] 3.1.4.3, 3.3.5.4, 3.3.5.5.3, 3.3.5.2.1.1, 3.3.4.1.4).
  - The server serves SMB 3.1.1, and SMB 3.0 to a client without it. For 3.1.1 it checks the client's negotiate
    contexts (one preauth integrity context, SHA-512; at most one encryption and one signing context, else
    STATUS_INVALID_PARAMETER or STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP), answers with its own, and keeps the
    preauth integrity hash of the NEGOTIATE and of each session setup, from which the session's keys are made. The
    final SESSION_SETUP response is always signed, also for a session that is to be encrypted.
  - The server encrypts. `SMBServer.EncryptData` (new, default false) encrypts every session that is not a guest
    session, and refuses the logon of a client that cannot encrypt; on such a session a request that is not encrypted
    fails with STATUS_ACCESS_DENIED. Without it, the response to an encrypted request is encrypted. An encrypted
    message that is not valid, is for an unknown session or does not decrypt disconnects the connection. A guest
    session is neither signed nor encrypted.
  - Ciphers: AES-128-GCM (preferred) and AES-128-CCM, through .NET's `AesGcm` and `AesCcm`, which use the operating
    system's AES. They replace the hand-written `Utilities.AesCcm` (removed, with `AesCcmTests`). `SMB2Cipher` (new)
    gives each message a nonce made of a random prefix and a counter, so no nonce is used twice with a key. Before,
    the client's nonce came from `System.Random`, which is not a cryptographic random generator.
    `SMB2Cipher.IsSupported` tells whether the platform has the cipher; a cipher it lacks is not offered or chosen.
  - The client always offers SMB 3.1.1 (the `enableSMB311Support` constructor parameter is removed), offers
    AES-128-GCM before AES-128-CCM, and checks the server's negotiate contexts. For SMB 3.1.1 it checks the signature
    of the final SESSION_SETUP response with the new session's key, so a NEGOTIATE changed on the way (such as to take
    encryption away) makes the logon fail with STATUS_ACCESS_DENIED. Each logon on a connection now starts its hash
    from the NEGOTIATE's (before, a second logon went on from the first one's). The client's preauth salt comes from
    `RandomNumberGenerator`. With `RequireSigning`, a guest logon now fails with STATUS_ACCESS_DENIED: a guest
    session cannot be signed (before, signing was silently turned off).
  - Fix: `EncryptionCapabilities` read its ciphers from offset 0, so the CipherCount field was read as the first
    cipher.
  - `SMB2Cryptography`: `GenerateClientToServerCipherKey` and `GenerateServerToClientCipherKey` replace
    `GenerateClientEncryptionKey` and `GenerateClientDecryptionKey`; `TransformMessage`, `EncryptMessage` and
    `DecryptMessage` are replaced by `SMB2Cipher`; `ComputePreauthIntegrityHash` replaces `ComputeHash`.
  - Fix: an SMB2 CANCEL without an async ID was lost when its request had gone async before the client had the
    interim response, and the request went on. The server now also looks for the request among its async requests by
    MessageID, and a change notification that is still in its lane is cancelled through the lane's token.
  - Tests: `SMB2EncryptionTests` checks the keys, encryption and decryption against Microsoft's published SMB 3.0 and
    3.1.1 examples (AES-128-CCM and AES-128-GCM), and that a changed message does not decrypt and no nonce repeats.
    `EncryptionTests` (6, new): 3.1.1 with AES-GCM is chosen; with `EncryptData` every message after the session setup
    is encrypted; a guest session is not; a changed encrypted request disconnects; an unencrypted request is refused;
    a NEGOTIATE changed on the way makes the client refuse the session. `FileTransferTests` and `ChangeNotifyTests`
    also run encrypted (1 MB reads and writes, interim and final responses, CANCEL).
  - Checked with Windows 11's own SMB client (build 26100) against the server on another port: SMB 3.1.1 logon,
    folder listing, and a 5 MB file copied both ways byte for byte, signed and with `EncryptData`.
- The server no longer serves NetBIOS over TCP (port 139). It listens on Direct TCP only, port 445 by default
  ([MS-SMB2] 2.1). `SMBServer.Start(IPAddress[, TimeSpan?])` replaces `Start(IPAddress, SMBTransportType[, TimeSpan?])`,
  and the protected `Start(IPAddress, int, TimeSpan?)` lost its transport parameter. The NetBIOS name server
  (`Server.NameServer`) is removed. A NetBIOS session request or keep alive disconnects the connection, as it did on
  Direct TCP before. The server always offers large reads and writes (1 MB, LargeMTU), as it did on Direct TCP. The
  client keeps NetBIOS over TCP and `NameServiceClient`, for NAS devices that serve SMB on port 139. The SMBServer
  sample has no transport choice and no name server. Test: `ConnectionRejectionTests.NetBiosSessionRequest_IsDisconnected`.
- New tests: `AuthenticationProviderTests` (11 tests: NTLM v2 logon, LMv2 without NT response, culture, SPNEGO
  tokens with missing fields, DER lengths, login counter).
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
