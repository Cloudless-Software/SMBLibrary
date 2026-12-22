About Cloudless.SMB:
====================
Cloudless.SMB is Cloudless Software's fork of [SMBLibrary](https://github.com/TalAloni/SMBLibrary) by Tal Aloni. It is
a modified version of SMBLibrary, maintained by Cloudless Software separately from the original project, and built for
.NET 10. What has changed, and when, is listed in [CHANGES.md](CHANGES.md).

Cloudless.SMB is an open-source C# SMB 3 server (SMB 3.1.1 and 3.0) and client (SMB 3.1.1, 3.0.2 and 3.0) implementation. SMB 1.0/CIFS, SMB 2.0.2 and SMB 2.1 are not supported. The server signs every session, and can encrypt every session (SMBServer.EncryptData); both sides encrypt with AES-128-GCM or AES-128-CCM.  
It gives .NET developers an easy way to share a directory / file system / virtual file system or to connect to an existing share, with any operating system that supports the SMB protocol.  
It is modular, you can take advantage of Integrated Windows Authentication and the Windows storage subsystem on a Windows host (Cloudless.SMB.Win32) or use independent implementations that allow for cross-platform compatibility.  

Supported SMB / CIFS transport methods:
=======================================
- NetBIOS over TCP (port 139)  
- Direct TCP hosting (port 445)

###### 'NetBIOS over TCP' and 'Direct TCP hosting' are almost identical, the only differences:
- A 'session request' packet is initiating the NBT connection.
- A 'keep alive' packet is sent from time to time over NBT connections.
- SMB2: Direct TCP hosting supports large MTUs.

Building:
=========
Open `Cloudless.SMB.sln` in Visual Studio, or run `dotnet build Cloudless.SMB.sln -c Release`. It needs the .NET 10 SDK.

| Project | Output | Target |
| --- | --- | --- |
| `Cloudless.SMB/Cloudless.SMB.csproj` | `Cloudless.SMB.dll`, the library | net10.0 |
| `Cloudless.SMB.Win32/Cloudless.SMB.Win32.csproj` | `Cloudless.SMB.Win32.dll`, Windows-only extensions | net10.0-windows |
| `Cloudless.SMB.Tests/Cloudless.SMB.Tests.csproj` | Tests (`dotnet test`) | net10.0-windows |
| `SMBServer/SMBServer.csproj` | Sample server app | net10.0-windows |

Using Cloudless.SMB:
====================
Server notes can be found [here](ServerNotes.md).

Client code examples can be found [here](ClientExamples.md).

The client and the file store interface (`INTFileStore`) are asynchronous: every call returns a task and takes a
CancellationToken, and cancelling it cancels the request on the server too.

Licensing:
==========
Cloudless.SMB is licensed under the GNU Lesser General Public License, version 3 or (at your option) any later version
(LGPL-3.0-or-later). [License.txt](License.txt) holds the LGPL and the GNU General Public License it builds on.

- Copyright (C) 2005-2026 Tal Aloni <tal.aloni.il@gmail.com>, the original author of SMBLibrary.
- Modifications Copyright (C) 2026 Cloudless Software.

The source code of every released build is in this repository, under the release's tag.

Ship `Cloudless.SMB.dll` as its own file, together with License.txt, so that users can replace it with a modified
version as the LGPL requires.
