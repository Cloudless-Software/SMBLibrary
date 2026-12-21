# Cloudless Software changes to SMBLibrary

This is SMBLibrary by Tal Aloni (https://github.com/TalAloni/SMBLibrary), LGPL-3.0-or-later (License.txt), from
upstream master at commit 3c84fd8 (SMBLibrary 1.5.8.1 plus "Handle immediate SMB2 change notify completion", #374),
changed by Cloudless Software as follows:

- Server: SMB2 requests of different tree connects (shares) on one connection are processed in parallel, while the
  requests of each tree connect stay in arrival order (`SMBLibrary/Server/SMBServer.TreeRequests.cs` and
  `SMBLibrary/Server/ConnectionState/TreeRequestQueue.cs`, new; `SMBServer.cs`; `SMB2Session.cs` locks the state
  that trees now share across threads). Test: `SMBLibrary.Tests/IntegrationTests/ParallelTreeRequestsTests.cs`.
  This change is offered upstream as TalAloni/SMBLibrary#377.
- Build: `SMBLibrary.csproj` at the top of the repository builds SMBLibrary and Utilities into a single
  netstandard2.0 SMBLibrary.dll (the published NuGet package does this with ILRepack).
