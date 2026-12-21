# Changes to SMBLibrary 1.5.8.1

This folder is SMBLibrary 1.5.8.1 (https://github.com/TalAloni/SMBLibrary, commit 5826355), LGPL-3.0-or-later
(License.txt), changed for MtAnything's drive bridge:

- `SMBLibrary/Server/TreeLane.cs` (new) and `SMBServer.cs` `ProcessConnectionBuffer`: once a connection has an SMB2
  session, each tree connect's requests are handled in arrival order on that tree's own worker, instead of every
  request of the connection being handled one at a time in the receive callback. Different shares on one connection
  are served at the same time.
- `SMB2ConnectionState.cs`: holds the workers (`Lanes`).
- `SMB2Session.cs`: the open-search table and the tree list in `Close` are locked, since trees now run on
  different threads.
- One project builds SMBLibrary and Utilities into a single SMBLibrary.dll (the published package does this with
  ILRepack).
