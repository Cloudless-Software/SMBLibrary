Cloudless.SMB Server Notes:
========================
The server listens on Direct TCP only, port 445 by default (NetBIOS over TCP, port 139, is not supported). Windows' own
file sharing also uses port 445, so to run the server on a machine that shares files:

##### Method 1: Disable Windows File and Printer Sharing:
Disable the "Server" service (LanmanServer). This frees port 445 on every address.

##### Method 2: Listen on an address Windows does not serve:
* For a given adapter, uncheck 'File and Printer Sharing for Microsoft Networks' so Windows does not answer on port 445
  for that adapter, and start the server on that adapter's address.
* You can install the 'Microsoft Loopback adapter' and use it for server-only communication with Cloudless.SMB.
* It's possible to prevent Windows from using port 445 by removing all of the '\Device\Tcpip_{..}' and
  '\Device\Tcpip6_{..}' entries from the 'Bind' registry key under
  'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Linkage'.

##### Method 3: Use another port:
A class derived from SMBServer can call the protected `Start(IPAddress, int port, TimeSpan?)`. Windows 11 connects to
another port with `net use \\server\share /TCPPORT:port`.

Using Cloudless.SMB Server implementation:
=======================================
Any directory / filesystem / object you wish to share must implement the INTFileStore interface.  
You can share anything from actual directories to custom objects, as long as they expose a directory structure.

Every INTFileStore method is asynchronous and takes a CancellationToken. The server cancels the token when the client
sends SMB2 CANCEL for the request or the connection closes, so a long call (a change notification, a slow read) should
end with OperationCanceledException when it is cancelled. CloseFileAsync is never cancelled.

To stop the server and wait until every open file has been closed in its store, use `await server.StopAsync()`.  
