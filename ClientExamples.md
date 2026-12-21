Every call that talks to the server is asynchronous and takes a CancellationToken. Cancelling the token throws
OperationCanceledException, and a request already sent is cancelled on the server too. Calls that return a value
return an `NTResult<T>`: check `Status` (or `IsSuccess`) before using `Value`.

Login and list shares:
======================
```cs
SMB2Client client = new SMB2Client();
bool isConnected = await client.ConnectAsync(IPAddress.Parse("192.168.1.11"), SMBTransportType.DirectTCPTransport, cancellationToken);
if (isConnected)
{
    NTStatus status = await client.LoginAsync(String.Empty, "Username", "Password", cancellationToken);
    if (status == NTStatus.STATUS_SUCCESS)
    {
        NTResult<List<string>> shares = await client.ListSharesAsync(cancellationToken);
        await client.LogoffAsync(cancellationToken);
    }
    client.Disconnect();
}
```

Connect to share and list files and directories:
================================================
```cs
NTResult<ISMBFileStore> share = await client.TreeConnectAsync("Shared", cancellationToken);
if (share.IsSuccess)
{
    ISMBFileStore fileStore = share.Value;
    NTResult<CreatedFile> directory = await fileStore.CreateFileAsync(String.Empty, AccessMask.GENERIC_READ, FileAttributes.Directory, ShareAccess.Read | ShareAccess.Write, CreateDisposition.FILE_OPEN, CreateOptions.FILE_DIRECTORY_FILE, null, cancellationToken);
    if (directory.IsSuccess)
    {
        NTResult<IAsyncEnumerable<QueryDirectoryFileInformation>> listing = await fileStore.QueryDirectoryAsync(directory.Value.Handle, "*", FileInformationClass.FileDirectoryInformation, cancellationToken);
        if (listing.IsSuccess)
        {
            // The entries are read from the server page by page as the loop asks for them
            await foreach (QueryDirectoryFileInformation entry in listing.Value)
            {
                string fileName = ((FileDirectoryInformation)entry).FileName;
            }
        }
        await fileStore.CloseFileAsync(directory.Value.Handle, cancellationToken);
    }
    await fileStore.DisconnectAsync(cancellationToken);
}
```

Read large file to its end:
===========================
```cs
ISMBFileStore fileStore = share.Value;
string filePath = "IMG_20190109_174446.jpg";
NTResult<CreatedFile> file = await fileStore.CreateFileAsync(filePath, AccessMask.GENERIC_READ | AccessMask.SYNCHRONIZE, FileAttributes.Normal, ShareAccess.Read, CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_SYNCHRONOUS_IO_ALERT, null, cancellationToken);
if (file.IsSuccess)
{
    MemoryStream stream = new MemoryStream();
    byte[] buffer = new byte[(int)client.MaxReadSize];
    long bytesRead = 0;
    while (true)
    {
        NTResult<int> read = await fileStore.ReadFileAsync(file.Value.Handle, bytesRead, buffer, cancellationToken);
        if (read.Status == NTStatus.STATUS_END_OF_FILE || (read.IsSuccess && read.Value == 0))
        {
            break;
        }
        if (!read.IsSuccess)
        {
            throw new Exception("Failed to read from file");
        }
        bytesRead += read.Value;
        stream.Write(buffer, 0, read.Value);
    }
    await fileStore.CloseFileAsync(file.Value.Handle, cancellationToken);
}
```

Create a file and write to it:
==============================
```cs
string filePath = "NewFile.txt";
NTResult<CreatedFile> file = await fileStore.CreateFileAsync(filePath, AccessMask.GENERIC_WRITE | AccessMask.SYNCHRONIZE, FileAttributes.Normal, ShareAccess.None, CreateDisposition.FILE_CREATE, CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_SYNCHRONOUS_IO_ALERT, null, cancellationToken);
if (file.IsSuccess)
{
    byte[] data = System.Text.Encoding.ASCII.GetBytes("Hello");
    NTResult<int> written = await fileStore.WriteFileAsync(file.Value.Handle, 0, data, cancellationToken);
    if (!written.IsSuccess)
    {
        throw new Exception("Failed to write to file");
    }
    await fileStore.CloseFileAsync(file.Value.Handle, cancellationToken);
}
```

Write a large file:
===================
```cs
string localFilePath = @"C:\Image.jpg";
string remoteFilePath = "NewFile.jpg";
using FileStream localFileStream = new FileStream(localFilePath, FileMode.Open, FileAccess.Read);
NTResult<CreatedFile> file = await fileStore.CreateFileAsync(remoteFilePath, AccessMask.GENERIC_WRITE | AccessMask.SYNCHRONIZE, FileAttributes.Normal, ShareAccess.None, CreateDisposition.FILE_CREATE, CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_SYNCHRONOUS_IO_ALERT, null, cancellationToken);
if (file.IsSuccess)
{
    byte[] buffer = new byte[(int)client.MaxWriteSize];
    long writeOffset = 0;
    int bytesRead;
    while ((bytesRead = await localFileStream.ReadAsync(buffer, cancellationToken)) > 0)
    {
        NTResult<int> written = await fileStore.WriteFileAsync(file.Value.Handle, writeOffset, buffer.AsMemory(0, bytesRead), cancellationToken);
        if (!written.IsSuccess)
        {
            throw new Exception("Failed to write to file");
        }
        writeOffset += bytesRead;
    }
    await fileStore.CloseFileAsync(file.Value.Handle, cancellationToken);
}
```

Delete file:
============
```cs
string filePath = "DeleteMe.txt";
NTResult<CreatedFile> file = await fileStore.CreateFileAsync(filePath, AccessMask.GENERIC_WRITE | AccessMask.DELETE | AccessMask.SYNCHRONIZE, FileAttributes.Normal, ShareAccess.None, CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_SYNCHRONOUS_IO_ALERT, null, cancellationToken);
if (file.IsSuccess)
{
    FileDispositionInformation fileDispositionInformation = new FileDispositionInformation();
    fileDispositionInformation.DeletePending = true;
    NTStatus status = await fileStore.SetFileInformationAsync(file.Value.Handle, fileDispositionInformation, cancellationToken);
    bool deleteSucceeded = (status == NTStatus.STATUS_SUCCESS);
    await fileStore.CloseFileAsync(file.Value.Handle, cancellationToken);
}
```

Watch a folder for changes:
===========================
```cs
NTResult<CreatedFile> folder = await fileStore.CreateFileAsync(String.Empty, AccessMask.GENERIC_READ, FileAttributes.Directory, ShareAccess.Read | ShareAccess.Write, CreateDisposition.FILE_OPEN, CreateOptions.FILE_DIRECTORY_FILE, null, cancellationToken);
if (folder.IsSuccess)
{
    // Completes when something in the folder changes. Cancel the token to stop watching.
    NTResult<byte[]> change = await fileStore.NotifyChangeAsync(folder.Value.Handle, NotifyChangeFilter.FileName | NotifyChangeFilter.LastWrite, false, 4096, cancellationToken);
    if (change.IsSuccess)
    {
        List<FileNotifyInformation> changes = FileNotifyInformation.ReadList(change.Value, 0);
    }
    await fileStore.CloseFileAsync(folder.Value.Handle, CancellationToken.None);
}
```
Cross-platform Kerberos authentication:
=======================================
You can have cross-platform Kerberos login support by creating a class that implements IAuthenticationClient.  
[Kerberos.NET](https://github.com/dotnet/Kerberos.NET) can easily be used to implement IAuthenticationClient.  
Note that in order for Kerberos.NET to work on non-Windows platforms, you must provide a cross-platform implementation of IKerberosDnsQuery (and register it using DnsQuery.RegisterImplementation)  
[DnsClient.NET](https://github.com/MichaCo/DnsClient.NET) can easily be used to implement IKerberosDnsQuery.  

```cs
public class KerberosNetAuthenticationClient : IAuthenticationClient
{
    private readonly KerberosClient m_kerberosClient;
    private string m_spn;
    private byte[] m_sessionKey;

    public KerberosNetAuthenticationClient(string user, string password, string domain, string host)
    {
        m_kerberosClient = new KerberosClient();
        m_kerberosClient.Authenticate(new KerberosPasswordCredential(user, password, domain)).Wait();
        m_spn = $"cifs/{host}";
    }

    public byte[] InitializeSecurityContext(byte[] inputToken)
    {
        KrbApReq ticket = m_kerberosClient.GetServiceTicket(m_spn).GetAwaiter().GetResult();
        KerberosClientCacheEntry cachedItem = (KerberosClientCacheEntry)m_kerberosClient.Cache.GetCacheItem(m_spn);
        m_sessionKey = cachedItem.SessionKey.KeyValue.ToArray();
        return ticket.EncodeGssApi().ToArray();
    }

    public byte[] GetSessionKey() => m_sessionKey;

    public void ResetSecurityContext(string spn)
    {
        m_spn = spn;
        m_sessionKey = null;
    }
}
```