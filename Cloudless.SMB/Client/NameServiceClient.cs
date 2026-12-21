/* Copyright (C) 2020 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.Net;
using System.Net.Sockets;
using Cloudless.SMB.NetBios;

namespace Cloudless.SMB.Client;

public class NameServiceClient
{
    public static readonly int NetBiosNameServicePort = 137;

    private IPAddress m_serverAddress;

    public NameServiceClient(IPAddress serverAddress)
    {
        m_serverAddress = serverAddress;
    }

    /// <summary>
    /// Asks the server's NetBIOS name service for the name of its file server service.
    /// </summary>
    /// <returns>The name, or null when the server has no file server service or does not answer in time.</returns>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public async Task<string?> GetServerNameAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        NodeStatusRequest request = new NodeStatusRequest();
        request.Header.QDCount = 1;
        request.Question.Name = "*".PadRight(16, '\0');
        NodeStatusResponse? response = await SendNodeStatusRequestAsync(request, timeout, cancellationToken).ConfigureAwait(false);
        if (response == null)
        {
            return null;
        }
        foreach (KeyValuePair<string, NameFlags> entry in response.Names)
        {
            NetBiosSuffix suffix = NetBiosUtils.GetSuffixFromMSNetBiosName(entry.Key);
            if (suffix == NetBiosSuffix.FileServerService)
            {
                return entry.Key;
            }
        }

        return null;
    }

    /// <returns>Null when no answer came in time. Before, the request waited for an answer forever.</returns>
    private async Task<NodeStatusResponse?> SendNodeStatusRequestAsync(NodeStatusRequest request, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using UdpClient client = new UdpClient(m_serverAddress.AddressFamily);
        IPEndPoint serverEndPoint = new IPEndPoint(m_serverAddress, NetBiosNameServicePort);
        client.Connect(serverEndPoint);

        byte[] requestBytes = request.GetBytes();
        await client.SendAsync(requestBytes, cancellationToken).ConfigureAwait(false);
        using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);
        try
        {
            UdpReceiveResult result = await client.ReceiveAsync(timeoutSource.Token).ConfigureAwait(false);
            return new NodeStatusResponse(result.Buffer, 0);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }
}