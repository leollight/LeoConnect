using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RemoteDesktop.Security;
using SIPSorcery.Net;

namespace RemoteDesktop.Windows.IntegrationTests;

/// <summary>
/// Self-contained loopback RFC 5389 (STUN) + RFC 5766 (TURN use-auth-secret) UDP server
/// modeled on Coturn's HMAC-SHA1 ephemeral credential mechanism for automated Stage 2B.4 testing.
/// Never opens external firewall ports or exposes TURN shared secrets over diagnostics.
/// </summary>
internal sealed class CoturnCompatibleTurnTestServer : IAsyncDisposable
{
    private sealed class TurnAllocation : IAsyncDisposable
    {
        public required IPEndPoint ClientEndPoint { get; init; }
        public required string Username { get; init; }
        public required byte[] Md5Key { get; init; }
        public required UdpClient RelaySocket { get; init; }
        public required IPEndPoint RelayEndPoint { get; init; }
        public ConcurrentDictionary<string, IPEndPoint> PermittedPeers { get; } = new(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<ushort, IPEndPoint> BoundChannels { get; } = new();
        public DateTimeOffset ExpiresAtUtc { get; set; }
        public CancellationTokenSource Cts { get; } = new();
        public Task? ReceiveLoopTask { get; set; }

        public async ValueTask DisposeAsync()
        {
            await Cts.CancelAsync().ConfigureAwait(false);
            try { RelaySocket.Close(); } catch { }
            RelaySocket.Dispose();
            if (ReceiveLoopTask is not null)
                await ReceiveLoopTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Cts.Dispose();
        }
    }

    private readonly string _realm;
    private readonly string _sharedSecret;
    private readonly string _nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
    private readonly ConcurrentDictionary<string, TurnAllocation> _allocations = new(StringComparer.Ordinal);

    private UdpClient? _serverSocket;
    private CancellationTokenSource? _listenerCts;
    private Task? _listenerTask;
    private long _stunBindingResponses;
    private long _authenticatedAllocations;
    private long _rejectedAuthRequests;
    private long _permissionsCreated;
    private long _relayedPacketsForwarded;
    private int _disposed;

    public CoturnCompatibleTurnTestServer(string realm, string sharedSecret, Func<DateTimeOffset>? utcNowProvider = null)
    {
        _realm = string.IsNullOrWhiteSpace(realm) ? "127.0.0.1" : realm;
        _sharedSecret = sharedSecret;
        UtcNowProvider = utcNowProvider ?? (() => DateTimeOffset.UtcNow);
    }

    public Func<DateTimeOffset> UtcNowProvider { get; set; }
    public int Port { get; private set; }
    public string TurnUri => $"turn:127.0.0.1:{Port}?transport=udp";
    public string StunUri => $"stun:127.0.0.1:{Port}";
    public long StunBindingResponses => Interlocked.Read(ref _stunBindingResponses);
    public long AuthenticatedAllocations => Interlocked.Read(ref _authenticatedAllocations);
    public long RejectedAuthRequests => Interlocked.Read(ref _rejectedAuthRequests);
    public long PermissionsCreated => Interlocked.Read(ref _permissionsCreated);
    public long RelayedPacketsForwarded => Interlocked.Read(ref _relayedPacketsForwarded);
    public int ActiveAllocationCount => _allocations.Count;

    public void Start(int port = 0)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_serverSocket is not null)
            return;

        _serverSocket = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        Port = ((IPEndPoint)_serverSocket.Client.LocalEndPoint!).Port;
        _listenerCts = new CancellationTokenSource();
        var token = _listenerCts.Token;
        var socket = _serverSocket;
        _listenerTask = Task.Run(() => RunServerLoopAsync(socket, token), CancellationToken.None);
    }

    public async Task SimulateOutageAsync()
    {
        if (_listenerCts is not null)
            await _listenerCts.CancelAsync().ConfigureAwait(false);

        try { _serverSocket?.Close(); } catch { }
        _serverSocket?.Dispose();
        _serverSocket = null;

        if (_listenerTask is not null)
        {
            await _listenerTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            _listenerTask = null;
        }

        _listenerCts?.Dispose();
        _listenerCts = null;

        foreach (var kvp in _allocations)
        {
            if (_allocations.TryRemove(kvp.Key, out var alloc))
                await alloc.DisposeAsync().ConfigureAwait(false);
        }
    }

    public void ResumeOnSamePort() => Start(Port);

    private async Task RunServerLoopAsync(UdpClient socket, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult rx;
            try
            {
                rx = await socket.ReceiveAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                continue;
            }

            try
            {
                await HandleClientDatagramAsync(socket, rx.RemoteEndPoint, rx.Buffer, ct).ConfigureAwait(false);
            }
            catch
            {
                // Ignore malformed packets on test relay listener.
            }
        }
    }

    private async Task HandleClientDatagramAsync(UdpClient serverSocket, IPEndPoint clientEp, byte[] datagram, CancellationToken ct)
    {
        if (datagram.Length < 4)
            return;

        // RFC 5766 ChannelData (first 2 bits == 01, i.e., 0x4000..0x7FFF)
        if ((datagram[0] & 0xC0) == 0x40)
        {
            var channelNumber = BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(0, 2));
            var length = BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(2, 2));
            if (datagram.Length < 4 + length)
                return;

            var allocKey = clientEp.ToString();
            if (_allocations.TryGetValue(allocKey, out var channelAlloc) &&
                channelAlloc.BoundChannels.TryGetValue(channelNumber, out var targetPeer))
            {
                var payload = datagram.AsSpan(4, length).ToArray();
                await channelAlloc.RelaySocket.SendAsync(payload, targetPeer, ct).ConfigureAwait(false);
                Interlocked.Increment(ref _relayedPacketsForwarded);
            }
            return;
        }

        if (datagram.Length < STUNHeader.STUN_HEADER_LENGTH)
            return;

        var req = STUNMessage.ParseSTUNMessage(datagram, datagram.Length);
        switch (req.Header.MessageType)
        {
            case STUNMessageTypesEnum.BindingRequest:
                await HandleBindingRequestAsync(serverSocket, clientEp, req, ct).ConfigureAwait(false);
                break;

            case STUNMessageTypesEnum.Allocate:
                await HandleAllocateAsync(serverSocket, clientEp, req, ct).ConfigureAwait(false);
                break;

            case STUNMessageTypesEnum.Refresh:
                await HandleRefreshAsync(serverSocket, clientEp, req, ct).ConfigureAwait(false);
                break;

            case STUNMessageTypesEnum.CreatePermission:
                await HandleCreatePermissionAsync(serverSocket, clientEp, req, ct).ConfigureAwait(false);
                break;

            case STUNMessageTypesEnum.ChannelBind:
                await HandleChannelBindAsync(serverSocket, clientEp, req, ct).ConfigureAwait(false);
                break;

            case STUNMessageTypesEnum.SendIndication:
                await HandleSendIndicationAsync(clientEp, req, ct).ConfigureAwait(false);
                break;
        }
    }

    private async Task HandleBindingRequestAsync(UdpClient serverSocket, IPEndPoint clientEp, STUNMessage req, CancellationToken ct)
    {
        var resp = new STUNMessage(STUNMessageTypesEnum.BindingSuccessResponse);
        resp.Header.TransactionId = req.Header.TransactionId;
        resp.AddXORMappedAddressAttribute(clientEp.Address, clientEp.Port);
        var bytes = resp.ToByteBuffer(null, false);
        await serverSocket.SendAsync(bytes, clientEp, ct).ConfigureAwait(false);
        Interlocked.Increment(ref _stunBindingResponses);
    }

    private bool TryAuthenticateRequest(STUNMessage req, out string username, out byte[] md5Key)
    {
        username = string.Empty;
        md5Key = Array.Empty<byte>();

        var userAttr = req.GetFirstAttribute(STUNAttributeTypesEnum.Username);
        var integrityAttr = req.GetFirstAttribute(STUNAttributeTypesEnum.MessageIntegrity);
        if (userAttr is null || integrityAttr is null)
            return false;

        username = Encoding.UTF8.GetString(userAttr.Value);
        var expectedCred = DeriveCoturnPassword(_sharedSecret, username, UtcNowProvider());
        if (expectedCred is null)
            return false;

        md5Key = MD5.HashData(Encoding.UTF8.GetBytes($"{username}:{_realm}:{expectedCred}"));
        return req.CheckIntegrity(md5Key);
    }

    private static string? DeriveCoturnPassword(string sharedSecret, string username, DateTimeOffset nowUtc)
    {
        var colonIndex = username.IndexOf(':');
        if (colonIndex <= 0 || colonIndex >= username.Length - 1)
            return null;

        if (!long.TryParse(username[..colonIndex], System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var unixExpiry))
            return null;

        if (unixExpiry <= nowUtc.ToUnixTimeSeconds())
            return null;

        using var hmac = new HMACSHA1(Encoding.UTF8.GetBytes(sharedSecret));
        var derived = Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(username)));
        return TurnCredentialProvider.ValidateCoturnSharedSecretCredential(sharedSecret, username, derived, nowUtc).IsValid
            ? derived
            : null;
    }

    private async Task SendUnauthorizedChallengeAsync(
        UdpClient serverSocket,
        IPEndPoint clientEp,
        STUNMessageTypesEnum errorType,
        byte[] txId,
        CancellationToken ct)
    {
        var err = new STUNMessage(errorType);
        err.Header.TransactionId = txId;
        err.Attributes.Add(new STUNErrorCodeAttribute(401, "Unauthorized"));
        err.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.Realm, Encoding.UTF8.GetBytes(_realm)));
        err.AddNonceAttribute(_nonce);
        var bytes = err.ToByteBuffer(null, false);
        await serverSocket.SendAsync(bytes, clientEp, ct).ConfigureAwait(false);
    }

    private async Task HandleAllocateAsync(UdpClient serverSocket, IPEndPoint clientEp, STUNMessage req, CancellationToken ct)
    {
        var hasAuthHeader = req.GetFirstAttribute(STUNAttributeTypesEnum.Username) is not null
            || req.GetFirstAttribute(STUNAttributeTypesEnum.MessageIntegrity) is not null;

        if (!TryAuthenticateRequest(req, out var username, out var md5Key))
        {
            if (hasAuthHeader)
                Interlocked.Increment(ref _rejectedAuthRequests);
            await SendUnauthorizedChallengeAsync(serverSocket, clientEp, STUNMessageTypesEnum.AllocateErrorResponse, req.Header.TransactionId, ct).ConfigureAwait(false);
            return;
        }

        var allocKey = clientEp.ToString();
        if (_allocations.TryRemove(allocKey, out var existing))
            await existing.DisposeAsync().ConfigureAwait(false);

        var relaySocket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var relayEp = (IPEndPoint)relaySocket.Client.LocalEndPoint!;
        var allocation = new TurnAllocation
        {
            ClientEndPoint = clientEp,
            Username = username,
            Md5Key = md5Key,
            RelaySocket = relaySocket,
            RelayEndPoint = relayEp,
            ExpiresAtUtc = UtcNowProvider().AddSeconds(600)
        };
        allocation.ReceiveLoopTask = Task.Run(() => RunRelayReceiveLoopAsync(allocation, serverSocket), CancellationToken.None);
        _allocations[allocKey] = allocation;

        var resp = new STUNMessage(STUNMessageTypesEnum.AllocateSuccessResponse);
        resp.Header.TransactionId = req.Header.TransactionId;
        resp.AddXORAddressAttribute(STUNAttributeTypesEnum.XORRelayedAddress, relayEp.Address, relayEp.Port);
        resp.AddXORMappedAddressAttribute(clientEp.Address, clientEp.Port);
        resp.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.Lifetime, (uint)600));

        var bytes = resp.ToByteBuffer(md5Key, false);
        await serverSocket.SendAsync(bytes, clientEp, ct).ConfigureAwait(false);
        Interlocked.Increment(ref _authenticatedAllocations);
    }

    private async Task HandleRefreshAsync(UdpClient serverSocket, IPEndPoint clientEp, STUNMessage req, CancellationToken ct)
    {
        if (!TryAuthenticateRequest(req, out _, out var md5Key))
        {
            Interlocked.Increment(ref _rejectedAuthRequests);
            await SendUnauthorizedChallengeAsync(serverSocket, clientEp, STUNMessageTypesEnum.RefreshErrorResponse, req.Header.TransactionId, ct).ConfigureAwait(false);
            return;
        }

        uint lifetime = 600;
        var lifeAttr = req.GetFirstAttribute(STUNAttributeTypesEnum.Lifetime);
        if (lifeAttr?.Value is { Length: >= 4 })
            lifetime = BinaryPrimitives.ReadUInt32BigEndian(lifeAttr.Value);

        var allocKey = clientEp.ToString();
        if (lifetime == 0)
        {
            if (_allocations.TryRemove(allocKey, out var removed))
                await removed.DisposeAsync().ConfigureAwait(false);
        }
        else if (_allocations.TryGetValue(allocKey, out var alloc))
        {
            alloc.ExpiresAtUtc = UtcNowProvider().AddSeconds(lifetime);
        }

        var resp = new STUNMessage(STUNMessageTypesEnum.RefreshSuccessResponse);
        resp.Header.TransactionId = req.Header.TransactionId;
        resp.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.Lifetime, lifetime));
        await serverSocket.SendAsync(resp.ToByteBuffer(md5Key, false), clientEp, ct).ConfigureAwait(false);
    }

    private async Task HandleCreatePermissionAsync(UdpClient serverSocket, IPEndPoint clientEp, STUNMessage req, CancellationToken ct)
    {
        if (!TryAuthenticateRequest(req, out _, out var md5Key))
        {
            Interlocked.Increment(ref _rejectedAuthRequests);
            await SendUnauthorizedChallengeAsync(serverSocket, clientEp, STUNMessageTypesEnum.CreatePermissionErrorResponse, req.Header.TransactionId, ct).ConfigureAwait(false);
            return;
        }

        var allocKey = clientEp.ToString();
        if (!_allocations.TryGetValue(allocKey, out var alloc))
        {
            await SendUnauthorizedChallengeAsync(serverSocket, clientEp, STUNMessageTypesEnum.CreatePermissionErrorResponse, req.Header.TransactionId, ct).ConfigureAwait(false);
            return;
        }

        foreach (var attr in req.Attributes)
        {
            if (attr is STUNXORAddressAttribute xorPeer && attr.AttributeType == STUNAttributeTypesEnum.XORPeerAddress)
            {
                var peerEp = xorPeer.GetIPEndPoint();
                alloc.PermittedPeers[peerEp.Address.ToString()] = peerEp;
                Interlocked.Increment(ref _permissionsCreated);
            }
        }

        var resp = new STUNMessage(STUNMessageTypesEnum.CreatePermissionSuccessResponse);
        resp.Header.TransactionId = req.Header.TransactionId;
        await serverSocket.SendAsync(resp.ToByteBuffer(md5Key, false), clientEp, ct).ConfigureAwait(false);
    }

    private async Task HandleChannelBindAsync(UdpClient serverSocket, IPEndPoint clientEp, STUNMessage req, CancellationToken ct)
    {
        if (!TryAuthenticateRequest(req, out _, out var md5Key))
        {
            Interlocked.Increment(ref _rejectedAuthRequests);
            await SendUnauthorizedChallengeAsync(serverSocket, clientEp, STUNMessageTypesEnum.ChannelBindErrorResponse, req.Header.TransactionId, ct).ConfigureAwait(false);
            return;
        }

        if (!_allocations.TryGetValue(clientEp.ToString(), out var alloc))
        {
            await SendUnauthorizedChallengeAsync(serverSocket, clientEp, STUNMessageTypesEnum.ChannelBindErrorResponse, req.Header.TransactionId, ct).ConfigureAwait(false);
            return;
        }

        var chanAttr = req.GetFirstAttribute(STUNAttributeTypesEnum.ChannelNumber);
        if (chanAttr?.Value is { Length: >= 2 } &&
            req.GetFirstAttribute(STUNAttributeTypesEnum.XORPeerAddress) is STUNXORAddressAttribute peerAttr)
        {
            var chanNum = BinaryPrimitives.ReadUInt16BigEndian(chanAttr.Value);
            var peerEp = peerAttr.GetIPEndPoint();
            alloc.PermittedPeers[peerEp.Address.ToString()] = peerEp;
            alloc.BoundChannels[chanNum] = peerEp;
            Interlocked.Increment(ref _permissionsCreated);
        }

        var resp = new STUNMessage(STUNMessageTypesEnum.ChannelBindSuccessResponse);
        resp.Header.TransactionId = req.Header.TransactionId;
        await serverSocket.SendAsync(resp.ToByteBuffer(md5Key, false), clientEp, ct).ConfigureAwait(false);
    }

    private async Task HandleSendIndicationAsync(IPEndPoint clientEp, STUNMessage req, CancellationToken ct)
    {
        if (!_allocations.TryGetValue(clientEp.ToString(), out var alloc))
            return;

        if (req.GetFirstAttribute(STUNAttributeTypesEnum.XORPeerAddress) is not STUNXORAddressAttribute peerAttr)
            return;

        var dataAttr = req.GetFirstAttribute(STUNAttributeTypesEnum.Data);
        if (dataAttr?.Value is null)
            return;

        var peerEp = peerAttr.GetIPEndPoint();
        if (!alloc.PermittedPeers.ContainsKey(peerEp.Address.ToString()))
            return;

        await alloc.RelaySocket.SendAsync(dataAttr.Value, peerEp, ct).ConfigureAwait(false);
        Interlocked.Increment(ref _relayedPacketsForwarded);
    }

    private async Task RunRelayReceiveLoopAsync(TurnAllocation allocation, UdpClient serverSocket)
    {
        var token = allocation.Cts.Token;
        while (!token.IsCancellationRequested)
        {
            UdpReceiveResult rx;
            try
            {
                rx = await allocation.RelaySocket.ReceiveAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                continue;
            }

            if (!allocation.PermittedPeers.ContainsKey(rx.RemoteEndPoint.Address.ToString()))
                continue;

            var dataInd = new STUNMessage(STUNMessageTypesEnum.DataIndication);
            dataInd.AddXORPeerAddressAttribute(rx.RemoteEndPoint.Address, rx.RemoteEndPoint.Port);
            dataInd.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.Data, rx.Buffer));
            var bytes = dataInd.ToByteBuffer(null, false);

            try
            {
                await serverSocket.SendAsync(bytes, allocation.ClientEndPoint, token).ConfigureAwait(false);
                Interlocked.Increment(ref _relayedPacketsForwarded);
            }
            catch
            {
                // Ignore teardown race when main listener stops.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        await SimulateOutageAsync().ConfigureAwait(false);
    }
}
