using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace V2SubAuto.Services
{
    /// <summary>
    /// Lightweight local &amp; optional LAN HTTP/1.1 server built on TcpListener (no Windows UAC/URLACL needed)
    /// serving surviving configs for V2RayN and other LAN devices.
    /// Security defaults:
    ///   - Binds to 127.0.0.1 (loopback) by default; optional LAN access binds only to the selected private RFC1918 IPv4 address (never 0.0.0.0).
    ///   - Requires a high-entropy bearer/query access token on all endpoints (/sub, /raw, /status).
    ///   - No wildcard CORS headers.
    ///   - Bounded worker pool + bounded connection queue to cap memory and task concurrency under load.
    /// </summary>
    public sealed class LocalSubscriptionServer : IDisposable
    {
        private const int MaxHeaderBytes = 16384;
        private const int MaxConcurrentClients = 32;
        private const int MaxQueuedClients = 64;

        private static readonly string[] VirtualAdapterKeywords =
        {
            "vethernet", "hyper-v", "virtualbox", "vmware", "wsl", "docker",
            "tailscale", "wireguard", "wintun", "sing-tun", "tap-windows",
            "loopback", "bluetooth", "zerotier", "hamachi", "radmin", "nordlynx", "proton"
        };

        private readonly object _lifecycleLock = new();
        private readonly List<TcpListener> _listeners = new();
        private readonly List<Task> _backgroundTasks = new();
        private Channel<TcpClient>? _clientQueue;
        private CancellationTokenSource? _cts;

        private readonly object _lock = new();
        private byte[] _base64Bytes = Array.Empty<byte>();
        private byte[] _rawBytes = Array.Empty<byte>();
        private int _configCount;
        private DateTime? _lastUpdatedUtc;
        private string _profileTitle = "V2SubAuto";
        private bool _requireAuthToken = true;
        private string _accessToken = string.Empty;
        private byte[] _accessTokenBytes = Array.Empty<byte>();
        private volatile bool _isRunning;
        private bool _networkSubscribed;
        private bool _disposed;

        public string ServerDisplayName { get; set; } = "Subscription server";
        public int Port { get; private set; }
        public bool AllowLanAccess { get; private set; }
        public bool IsRunning => _isRunning;
        public string? LanIpAddress { get; private set; }
        public bool RequireAuthToken
        {
            get { lock (_lock) return _requireAuthToken; }
        }
        public string AccessToken
        {
            get { lock (_lock) return _accessToken; }
        }

        public string SubscriptionUrl => AppendToken($"http://127.0.0.1:{Port}/sub");
        public string RawUrl => AppendToken($"http://127.0.0.1:{Port}/raw");
        public string? LanSubscriptionUrl => AllowLanAccess && !string.IsNullOrEmpty(LanIpAddress)
            ? AppendToken($"http://{LanIpAddress}:{Port}/sub")
            : null;
        public string? LanRawUrl => AllowLanAccess && !string.IsNullOrEmpty(LanIpAddress)
            ? AppendToken($"http://{LanIpAddress}:{Port}/raw")
            : null;

        public string DisplaySubscriptionUrl => $"http://127.0.0.1:{Port}/sub";
        public string? DisplayLanSubscriptionUrl => AllowLanAccess && !string.IsNullOrEmpty(LanIpAddress)
            ? $"http://{LanIpAddress}:{Port}/sub"
            : null;

        public event Action<string>? OnLog;
        public event Action? OnNetworkChanged;

        private string AppendToken(string baseUrl)
        {
            bool requireToken;
            string token;
            lock (_lock)
            {
                requireToken = _requireAuthToken;
                token = _accessToken;
            }
            return !requireToken || string.IsNullOrEmpty(token)
                ? baseUrl
                : $"{baseUrl}?token={Uri.EscapeDataString(token)}";
        }

        public void SetProfileTitle(string? title)
        {
            var sanitized = SanitizeHeaderTitle(title);
            lock (_lock)
            {
                _profileTitle = sanitized;
            }
        }

        public void UpdatePayload(string rawContent, string base64Content, int count, DateTime updatedUtc)
        {
            var rawBytes = Encoding.UTF8.GetBytes(rawContent ?? string.Empty);
            var base64Bytes = Encoding.UTF8.GetBytes(base64Content ?? string.Empty);
            lock (_lock)
            {
                _rawBytes = rawBytes;
                _base64Bytes = base64Bytes;
                _configCount = count;
                _lastUpdatedUtc = updatedUtc;
            }
        }

        public bool Start(int port, bool allowLan = false, string? accessToken = null, bool requireAuthToken = true)
        {
            lock (_lifecycleLock)
            {
                StopInternal();

                var effectiveToken = requireAuthToken
                    ? (string.IsNullOrWhiteSpace(accessToken)
                        ? SettingsService.GenerateAccessToken()
                        : accessToken.Trim())
                    : string.Empty;

                lock (_lock)
                {
                    _requireAuthToken = requireAuthToken;
                    _accessToken = effectiveToken;
                    _accessTokenBytes = requireAuthToken ? Encoding.UTF8.GetBytes(effectiveToken) : Array.Empty<byte>();
                }

                var detectedLanIp = allowLan ? DetectPreferredLanIpv4() : null;
                var createdListeners = new List<TcpListener>(2);
                try
                {
                    // Always bind loopback so localhost clients work reliably
                    var loopbackListener = new TcpListener(IPAddress.Loopback, port);
                    loopbackListener.Start();
                    createdListeners.Add(loopbackListener);

                    string? boundLanIp = null;
                    if (allowLan && !string.IsNullOrEmpty(detectedLanIp) &&
                        IPAddress.TryParse(detectedLanIp, out var lanIp) &&
                        IsPrivateLanIpv4(lanIp))
                    {
                        var lanListener = new TcpListener(lanIp, port);
                        lanListener.Start();
                        createdListeners.Add(lanListener);
                        boundLanIp = lanIp.ToString();
                    }

                    var cts = new CancellationTokenSource();
                    var queue = Channel.CreateBounded<TcpClient>(new BoundedChannelOptions(MaxQueuedClients)
                    {
                        SingleWriter = false,
                        SingleReader = false,
                        FullMode = BoundedChannelFullMode.Wait
                    });

                    Port = port;
                    AllowLanAccess = allowLan;
                    LanIpAddress = boundLanIp;
                    _listeners.AddRange(createdListeners);
                    _clientQueue = queue;
                    _cts = cts;
                    _isRunning = true;

                    // Fixed worker pool handles accepted connections without unbounded Task.Run growth
                    for (int i = 0; i < MaxConcurrentClients; i++)
                    {
                        _backgroundTasks.Add(Task.Run(() => WorkerLoopAsync(queue.Reader, cts.Token), CancellationToken.None));
                    }

                    foreach (var listener in createdListeners)
                    {
                        var capturedListener = listener;
                        _backgroundTasks.Add(Task.Run(() => ListenLoopAsync(capturedListener, queue.Writer, cts.Token), CancellationToken.None));
                    }

                    if (allowLan && !_networkSubscribed)
                    {
                        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
                        _networkSubscribed = true;
                    }

                    var authNote = requireAuthToken ? "token required" : "legacy mode, no token";
                    if (allowLan)
                    {
                        var lanText = !string.IsNullOrEmpty(DisplayLanSubscriptionUrl)
                            ? $" and private LAN interface {DisplayLanSubscriptionUrl} ({authNote})"
                            : $" (no private RFC1918 LAN IP detected; listening on localhost only, {authNote})";
                        OnLog?.Invoke($"{ServerDisplayName} listening locally at {DisplaySubscriptionUrl}{lanText}");
                    }
                    else
                    {
                        OnLog?.Invoke($"{ServerDisplayName} listening at {DisplaySubscriptionUrl} (localhost only, {authNote})");
                    }

                    return true;
                }
                catch (Exception ex)
                {
                    foreach (var l in createdListeners)
                    {
                        try { l.Stop(); } catch { }
                    }
                    OnLog?.Invoke($"Failed to start {ServerDisplayName} on port {port}: {ex.Message}");
                    StopInternal();
                    return false;
                }
            }
        }

        public void Stop()
        {
            lock (_lifecycleLock)
            {
                StopInternal();
            }
        }

        private void OnNetworkAddressChanged(object? sender, EventArgs e)
        {
            string? nextIp;
            int currentPort;
            string currentToken;
            bool currentRequireAuth;
            bool shouldRebind = false;

            lock (_lifecycleLock)
            {
                if (_disposed || !_isRunning || !AllowLanAccess)
                    return;

                nextIp = DetectPreferredLanIpv4();
                if (!string.Equals(LanIpAddress, nextIp, StringComparison.Ordinal))
                {
                    shouldRebind = true;
                    currentPort = Port;
                    lock (_lock)
                    {
                        currentToken = _accessToken;
                        currentRequireAuth = _requireAuthToken;
                    }
                }
                else
                {
                    return;
                }
            }

            if (shouldRebind)
            {
                // Rebind specifically to the new private LAN interface rather than 0.0.0.0
                if (Start(currentPort, allowLan: true, accessToken: currentToken, requireAuthToken: currentRequireAuth))
                {
                    if (!string.IsNullOrEmpty(DisplayLanSubscriptionUrl))
                        OnLog?.Invoke($"{ServerDisplayName} private LAN IP updated: {DisplayLanSubscriptionUrl}");
                }
                OnNetworkChanged?.Invoke();
            }
        }

        private void StopInternal()
        {
            _isRunning = false;
            if (_networkSubscribed)
            {
                try { NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged; } catch { }
                _networkSubscribed = false;
            }

            var cts = _cts;
            var queue = _clientQueue;
            var listeners = _listeners.ToList();
            var tasks = _backgroundTasks.ToList();

            _cts = null;
            _clientQueue = null;
            _listeners.Clear();
            _backgroundTasks.Clear();

            try { cts?.Cancel(); } catch { }
            try { queue?.Writer.TryComplete(); } catch { }

            foreach (var listener in listeners)
            {
                try { listener.Stop(); } catch { }
            }

            if (queue != null)
            {
                while (queue.Reader.TryRead(out var pendingClient))
                {
                    try { pendingClient.Dispose(); } catch { }
                }
            }

            if (tasks.Count > 0)
            {
                try { Task.WaitAll(tasks.ToArray(), 500); } catch { }
            }

            try { cts?.Dispose(); } catch { }
        }

        private static async Task ListenLoopAsync(TcpListener listener, ChannelWriter<TcpClient> writer, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                }
                catch
                {
                    break;
                }

                // Enforce strict backpressure at the accept boundary: if the bounded queue is full,
                // immediately close/dispose the client rather than queuing unbounded tasks.
                if (!writer.TryWrite(client))
                {
                    try { client.Dispose(); } catch { }
                }
            }
        }

        private async Task WorkerLoopAsync(ChannelReader<TcpClient> reader, CancellationToken serverCt)
        {
            try
            {
                await foreach (var client in reader.ReadAllAsync(serverCt).ConfigureAwait(false))
                {
                    await HandleClientAsync(client, serverCt).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Server shutting down
            }
            catch
            {
                // Ignore unexpected channel termination during shutdown
            }
        }

        private async Task HandleClientAsync(TcpClient client, CancellationToken serverCt)
        {
            using (client)
            {
                try
                {
                    await using var stream = client.GetStream();

                    using var readCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
                    readCts.CancelAfter(TimeSpan.FromSeconds(5));
                    var request = await ReadHttpRequestHeadAsync(stream, readCts.Token).ConfigureAwait(false);
                    if (request == null || string.IsNullOrWhiteSpace(request.Value.RequestLine))
                        return;

                    var parts = request.Value.RequestLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length < 2)
                        return;

                    var method = parts[0].ToUpperInvariant();
                    var rawTarget = parts[1];

                    string pathPart;
                    string queryPart = string.Empty;
                    if ((rawTarget.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                         rawTarget.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) &&
                        Uri.TryCreate(rawTarget, UriKind.Absolute, out var absUri))
                    {
                        pathPart = absUri.AbsolutePath;
                        queryPart = absUri.Query;
                    }
                    else
                    {
                        var qIdx = rawTarget.IndexOf('?');
                        if (qIdx >= 0)
                        {
                            pathPart = rawTarget[..qIdx];
                            queryPart = rawTarget[qIdx..];
                        }
                        else
                        {
                            pathPart = rawTarget;
                        }
                    }

                    var path = pathPart.TrimEnd('/').ToLowerInvariant();

                    using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
                    writeCts.CancelAfter(TimeSpan.FromSeconds(15));

                    if (method != "GET" && method != "HEAD")
                    {
                        var notAllowed =
                            "HTTP/1.1 405 Method Not Allowed\r\n" +
                            "Allow: GET, HEAD\r\n" +
                            "Content-Length: 0\r\n" +
                            "Connection: close\r\n\r\n";
                        var naBytes = Encoding.ASCII.GetBytes(notAllowed);
                        await stream.WriteAsync(naBytes, writeCts.Token).ConfigureAwait(false);
                        await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
                        return;
                    }

                    if (!IsAuthorized(request.Value.AuthorizationHeader, queryPart))
                    {
                        var unauthorized =
                            "HTTP/1.1 401 Unauthorized\r\n" +
                            "WWW-Authenticate: Bearer realm=\"V2SubAuto\"\r\n" +
                            "Cache-Control: no-store\r\n" +
                            "Content-Length: 0\r\n" +
                            "Connection: close\r\n\r\n";
                        var unauthBytes = Encoding.ASCII.GetBytes(unauthorized);
                        await stream.WriteAsync(unauthBytes, writeCts.Token).ConfigureAwait(false);
                        await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
                        return;
                    }

                    byte[] bodyBytes;
                    string contentType = "text/plain; charset=utf-8";
                    string profileTitle;

                    if (path == "/raw")
                    {
                        lock (_lock)
                        {
                            bodyBytes = _rawBytes;
                            profileTitle = _profileTitle;
                        }
                    }
                    else if (path == "/status")
                    {
                        int count;
                        DateTime? lastUpdatedUtc;
                        lock (_lock)
                        {
                            count = _configCount;
                            lastUpdatedUtc = _lastUpdatedUtc;
                            profileTitle = _profileTitle;
                        }

                        contentType = "application/json; charset=utf-8";
                        var statusJson = JsonSerializer.Serialize(new
                        {
                            count,
                            lastUpdatedUtc,
                            allowLanAccess = AllowLanAccess,
                            subscriptionUrl = DisplaySubscriptionUrl,
                            lanSubscriptionUrl = DisplayLanSubscriptionUrl
                        });
                        bodyBytes = Encoding.UTF8.GetBytes(statusJson);
                    }
                    else if (path == "" || path == "/sub")
                    {
                        lock (_lock)
                        {
                            bodyBytes = _base64Bytes;
                            profileTitle = _profileTitle;
                        }
                    }
                    else
                    {
                        var notFound =
                            "HTTP/1.1 404 Not Found\r\n" +
                            "Content-Length: 0\r\n" +
                            "Connection: close\r\n\r\n";
                        var nfBytes = Encoding.ASCII.GetBytes(notFound);
                        await stream.WriteAsync(nfBytes, writeCts.Token).ConfigureAwait(false);
                        await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
                        return;
                    }

                    var headerText =
                        "HTTP/1.1 200 OK\r\n" +
                        $"Content-Type: {contentType}\r\n" +
                        $"Content-Length: {bodyBytes.Length}\r\n" +
                        $"Profile-Title: {profileTitle}\r\n" +
                        "Cache-Control: no-store\r\n" +
                        "X-Content-Type-Options: nosniff\r\n" +
                        "Connection: close\r\n\r\n";

                    var headerBytes = Encoding.ASCII.GetBytes(headerText);
                    await stream.WriteAsync(headerBytes, writeCts.Token).ConfigureAwait(false);
                    if (method != "HEAD" && bodyBytes.Length > 0)
                    {
                        await stream.WriteAsync(bodyBytes, writeCts.Token).ConfigureAwait(false);
                    }
                    await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore transient client disconnect / malformed request / server shutdown
                }
            }
        }

        private bool IsAuthorized(string? authorizationHeader, string queryPart)
        {
            bool requireToken;
            byte[] expectedBytes;
            lock (_lock)
            {
                requireToken = _requireAuthToken;
                expectedBytes = _accessTokenBytes;
            }

            if (!requireToken)
                return true;

            if (expectedBytes.Length == 0)
                return false;

            if (!string.IsNullOrWhiteSpace(authorizationHeader))
            {
                var trimmed = authorizationHeader.Trim();
                const string bearerPrefix = "Bearer ";
                if (trimmed.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    var provided = trimmed.Substring(bearerPrefix.Length).Trim();
                    if (FixedTimeTokenEquals(provided, expectedBytes))
                        return true;
                }
            }

            if (!string.IsNullOrEmpty(queryPart))
            {
                var q = queryPart.TrimStart('?');
                foreach (var pair in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    var kv = pair.Split('=', 2);
                    if (kv.Length == 2 && string.Equals(kv[0], "token", StringComparison.OrdinalIgnoreCase))
                    {
                        string provided;
                        try { provided = Uri.UnescapeDataString(kv[1]); }
                        catch { provided = kv[1]; }

                        if (FixedTimeTokenEquals(provided, expectedBytes))
                            return true;
                    }
                }
            }

            return false;
        }

        private static bool FixedTimeTokenEquals(string provided, byte[] expectedBytes)
        {
            if (string.IsNullOrEmpty(provided))
                return false;

            var providedBytes = Encoding.UTF8.GetBytes(provided);
            return providedBytes.Length == expectedBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(providedBytes, expectedBytes);
        }

        private static string SanitizeHeaderTitle(string? title)
        {
            if (string.IsNullOrWhiteSpace(title))
                return "V2SubAuto";

            var trimmed = title.Trim();
            bool isAsciiSafe = trimmed.All(c => c >= 32 && c <= 126 && c != '\r' && c != '\n');
            if (isAsciiSafe)
                return trimmed;

            // Standard V2RayN/Clash base64 Profile-Title format for non-ASCII names
            return "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(trimmed));
        }

        private static async Task<(string RequestLine, string? AuthorizationHeader)?> ReadHttpRequestHeadAsync(NetworkStream stream, CancellationToken ct)
        {
            var buffer = ArrayPool<byte>.Shared.Rent(MaxHeaderBytes);
            try
            {
                int totalRead = 0;

                while (totalRead < MaxHeaderBytes)
                {
                    int n = await stream.ReadAsync(buffer.AsMemory(totalRead, MaxHeaderBytes - totalRead), ct).ConfigureAwait(false);
                    if (n <= 0) break;
                    totalRead += n;

                    if (TryExtractRequestHead(buffer, totalRead, requireHeaderEnd: true, out var head))
                    {
                        return head;
                    }
                }

                return TryExtractRequestHead(buffer, totalRead, requireHeaderEnd: false, out var fallbackHead)
                    ? fallbackHead
                    : null;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private static bool TryExtractRequestHead(byte[] buffer, int totalRead, bool requireHeaderEnd, out (string RequestLine, string? AuthorizationHeader) head)
        {
            head = default;
            if (totalRead <= 0) return false;

            var span = buffer.AsSpan(0, totalRead);
            int headerEndIdx = span.IndexOf("\r\n\r\n"u8);
            if (requireHeaderEnd && headerEndIdx < 0)
                return false;

            var headerSpan = headerEndIdx >= 0 ? span[..headerEndIdx] : span;
            var headerText = Encoding.ASCII.GetString(headerSpan);
            var lines = headerText.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
            if (lines.Length == 0 || string.IsNullOrWhiteSpace(lines[0]))
                return false;

            string requestLine = lines[0].TrimEnd('\r');
            string? authHeader = null;
            for (int i = 1; i < lines.Length; i++)
            {
                var line = lines[i];
                if (line.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
                {
                    authHeader = line.Substring("Authorization:".Length).Trim();
                    break;
                }
            }

            head = (requestLine, authHeader);
            return true;
        }

        public static string? DetectPreferredLanIpv4()
        {
            try
            {
                var interfaces = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(nic => nic.OperationalStatus == OperationalStatus.Up
                                  && nic.NetworkInterfaceType != NetworkInterfaceType.Loopback
                                  && nic.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
                    .ToList();

                // Priority 1: Physical Ethernet/Wi-Fi with an IPv4 default gateway and private RFC1918 IP
                foreach (var nic in interfaces)
                {
                    if (IsVirtualAdapter(nic)) continue;
                    var props = nic.GetIPProperties();
                    bool hasIpv4Gateway = props.GatewayAddresses.Any(g =>
                        g.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !IPAddress.Any.Equals(g.Address));
                    if (!hasIpv4Gateway) continue;

                    var ip = props.UnicastAddresses
                        .Select(u => u.Address)
                        .FirstOrDefault(IsPrivateLanIpv4);
                    if (ip != null)
                        return ip.ToString();
                }

                // Priority 2: Any non-virtual adapter with a private RFC1918 IP
                foreach (var nic in interfaces)
                {
                    if (IsVirtualAdapter(nic)) continue;
                    var ip = nic.GetIPProperties().UnicastAddresses
                        .Select(u => u.Address)
                        .FirstOrDefault(IsPrivateLanIpv4);
                    if (ip != null)
                        return ip.ToString();
                }
            }
            catch
            {
                // Fall back to UDP route probe restricted to RFC1918 private addresses
            }

            try
            {
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Connect("8.8.8.8", 65530);
                if (socket.LocalEndPoint is IPEndPoint ep && IsPrivateLanIpv4(ep.Address))
                    return ep.Address.ToString();
            }
            catch { }

            return null;
        }

        private static bool IsVirtualAdapter(NetworkInterface nic)
        {
            var combined = $"{nic.Name} {nic.Description}".ToLowerInvariant();
            return VirtualAdapterKeywords.Any(k => combined.Contains(k, StringComparison.Ordinal));
        }

        private static bool IsPrivateLanIpv4(IPAddress ip)
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
            var b = ip.GetAddressBytes();
            return b[0] == 192 && b[1] == 168
                || b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31);
        }

        public void Dispose()
        {
            lock (_lifecycleLock)
            {
                if (_disposed) return;
                _disposed = true;
                StopInternal();
            }
        }
    }
}
