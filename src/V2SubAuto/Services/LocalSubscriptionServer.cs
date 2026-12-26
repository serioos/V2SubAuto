using System;
using System.Buffers;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace V2SubAuto.Services
{
    /// <summary>
    /// Lightweight local &amp; optional LAN HTTP/1.1 server built on TcpListener (no Windows UAC/URLACL needed)
    /// serving surviving configs for V2RayN and other LAN devices.
    /// Memory-optimized:
    ///   - Stores a single compact (GZip-compressed when >= 8 KB) UTF-8 payload in memory instead of duplicate raw + base64 buffers.
    ///   - Streams /raw and base64-encoded /sub responses directly from ArrayPool buffers with zero LOH allocations.
    ///   - Uses on-demand bounded concurrency (zero idle worker tasks when no clients are connected).
    /// Security defaults:
    ///   - Binds to 127.0.0.1 (loopback) by default; optional LAN access binds only to the selected private RFC1918 IPv4 address (never 0.0.0.0).
    ///   - Requires a high-entropy bearer/query access token on all endpoints (/sub, /raw, /status).
    ///   - No wildcard CORS headers.
    /// </summary>
    public sealed class LocalSubscriptionServer : IDisposable
    {
        private const int MaxHeaderBytes = 16384;
        private const int MaxConcurrentClients = 32;
        private const int CompressionThresholdBytes = 8192;

        private static readonly string[] VirtualAdapterKeywords =
        {
            "vethernet", "hyper-v", "virtualbox", "vmware", "wsl", "docker",
            "tailscale", "wireguard", "wintun", "sing-tun", "tap-windows",
            "loopback", "bluetooth", "zerotier", "hamachi", "radmin", "nordlynx", "proton"
        };

        private sealed record ServerEndpointState(int Port, bool AllowLanAccess, string? LanIpAddress);

        private readonly object _lifecycleLock = new();
        private readonly List<TcpListener> _listeners = new();
        private readonly List<Task> _listenTasks = new();
        private readonly SemaphoreSlim _clientGate = new(MaxConcurrentClients, MaxConcurrentClients);
        private CancellationTokenSource? _cts;
        private volatile ServerEndpointState _endpoint = new(0, false, null);

        private readonly object _lock = new();
        private byte[] _payloadBytes = Array.Empty<byte>();
        private bool _isCompressed;
        private int _rawByteLength;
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
        public int Port => _endpoint.Port;
        public bool AllowLanAccess => _endpoint.AllowLanAccess;
        public bool IsRunning => _isRunning;
        public string? LanIpAddress => _endpoint.LanIpAddress;
        public bool RequireAuthToken
        {
            get { lock (_lock) return _requireAuthToken; }
        }
        public string AccessToken
        {
            get { lock (_lock) return _accessToken; }
        }

        public string SubscriptionUrl => AppendToken($"http://127.0.0.1:{_endpoint.Port}/sub");
        public string RawUrl => AppendToken($"http://127.0.0.1:{_endpoint.Port}/raw");
        public string? LanSubscriptionUrl
        {
            get
            {
                var ep = _endpoint;
                return ep.AllowLanAccess && !string.IsNullOrEmpty(ep.LanIpAddress)
                    ? AppendToken($"http://{ep.LanIpAddress}:{ep.Port}/sub")
                    : null;
            }
        }
        public string? LanRawUrl
        {
            get
            {
                var ep = _endpoint;
                return ep.AllowLanAccess && !string.IsNullOrEmpty(ep.LanIpAddress)
                    ? AppendToken($"http://{ep.LanIpAddress}:{ep.Port}/raw")
                    : null;
            }
        }

        public string DisplaySubscriptionUrl => $"http://127.0.0.1:{_endpoint.Port}/sub";
        public string? DisplayLanSubscriptionUrl
        {
            get
            {
                var ep = _endpoint;
                return ep.AllowLanAccess && !string.IsNullOrEmpty(ep.LanIpAddress)
                    ? $"http://{ep.LanIpAddress}:{ep.Port}/sub"
                    : null;
            }
        }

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
            => UpdatePayload(rawContent, count, updatedUtc);

        public void UpdatePayload(string rawContent, int count, DateTime updatedUtc)
        {
            byte[] storedBytes;
            bool compressed = false;
            int rawLength;

            if (string.IsNullOrEmpty(rawContent))
            {
                storedBytes = Array.Empty<byte>();
                rawLength = 0;
            }
            else
            {
                var rawBytes = Encoding.UTF8.GetBytes(rawContent);
                rawLength = rawBytes.Length;

                if (rawLength >= CompressionThresholdBytes)
                {
                    using var ms = new MemoryStream(Math.Min(rawLength / 2, 65536));
                    using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
                    {
                        gz.Write(rawBytes, 0, rawBytes.Length);
                    }

                    if (ms.Length < rawLength)
                    {
                        storedBytes = ms.ToArray();
                        compressed = true;
                    }
                    else
                    {
                        storedBytes = rawBytes;
                    }
                }
                else
                {
                    storedBytes = rawBytes;
                }
            }

            lock (_lock)
            {
                _payloadBytes = storedBytes;
                _isCompressed = compressed;
                _rawByteLength = rawLength;
                _configCount = count;
                _lastUpdatedUtc = updatedUtc;
            }
        }

        /// <summary>
        /// Returns the current uncompressed raw subscription text on demand (e.g. when opening the UI).
        /// </summary>
        public string GetRawContent()
        {
            byte[] payload;
            bool compressed;
            int rawLength;
            lock (_lock)
            {
                payload = _payloadBytes;
                compressed = _isCompressed;
                rawLength = _rawByteLength;
            }

            if (rawLength == 0 || payload.Length == 0)
                return string.Empty;

            if (!compressed)
                return Encoding.UTF8.GetString(payload);

            using var src = new MemoryStream(payload, writable: false);
            using var gz = new GZipStream(src, CompressionMode.Decompress);
            using var reader = new StreamReader(gz, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 16384);
            return reader.ReadToEnd();
        }

        public bool Start(int port, bool allowLan = false, string? accessToken = null, bool requireAuthToken = true)
        {
            string? logMessage;
            bool started;
            lock (_lifecycleLock)
            {
                started = StartLocked(port, allowLan, accessToken, requireAuthToken, out logMessage);
            }
            if (logMessage != null)
                OnLog?.Invoke(logMessage);
            return started;
        }

        private bool StartLocked(int port, bool allowLan, string? accessToken, bool requireAuthToken, out string? logMessage)
        {
            logMessage = null;
            if (_disposed)
                return false;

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
            string? lanBindWarning = null;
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
                    TcpListener? lanListener = null;
                    try
                    {
                        lanListener = new TcpListener(lanIp, port);
                        lanListener.Start();
                        createdListeners.Add(lanListener);
                        boundLanIp = lanIp.ToString();
                    }
                    catch (Exception lanEx)
                    {
                        try { lanListener?.Stop(); } catch { }
                        lanBindWarning = $"LAN bind to {lanIp}:{port} failed ({lanEx.Message}); serving localhost only";
                    }
                }

                var cts = new CancellationTokenSource();
                _endpoint = new ServerEndpointState(port, allowLan, boundLanIp);
                _listeners.AddRange(createdListeners);
                _cts = cts;
                _isRunning = true;

                foreach (var listener in createdListeners)
                {
                    var capturedListener = listener;
                    _listenTasks.Add(Task.Run(() => ListenLoopAsync(capturedListener, _clientGate, cts.Token), CancellationToken.None));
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
                        : lanBindWarning != null
                            ? $" ({lanBindWarning}, {authNote})"
                            : $" (no private RFC1918 LAN IP detected; listening on localhost only, {authNote})";
                    logMessage = $"{ServerDisplayName} listening locally at {DisplaySubscriptionUrl}{lanText}";
                }
                else
                {
                    logMessage = $"{ServerDisplayName} listening at {DisplaySubscriptionUrl} (localhost only, {authNote})";
                }

                return true;
            }
            catch (Exception ex)
            {
                foreach (var l in createdListeners)
                {
                    try { l.Stop(); } catch { }
                }
                logMessage = $"Failed to start {ServerDisplayName} on port {port}: {ex.Message}";
                StopInternal();
                return false;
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
            string? logMessage = null;
            string? updatedLanUrl = null;
            bool rebound = false;

            lock (_lifecycleLock)
            {
                var ep = _endpoint;
                if (_disposed || !_isRunning || !ep.AllowLanAccess)
                    return;

                var nextIp = DetectPreferredLanIpv4();
                if (string.Equals(ep.LanIpAddress, nextIp, StringComparison.Ordinal))
                    return;

                string currentToken;
                bool currentRequireAuth;
                lock (_lock)
                {
                    currentToken = _accessToken;
                    currentRequireAuth = _requireAuthToken;
                }

                // Rebind atomically under _lifecycleLock so Dispose()/Stop() cannot race with restart
                rebound = StartLocked(ep.Port, allowLan: true, accessToken: currentToken, requireAuthToken: currentRequireAuth, out logMessage);
                if (rebound)
                {
                    updatedLanUrl = DisplayLanSubscriptionUrl;
                }
            }

            if (logMessage != null)
                OnLog?.Invoke(logMessage);
            if (rebound && !string.IsNullOrEmpty(updatedLanUrl))
                OnLog?.Invoke($"{ServerDisplayName} private LAN IP updated: {updatedLanUrl}");
            OnNetworkChanged?.Invoke();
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
            var listeners = _listeners.ToList();
            var tasks = _listenTasks.ToList();

            _cts = null;
            _listeners.Clear();
            _listenTasks.Clear();

            try { cts?.Cancel(); } catch { }

            foreach (var listener in listeners)
            {
                try { listener.Stop(); } catch { }
            }

            if (tasks.Count > 0)
            {
                try { Task.WaitAll(tasks.ToArray(), 500); } catch { }
            }

            try { cts?.Dispose(); } catch { }
        }

        private async Task ListenLoopAsync(TcpListener listener, SemaphoreSlim clientGate, CancellationToken ct)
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

                // Enforce strict bounded concurrency at the accept boundary with zero idle worker tasks.
                if (!clientGate.Wait(0))
                {
                    try { client.Dispose(); } catch { }
                    continue;
                }

                _ = HandleClientWithGateAsync(client, clientGate, ct);
            }
        }

        private async Task HandleClientWithGateAsync(TcpClient client, SemaphoreSlim gate, CancellationToken serverCt)
        {
            try
            {
                await HandleClientAsync(client, serverCt).ConfigureAwait(false);
            }
            catch
            {
                // Ignore transient client disconnect / malformed request / server shutdown
            }
            finally
            {
                try { gate.Release(); } catch (ObjectDisposedException) { }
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

                    if (path == "/status")
                    {
                        int count;
                        DateTime? lastUpdatedUtc;
                        string profileTitle;
                        lock (_lock)
                        {
                            count = _configCount;
                            lastUpdatedUtc = _lastUpdatedUtc;
                            profileTitle = _profileTitle;
                        }

                        var statusJson = JsonSerializer.Serialize(new
                        {
                            count,
                            lastUpdatedUtc,
                            allowLanAccess = AllowLanAccess,
                            subscriptionUrl = DisplaySubscriptionUrl,
                            lanSubscriptionUrl = DisplayLanSubscriptionUrl
                        });
                        var bodyBytes = Encoding.UTF8.GetBytes(statusJson);
                        await WriteHeaderAsync(stream, "application/json; charset=utf-8", bodyBytes.Length, profileTitle, writeCts.Token).ConfigureAwait(false);
                        if (method != "HEAD" && bodyBytes.Length > 0)
                        {
                            await stream.WriteAsync(bodyBytes, writeCts.Token).ConfigureAwait(false);
                        }
                        await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
                        return;
                    }

                    if (path != "/raw" && path != "" && path != "/sub")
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

                    byte[] payloadBytes;
                    bool isCompressed;
                    int rawByteLength;
                    string title;
                    lock (_lock)
                    {
                        payloadBytes = _payloadBytes;
                        isCompressed = _isCompressed;
                        rawByteLength = _rawByteLength;
                        title = _profileTitle;
                    }

                    bool isRaw = path == "/raw";
                    long contentLength = isRaw
                        ? rawByteLength
                        : (rawByteLength == 0 ? 0 : ((long)(rawByteLength + 2) / 3) * 4);

                    await WriteHeaderAsync(stream, "text/plain; charset=utf-8", contentLength, title, writeCts.Token).ConfigureAwait(false);

                    if (method != "HEAD" && rawByteLength > 0 && payloadBytes.Length > 0)
                    {
                        if (isRaw)
                        {
                            if (!isCompressed)
                            {
                                await stream.WriteAsync(payloadBytes, writeCts.Token).ConfigureAwait(false);
                            }
                            else
                            {
                                using var src = new MemoryStream(payloadBytes, writable: false);
                                using var gz = new GZipStream(src, CompressionMode.Decompress);
                                await CopyStreamPooledAsync(gz, stream, writeCts.Token).ConfigureAwait(false);
                            }
                        }
                        else
                        {
                            using var src = new MemoryStream(payloadBytes, writable: false);
                            if (isCompressed)
                            {
                                using var gz = new GZipStream(src, CompressionMode.Decompress);
                                await WriteBase64StreamAsync(gz, stream, writeCts.Token).ConfigureAwait(false);
                            }
                            else
                            {
                                await WriteBase64StreamAsync(src, stream, writeCts.Token).ConfigureAwait(false);
                            }
                        }
                    }

                    await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore transient client disconnect / malformed request / server shutdown
                }
            }
        }

        private static async Task WriteHeaderAsync(
            NetworkStream stream,
            string contentType,
            long contentLength,
            string profileTitle,
            CancellationToken ct)
        {
            var headerText =
                "HTTP/1.1 200 OK\r\n" +
                $"Content-Type: {contentType}\r\n" +
                $"Content-Length: {contentLength}\r\n" +
                $"Profile-Title: {profileTitle}\r\n" +
                "Cache-Control: no-store\r\n" +
                "X-Content-Type-Options: nosniff\r\n" +
                "Connection: close\r\n\r\n";

            var headerBytes = Encoding.ASCII.GetBytes(headerText);
            await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        }

        private static async Task CopyStreamPooledAsync(Stream source, Stream destination, CancellationToken ct)
        {
            const int BufferSize = 16384;
            var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
            try
            {
                while (true)
                {
                    int read = await source.ReadAsync(buffer.AsMemory(0, BufferSize), ct).ConfigureAwait(false);
                    if (read <= 0) break;
                    await destination.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private static async Task WriteBase64StreamAsync(Stream source, Stream destination, CancellationToken ct)
        {
            const int RawChunkSize = 12288; // Exact multiple of 3 -> 16384 base64 bytes
            Debug.Assert(RawChunkSize % 3 == 0);
            const int B64ChunkSize = 16384;
            var rawBuf = ArrayPool<byte>.Shared.Rent(RawChunkSize);
            var b64Buf = ArrayPool<byte>.Shared.Rent(B64ChunkSize);
            try
            {
                while (true)
                {
                    int filled = 0;
                    while (filled < RawChunkSize)
                    {
                        int n = await source.ReadAsync(rawBuf.AsMemory(filled, RawChunkSize - filled), ct).ConfigureAwait(false);
                        if (n <= 0) break;
                        filled += n;
                    }

                    if (filled == 0)
                        break;

                    bool isFinal = filled < RawChunkSize;
                    Base64.EncodeToUtf8(rawBuf.AsSpan(0, filled), b64Buf, out _, out int written, isFinalBlock: isFinal);
                    if (written > 0)
                    {
                        await destination.WriteAsync(b64Buf.AsMemory(0, written), ct).ConfigureAwait(false);
                    }

                    if (isFinal)
                        break;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rawBuf);
                ArrayPool<byte>.Shared.Return(b64Buf);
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

            Span<byte> providedHash = stackalloc byte[32];
            Span<byte> expectedHash = stackalloc byte[32];
            SHA256.HashData(Encoding.UTF8.GetBytes(provided), providedHash);
            SHA256.HashData(expectedBytes, expectedHash);
            return CryptographicOperations.FixedTimeEquals(providedHash, expectedHash);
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

                if (totalRead >= MaxHeaderBytes)
                {
                    // Reject oversized/unterminated HTTP request headers instead of parsing truncated input
                    return null;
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
                try { _clientGate.Dispose(); } catch { }
            }

            lock (_lock)
            {
                _payloadBytes = Array.Empty<byte>();
                _isCompressed = false;
                _rawByteLength = 0;
            }
        }
    }
}
