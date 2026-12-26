using System;
using System.IO;
using System.Threading;

namespace V2SubAuto.Services
{
    /// <summary>
    /// Dedicated Share URL service that hosts all configs from a selected V2RayN subscription group
    /// (independent of V2SubAuto's existing subscription server) and automatically refreshes
    /// whenever V2RayN's guiNDB.db or guiNConfig.json changes.
    /// </summary>
    public sealed class V2RayNShareService : IDisposable
    {
        private static readonly TimeSpan DebounceDelay = TimeSpan.FromMilliseconds(800);
        private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(10);

        private readonly object _syncLock = new();
        private readonly object _reloadLock = new();
        private readonly LocalSubscriptionServer _server;

        private FileSystemWatcher? _watcher;
        private Timer? _debounceTimer;
        private Timer? _pollTimer;

        private string _folderPath = string.Empty;
        private string _groupName = string.Empty;
        private int _port = 18081;
        private bool _allowLan;
        private string _accessToken = string.Empty;
        private string _lastRawContent = string.Empty;
        private string _lastFileStamp = string.Empty;
        private int _sharedConfigCount;
        private string _resolvedGroupName = string.Empty;
        private string _lastError = string.Empty;
        private DateTime? _lastUpdatedUtc;
        private bool _disposed;

        public int Port => _server.IsRunning ? _server.Port : _port;
        public bool AllowLanAccess => _server.IsRunning ? _server.AllowLanAccess : _allowLan;
        public bool IsRunning => _server.IsRunning;
        public string? LanIpAddress => _server.LanIpAddress;
        public string FolderPath { get { lock (_syncLock) return _folderPath; } }
        public string GroupName { get { lock (_syncLock) return _groupName; } }
        public int SharedConfigCount { get { lock (_syncLock) return _sharedConfigCount; } }
        public string ResolvedGroupName { get { lock (_syncLock) return _resolvedGroupName; } }
        public string LastError { get { lock (_syncLock) return _lastError; } }
        public DateTime? LastUpdatedUtc { get { lock (_syncLock) return _lastUpdatedUtc; } }

        public bool IsConfigured
        {
            get
            {
                lock (_syncLock)
                {
                    return !string.IsNullOrWhiteSpace(_folderPath) && !string.IsNullOrWhiteSpace(_groupName);
                }
            }
        }

        /// <summary>
        /// LAN-accessible Share URL when LAN access is explicitly enabled and a private LAN IP is bound,
        /// otherwise loopback-only Share URL (including access token).
        /// </summary>
        public bool RequireAuthToken => _server.RequireAuthToken;
        public string ShareUrl => _server.LanSubscriptionUrl ?? _server.SubscriptionUrl;
        public string LocalShareUrl => _server.SubscriptionUrl;
        public string DisplayShareUrl => _server.DisplayLanSubscriptionUrl ?? _server.DisplaySubscriptionUrl;

        public event Action<string>? OnLog;
        public event Action? OnStatusChanged;

        public V2RayNShareService()
        {
            _server = new LocalSubscriptionServer
            {
                ServerDisplayName = "Share URL server"
            };
            _server.SetProfileTitle("V2RayN Share");
            _server.OnLog += msg => OnLog?.Invoke($"[{DateTime.Now:HH:mm:ss}] {msg}");
            _server.OnNetworkChanged += () => OnStatusChanged?.Invoke();
        }

        public bool ApplyConfiguration(string? folderPath, string? groupName, int port, bool allowLan = false, string? accessToken = null, bool requireAuthToken = true)
        {
            bool serverOk;
            lock (_syncLock)
            {
                if (_disposed) return false;

                _folderPath = (folderPath ?? string.Empty).Trim();
                _groupName = (groupName ?? string.Empty).Trim();
                _port = port;
                _allowLan = allowLan;
                if (!string.IsNullOrWhiteSpace(accessToken))
                {
                    _accessToken = accessToken.Trim();
                }
                else if (string.IsNullOrWhiteSpace(_accessToken))
                {
                    _accessToken = SettingsService.GenerateAccessToken();
                }

                _lastRawContent = string.Empty;
                _lastFileStamp = string.Empty;

                bool configured = !string.IsNullOrWhiteSpace(_folderPath) && !string.IsNullOrWhiteSpace(_groupName);
                if (!configured)
                {
                    DisposeWatchersLocked();
                    _server.Stop();
                    serverOk = true;
                }
                else
                {
                    bool needRestart = !_server.IsRunning
                        || _server.Port != port
                        || _server.AllowLanAccess != allowLan
                        || _server.RequireAuthToken != requireAuthToken
                        || (requireAuthToken && !string.Equals(_server.AccessToken, _accessToken, StringComparison.Ordinal));
                    serverOk = needRestart ? _server.Start(port, allowLan, _accessToken, requireAuthToken) : true;
                    SetupWatcherLocked();
                }
            }

            ReloadNow(forceLog: true);
            return serverOk;
        }

        public void ReloadNow(bool forceLog = false)
        {
            lock (_reloadLock)
            {
                string folder;
                string group;
                lock (_syncLock)
                {
                    if (_disposed) return;
                    folder = _folderPath;
                    group = _groupName;
                }

                if (string.IsNullOrWhiteSpace(folder) || string.IsNullOrWhiteSpace(group))
                {
                    lock (_syncLock)
                    {
                        _sharedConfigCount = 0;
                        _resolvedGroupName = string.Empty;
                        _lastError = string.Empty;
                        _lastUpdatedUtc = null;
                    }
                    _server.SetProfileTitle("V2RayN Share");
                    _server.UpdatePayload(string.Empty, string.Empty, 0, DateTime.UtcNow);
                    OnStatusChanged?.Invoke();
                    return;
                }

                var result = V2RayNConfigReader.LoadGroupConfigs(folder, group);
                if (!result.Success)
                {
                    bool errorChanged;
                    lock (_syncLock)
                    {
                        errorChanged = !string.Equals(_lastError, result.ErrorMessage, StringComparison.Ordinal);
                        _lastError = result.ErrorMessage;
                        if (!result.IsTransientError)
                        {
                            _sharedConfigCount = 0;
                            _resolvedGroupName = group;
                        }
                    }

                    // Keep serving the last known-good payload on transient DB lock/read errors
                    if (!result.IsTransientError)
                    {
                        _server.UpdatePayload(string.Empty, string.Empty, 0, DateTime.UtcNow);
                    }

                    if (forceLog || errorChanged)
                    {
                        OnLog?.Invoke($"[{DateTime.Now:HH:mm:ss}] Share URL: {result.ErrorMessage}");
                    }

                    OnStatusChanged?.Invoke();
                    return;
                }

                var nowUtc = DateTime.UtcNow;
                bool contentChanged;
                lock (_syncLock)
                {
                    if (_disposed ||
                        !string.Equals(_folderPath, folder, StringComparison.Ordinal) ||
                        !string.Equals(_groupName, group, StringComparison.Ordinal))
                    {
                        return;
                    }

                    contentChanged = !string.Equals(_lastRawContent, result.RawContent, StringComparison.Ordinal)
                                     || !string.IsNullOrEmpty(_lastError);
                    _lastRawContent = result.RawContent;
                    _lastFileStamp = ComputeFileStamp(folder);
                    _lastError = string.Empty;
                    _resolvedGroupName = result.ResolvedGroupName;
                    _sharedConfigCount = result.ConfigCount;
                    _lastUpdatedUtc = nowUtc;
                }

                _server.SetProfileTitle(result.ResolvedGroupName);
                _server.UpdatePayload(result.RawContent, result.Base64Content, result.ConfigCount, nowUtc);

                if (forceLog || contentChanged)
                {
                    var skippedNote = result.SkippedCount > 0
                        ? $" ({result.SkippedCount} non-shareable/custom entry skipped)"
                        : string.Empty;
                    OnLog?.Invoke($"[{DateTime.Now:HH:mm:ss}] Share URL refreshed: sharing {result.ConfigCount} config(s) from V2RayN group '{result.ResolvedGroupName}' at {DisplayShareUrl}{skippedNote}");
                }

                OnStatusChanged?.Invoke();
            }
        }

        private void SetupWatcherLocked()
        {
            DisposeWatchersLocked();

            if (string.IsNullOrWhiteSpace(_folderPath) || string.IsNullOrWhiteSpace(_groupName))
                return;

            if (Directory.Exists(_folderPath))
            {
                try
                {
                    var watcher = new FileSystemWatcher(_folderPath)
                    {
                        IncludeSubdirectories = false,
                        NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.CreationTime
                    };

                    watcher.Changed += OnWatchedFileEvent;
                    watcher.Created += OnWatchedFileEvent;
                    watcher.Deleted += OnWatchedFileEvent;
                    watcher.Renamed += OnWatchedFileRenamed;
                    watcher.Error += OnWatcherError;
                    watcher.EnableRaisingEvents = true;
                    _watcher = watcher;
                }
                catch (Exception ex)
                {
                    OnLog?.Invoke($"[{DateTime.Now:HH:mm:ss}] Share URL watcher warning: {ex.Message}");
                }
            }

            _debounceTimer = new Timer(_ => ReloadNow(forceLog: false), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            _pollTimer = new Timer(_ => PollForChanges(), null, PollInterval, PollInterval);
        }

        private void OnWatchedFileEvent(object sender, FileSystemEventArgs e)
        {
            if (IsRelevantV2RayNFile(e.Name))
            {
                ScheduleDebouncedReload();
            }
        }

        private void OnWatchedFileRenamed(object sender, RenamedEventArgs e)
        {
            if (IsRelevantV2RayNFile(e.Name) || IsRelevantV2RayNFile(e.OldName))
            {
                ScheduleDebouncedReload();
            }
        }

        private void OnWatcherError(object sender, ErrorEventArgs e)
        {
            lock (_syncLock)
            {
                if (_watcher != null)
                {
                    try { _watcher.EnableRaisingEvents = false; } catch { }
                    try { _watcher.Dispose(); } catch { }
                    _watcher = null;
                }
            }
            ScheduleDebouncedReload();
        }

        private static bool IsRelevantV2RayNFile(string? fileName)
        {
            if (string.IsNullOrWhiteSpace(fileName))
                return false;

            return fileName.Equals(V2RayNConfigReader.DbFileName, StringComparison.OrdinalIgnoreCase)
                || fileName.Equals(V2RayNConfigReader.DbFileName + "-wal", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals(V2RayNConfigReader.DbFileName + "-shm", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals(V2RayNConfigReader.ConfigFileName, StringComparison.OrdinalIgnoreCase);
        }

        private void ScheduleDebouncedReload()
        {
            lock (_syncLock)
            {
                if (_disposed || _debounceTimer == null) return;
                try
                {
                    _debounceTimer.Change(DebounceDelay, Timeout.InfiniteTimeSpan);
                }
                catch { }
            }
        }

        private void PollForChanges()
        {
            string folder;
            string previousStamp;
            bool needWatcherSetup = false;

            lock (_syncLock)
            {
                if (_disposed || string.IsNullOrWhiteSpace(_folderPath) || string.IsNullOrWhiteSpace(_groupName))
                    return;

                folder = _folderPath;
                previousStamp = _lastFileStamp;

                if (_watcher == null && Directory.Exists(folder))
                {
                    needWatcherSetup = true;
                }
            }

            if (needWatcherSetup)
            {
                lock (_syncLock)
                {
                    if (!_disposed && _watcher == null && Directory.Exists(_folderPath))
                    {
                        SetupWatcherLocked();
                    }
                }
            }

            var currentStamp = ComputeFileStamp(folder);
            if (!string.Equals(currentStamp, previousStamp, StringComparison.Ordinal))
            {
                ReloadNow(forceLog: false);
            }
        }

        private static string ComputeFileStamp(string folder)
        {
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
                return string.Empty;

            return string.Join("|",
                GetFileStamp(Path.Combine(folder, V2RayNConfigReader.DbFileName)),
                GetFileStamp(Path.Combine(folder, V2RayNConfigReader.DbFileName + "-wal")),
                GetFileStamp(Path.Combine(folder, V2RayNConfigReader.ConfigFileName)));
        }

        private static string GetFileStamp(string path)
        {
            try
            {
                var fi = new FileInfo(path);
                if (!fi.Exists) return "0:0";
                return $"{fi.LastWriteTimeUtc.Ticks}:{fi.Length}";
            }
            catch
            {
                return "err";
            }
        }

        private void DisposeWatchersLocked()
        {
            if (_watcher != null)
            {
                try { _watcher.EnableRaisingEvents = false; } catch { }
                try { _watcher.Dispose(); } catch { }
                _watcher = null;
            }

            if (_debounceTimer != null)
            {
                try { _debounceTimer.Dispose(); } catch { }
                _debounceTimer = null;
            }

            if (_pollTimer != null)
            {
                try { _pollTimer.Dispose(); } catch { }
                _pollTimer = null;
            }
        }

        public void Dispose()
        {
            lock (_syncLock)
            {
                if (_disposed) return;
                _disposed = true;
                DisposeWatchersLocked();
            }

            _server.Dispose();
        }
    }
}
