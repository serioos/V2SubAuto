using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Threading;
using V2SubAuto.Models;

namespace V2SubAuto.Services
{
    public sealed class SettingsService
    {
        public const int MaxRefreshIntervalMinutes = 10080; // 7 days
        public const int MaxTcpingBatchSize = 5000;
        public const int MaxTcpingTimeoutSeconds = 60;
        public const int MaxRealPingTimeoutSeconds = 60;
        public const int MaxBatchDelayIntervalSeconds = 300;
        public const int MaxMixedConcurrencyCount = 64;
        public const int MaxSpeedTestTimeoutSeconds = 120;

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            WriteIndented = true,
            PropertyNameCaseInsensitive = true,
            Converters = { new JsonStringEnumConverter() },
            TypeInfoResolver = new DefaultJsonTypeInfoResolver()
        };

        private readonly object _saveLock = new();

        public string BaseDirectory { get; }
        public string DataDirectory { get; }
        public string SettingsPath { get; }
        public string LastSubBase64Path { get; }
        public string LastSubRawPath { get; }

        public SettingsService()
        {
            BaseDirectory = AppContext.BaseDirectory;
            DataDirectory = Path.Combine(BaseDirectory, "data");
            Directory.CreateDirectory(DataDirectory);
            SettingsPath = Path.Combine(DataDirectory, "settings.json");
            LastSubBase64Path = Path.Combine(DataDirectory, "last_sub_base64.txt");
            LastSubRawPath = Path.Combine(DataDirectory, "last_sub_raw.txt");
        }

        public AppSettings Load()
        {
            bool fileExists = File.Exists(SettingsPath);
            bool shouldSaveDefaults = !fileExists;

            try
            {
                if (fileExists)
                {
                    string json = ReadAllTextWithRetry(SettingsPath);
                    var loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
                    if (loaded != null)
                    {
                        var defaultsRef = new AppSettings();
                        loaded.Subscriptions = (loaded.Subscriptions ?? new())
                            .Where(x => x != null)
                            .ToList();

                        if (loaded.RefreshIntervalMinutes < 1)
                            loaded.RefreshIntervalMinutes = defaultsRef.RefreshIntervalMinutes;
                        else if (loaded.RefreshIntervalMinutes > MaxRefreshIntervalMinutes)
                            loaded.RefreshIntervalMinutes = MaxRefreshIntervalMinutes;

                        if (loaded.TcpingBatchSize < 1)
                            loaded.TcpingBatchSize = defaultsRef.TcpingBatchSize;
                        else if (loaded.TcpingBatchSize > MaxTcpingBatchSize)
                            loaded.TcpingBatchSize = MaxTcpingBatchSize;

                        if (loaded.TcpingTimeoutSeconds < 1)
                            loaded.TcpingTimeoutSeconds = defaultsRef.TcpingTimeoutSeconds;
                        else if (loaded.TcpingTimeoutSeconds > MaxTcpingTimeoutSeconds)
                            loaded.TcpingTimeoutSeconds = MaxTcpingTimeoutSeconds;

                        if (loaded.RealPingBatchSize < 1)
                            loaded.RealPingBatchSize = defaultsRef.RealPingBatchSize;
                        else if (loaded.RealPingBatchSize > AppSettings.MaxRealPingBatchSize)
                            loaded.RealPingBatchSize = AppSettings.MaxRealPingBatchSize;

                        if (loaded.RealPingTimeoutSeconds < 2)
                            loaded.RealPingTimeoutSeconds = defaultsRef.RealPingTimeoutSeconds;
                        else if (loaded.RealPingTimeoutSeconds > MaxRealPingTimeoutSeconds)
                            loaded.RealPingTimeoutSeconds = MaxRealPingTimeoutSeconds;

                        if (loaded.BatchDelayIntervalSeconds < 0)
                            loaded.BatchDelayIntervalSeconds = 0;
                        else if (loaded.BatchDelayIntervalSeconds > MaxBatchDelayIntervalSeconds)
                            loaded.BatchDelayIntervalSeconds = MaxBatchDelayIntervalSeconds;

                        if (loaded.MixedConcurrencyCount < 1)
                            loaded.MixedConcurrencyCount = defaultsRef.MixedConcurrencyCount;
                        else if (loaded.MixedConcurrencyCount > MaxMixedConcurrencyCount)
                            loaded.MixedConcurrencyCount = MaxMixedConcurrencyCount;

                        if (loaded.SpeedTestTimeoutSeconds < 2)
                            loaded.SpeedTestTimeoutSeconds = defaultsRef.SpeedTestTimeoutSeconds;
                        else if (loaded.SpeedTestTimeoutSeconds > MaxSpeedTestTimeoutSeconds)
                            loaded.SpeedTestTimeoutSeconds = MaxSpeedTestTimeoutSeconds;

                        if (double.IsNaN(loaded.MinDownloadSpeedMBps) || double.IsInfinity(loaded.MinDownloadSpeedMBps) || loaded.MinDownloadSpeedMBps < 0)
                            loaded.MinDownloadSpeedMBps = defaultsRef.MinDownloadSpeedMBps;
                        if (loaded.MaxOutputConfigs < 0)
                            loaded.MaxOutputConfigs = 0;
                        if (loaded.LocalServerPort < 1024 || loaded.LocalServerPort > 65535)
                            loaded.LocalServerPort = defaultsRef.LocalServerPort;
                        if (loaded.ShareServerPort < 1024 || loaded.ShareServerPort > 65535)
                            loaded.ShareServerPort = defaultsRef.ShareServerPort;
                        if (loaded.ShareServerPort == loaded.LocalServerPort)
                            loaded.ShareServerPort = loaded.LocalServerPort < 65535 ? loaded.LocalServerPort + 1 : loaded.LocalServerPort - 1;
                        loaded.V2RayNConfigFolder = (loaded.V2RayNConfigFolder ?? string.Empty).Trim();
                        loaded.V2RayNSubscriptionGroup = (loaded.V2RayNSubscriptionGroup ?? string.Empty).Trim();
                        if (!Enum.IsDefined(typeof(SortOrderMode), loaded.OutputSortMode))
                            loaded.OutputSortMode = defaultsRef.OutputSortMode;
                        if (!SubscriptionImportParser.TryParseHttpUrl(loaded.RealPingTestUrl, out _))
                            loaded.RealPingTestUrl = defaultsRef.RealPingTestUrl;
                        if (!SubscriptionImportParser.TryParseHttpUrl(loaded.SpeedTestUrl, out _))
                            loaded.SpeedTestUrl = defaultsRef.SpeedTestUrl;
                        if (string.IsNullOrWhiteSpace(loaded.XrayExecutablePath))
                            loaded.XrayExecutablePath = defaultsRef.XrayExecutablePath;
                        if (string.IsNullOrWhiteSpace(loaded.SingboxExecutablePath))
                            loaded.SingboxExecutablePath = defaultsRef.SingboxExecutablePath;
                        return loaded;
                    }
                }
            }
            catch (JsonException)
            {
                // Back up corrupt settings file before replacing with defaults
                TryBackupCorruptSettings(SettingsPath);
                shouldSaveDefaults = true;
            }
            catch
            {
                // Transient I/O or permission error: use defaults in memory without overwriting existing settings.json
                shouldSaveDefaults = !fileExists;
            }

            var defaults = new AppSettings();
            if (shouldSaveDefaults)
            {
                try { Save(defaults); } catch { }
            }
            return defaults;
        }

        private static string ReadAllTextWithRetry(string path)
        {
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    return File.ReadAllText(path);
                }
                catch (IOException) when (attempt < 3)
                {
                    Thread.Sleep(50 * attempt);
                }
            }
        }

        private static void TryBackupCorruptSettings(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    var backupPath = $"{path}.corrupt.{DateTime.UtcNow:yyyyMMddHHmmss}.bak";
                    File.Copy(path, backupPath, overwrite: true);
                }
            }
            catch { }
        }

        public void Save(AppSettings settings)
        {
            lock (_saveLock)
            {
                Directory.CreateDirectory(DataDirectory);
                var json = JsonSerializer.Serialize(settings, JsonOptions);
                WriteTextAtomic(SettingsPath, json);
            }
        }

        public string ResolvePath(string configuredPath)
        {
            if (string.IsNullOrWhiteSpace(configuredPath))
                return string.Empty;

            return Path.IsPathFullyQualified(configuredPath)
                ? Path.GetFullPath(configuredPath)
                : Path.GetFullPath(Path.Combine(BaseDirectory, configuredPath));
        }

        public void SaveLastSubscription(string rawContent, string base64Content)
        {
            try
            {
                lock (_saveLock)
                {
                    Directory.CreateDirectory(DataDirectory);
                    WriteTextAtomic(LastSubRawPath, rawContent);
                    WriteTextAtomic(LastSubBase64Path, base64Content);
                }
            }
            catch
            {
                // Non-fatal persistence error
            }
        }

        public (string Raw, string Base64) LoadLastSubscription()
        {
            try
            {
                var raw = File.Exists(LastSubRawPath) ? File.ReadAllText(LastSubRawPath) : string.Empty;
                var b64 = File.Exists(LastSubBase64Path) ? File.ReadAllText(LastSubBase64Path) : string.Empty;
                return (raw, b64);
            }
            catch
            {
                return (string.Empty, string.Empty);
            }
        }

        private static void WriteTextAtomic(string targetPath, string content)
        {
            var tempPath = targetPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(tempPath, content);

                for (int attempt = 1; ; attempt++)
                {
                    try
                    {
                        File.Move(tempPath, targetPath, overwrite: true);
                        break;
                    }
                    catch (Exception ex) when (attempt < 3 && (ex is IOException || ex is UnauthorizedAccessException))
                    {
                        Thread.Sleep(25 * attempt);
                    }
                }
            }
            finally
            {
                try
                {
                    if (File.Exists(tempPath))
                        File.Delete(tempPath);
                }
                catch { }
            }
        }
    }
}
