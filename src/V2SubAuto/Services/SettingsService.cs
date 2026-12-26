using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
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

        private const string DpapiMagicPrefix = "V2SA_DPAPI_V1:";
        private static readonly byte[] CacheEntropy = Encoding.UTF8.GetBytes("V2SubAuto.SubscriptionCache.v1");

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
        public bool IsPortableMode { get; }
        public string SettingsPath { get; }
        public string LastSubBase64Path { get; }
        public string LastSubRawPath { get; }

        public SettingsService()
        {
            BaseDirectory = AppContext.BaseDirectory;
            (DataDirectory, IsPortableMode) = ResolveDataDirectory(BaseDirectory);
            Directory.CreateDirectory(DataDirectory);
            SettingsPath = Path.Combine(DataDirectory, "settings.json");
            LastSubBase64Path = Path.Combine(DataDirectory, "last_sub_base64.txt");
            LastSubRawPath = Path.Combine(DataDirectory, "last_sub_raw.txt");
        }

        private static (string Dir, bool Portable) ResolveDataDirectory(string baseDir)
        {
            var localDataDir = Path.Combine(baseDir, "data");
            bool explicitPortableFlag = File.Exists(Path.Combine(baseDir, "portable.flag"));
            bool existingPortableSettings = File.Exists(Path.Combine(localDataDir, "settings.json"));

            if ((explicitPortableFlag || existingPortableSettings) && IsDirectoryWritable(localDataDir))
            {
                return (localDataDir, true);
            }

            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                var userDataDir = Path.Combine(localAppData, "V2SubAuto");
                try
                {
                    Directory.CreateDirectory(userDataDir);
                    return (userDataDir, false);
                }
                catch
                {
                    // Fall through to app-local data dir if LocalAppData is inaccessible
                }
            }

            return (localDataDir, true);
        }

        private static bool IsDirectoryWritable(string dir)
        {
            try
            {
                Directory.CreateDirectory(dir);
                var probe = Path.Combine(dir, $".write_probe_{Guid.NewGuid():N}.tmp");
                File.WriteAllText(probe, string.Empty);
                File.Delete(probe);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static string GenerateAccessToken()
        {
            var bytes = RandomNumberGenerator.GetBytes(32);
            return Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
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
                        bool needsResave = false;

                        loaded.Subscriptions = (loaded.Subscriptions ?? new())
                            .Where(x => x != null)
                            .ToList();

                        if (loaded.RefreshIntervalMinutes < 1)
                        { loaded.RefreshIntervalMinutes = defaultsRef.RefreshIntervalMinutes; needsResave = true; }
                        else if (loaded.RefreshIntervalMinutes > MaxRefreshIntervalMinutes)
                        { loaded.RefreshIntervalMinutes = MaxRefreshIntervalMinutes; needsResave = true; }

                        if (loaded.TcpingBatchSize < 1)
                        { loaded.TcpingBatchSize = defaultsRef.TcpingBatchSize; needsResave = true; }
                        else if (loaded.TcpingBatchSize > MaxTcpingBatchSize)
                        { loaded.TcpingBatchSize = MaxTcpingBatchSize; needsResave = true; }

                        if (loaded.TcpingTimeoutSeconds < 1)
                        { loaded.TcpingTimeoutSeconds = defaultsRef.TcpingTimeoutSeconds; needsResave = true; }
                        else if (loaded.TcpingTimeoutSeconds > MaxTcpingTimeoutSeconds)
                        { loaded.TcpingTimeoutSeconds = MaxTcpingTimeoutSeconds; needsResave = true; }

                        if (loaded.RealPingBatchSize < 1)
                        { loaded.RealPingBatchSize = defaultsRef.RealPingBatchSize; needsResave = true; }
                        else if (loaded.RealPingBatchSize > AppSettings.MaxRealPingBatchSize)
                        { loaded.RealPingBatchSize = AppSettings.MaxRealPingBatchSize; needsResave = true; }

                        if (loaded.RealPingTimeoutSeconds < 2)
                        { loaded.RealPingTimeoutSeconds = defaultsRef.RealPingTimeoutSeconds; needsResave = true; }
                        else if (loaded.RealPingTimeoutSeconds > MaxRealPingTimeoutSeconds)
                        { loaded.RealPingTimeoutSeconds = MaxRealPingTimeoutSeconds; needsResave = true; }

                        if (loaded.BatchDelayIntervalSeconds < 0)
                        { loaded.BatchDelayIntervalSeconds = 0; needsResave = true; }
                        else if (loaded.BatchDelayIntervalSeconds > MaxBatchDelayIntervalSeconds)
                        { loaded.BatchDelayIntervalSeconds = MaxBatchDelayIntervalSeconds; needsResave = true; }

                        if (loaded.MixedConcurrencyCount < 1)
                        { loaded.MixedConcurrencyCount = defaultsRef.MixedConcurrencyCount; needsResave = true; }
                        else if (loaded.MixedConcurrencyCount > MaxMixedConcurrencyCount)
                        { loaded.MixedConcurrencyCount = MaxMixedConcurrencyCount; needsResave = true; }

                        if (loaded.SpeedTestTimeoutSeconds < 2)
                        { loaded.SpeedTestTimeoutSeconds = defaultsRef.SpeedTestTimeoutSeconds; needsResave = true; }
                        else if (loaded.SpeedTestTimeoutSeconds > MaxSpeedTestTimeoutSeconds)
                        { loaded.SpeedTestTimeoutSeconds = MaxSpeedTestTimeoutSeconds; needsResave = true; }

                        if (double.IsNaN(loaded.MinDownloadSpeedMBps) || double.IsInfinity(loaded.MinDownloadSpeedMBps) || loaded.MinDownloadSpeedMBps < 0)
                        { loaded.MinDownloadSpeedMBps = defaultsRef.MinDownloadSpeedMBps; needsResave = true; }
                        if (loaded.MaxOutputConfigs < 0)
                        { loaded.MaxOutputConfigs = 0; needsResave = true; }
                        if (loaded.LocalServerPort < 1024 || loaded.LocalServerPort > 65535)
                        { loaded.LocalServerPort = defaultsRef.LocalServerPort; needsResave = true; }
                        if (loaded.ShareServerPort < 1024 || loaded.ShareServerPort > 65535)
                        { loaded.ShareServerPort = defaultsRef.ShareServerPort; needsResave = true; }
                        if (loaded.ShareServerPort == loaded.LocalServerPort)
                        { loaded.ShareServerPort = loaded.LocalServerPort < 65535 ? loaded.LocalServerPort + 1 : loaded.LocalServerPort - 1; needsResave = true; }

                        if (string.IsNullOrWhiteSpace(loaded.LocalServerAccessToken) || loaded.LocalServerAccessToken.Trim().Length < 16)
                        {
                            loaded.LocalServerAccessToken = GenerateAccessToken();
                            needsResave = true;
                        }
                        else
                        {
                            loaded.LocalServerAccessToken = loaded.LocalServerAccessToken.Trim();
                        }

                        if (string.IsNullOrWhiteSpace(loaded.ShareServerAccessToken) || loaded.ShareServerAccessToken.Trim().Length < 16)
                        {
                            loaded.ShareServerAccessToken = GenerateAccessToken();
                            needsResave = true;
                        }
                        else
                        {
                            loaded.ShareServerAccessToken = loaded.ShareServerAccessToken.Trim();
                        }

                        loaded.V2RayNConfigFolder = (loaded.V2RayNConfigFolder ?? string.Empty).Trim();
                        loaded.V2RayNSubscriptionGroup = (loaded.V2RayNSubscriptionGroup ?? string.Empty).Trim();
                        if (!Enum.IsDefined(typeof(SortOrderMode), loaded.OutputSortMode))
                        { loaded.OutputSortMode = defaultsRef.OutputSortMode; needsResave = true; }
                        if (!SubscriptionImportParser.TryParseHttpUrl(loaded.RealPingTestUrl, out _))
                        { loaded.RealPingTestUrl = defaultsRef.RealPingTestUrl; needsResave = true; }
                        if (!SubscriptionImportParser.TryParseHttpUrl(loaded.SpeedTestUrl, out _))
                        { loaded.SpeedTestUrl = defaultsRef.SpeedTestUrl; needsResave = true; }
                        if (string.IsNullOrWhiteSpace(loaded.XrayExecutablePath))
                        { loaded.XrayExecutablePath = defaultsRef.XrayExecutablePath; needsResave = true; }
                        if (string.IsNullOrWhiteSpace(loaded.SingboxExecutablePath))
                        { loaded.SingboxExecutablePath = defaultsRef.SingboxExecutablePath; needsResave = true; }

                        if (needsResave)
                        {
                            try { Save(loaded); } catch { }
                        }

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

            var defaults = new AppSettings
            {
                LocalServerAccessToken = GenerateAccessToken(),
                ShareServerAccessToken = GenerateAccessToken()
            };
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

            if (Path.IsPathFullyQualified(configuredPath))
                return Path.GetFullPath(configuredPath);

            // Check user-writable DataDirectory first (for updated cores when installed in a read-only folder),
            // then fall back to the bundled executable BaseDirectory.
            var dataCandidate = Path.GetFullPath(Path.Combine(DataDirectory, configuredPath));
            if (File.Exists(dataCandidate))
                return dataCandidate;

            var baseCandidate = Path.GetFullPath(Path.Combine(BaseDirectory, configuredPath));
            if (File.Exists(baseCandidate))
                return baseCandidate;

            return IsPortableMode ? baseCandidate : dataCandidate;
        }

        public string ResolveWritableCorePath(string configuredPath)
        {
            if (string.IsNullOrWhiteSpace(configuredPath))
                return string.Empty;

            if (Path.IsPathFullyQualified(configuredPath))
                return Path.GetFullPath(configuredPath);

            if (IsPortableMode)
            {
                var baseCandidate = Path.GetFullPath(Path.Combine(BaseDirectory, configuredPath));
                var baseDir = Path.GetDirectoryName(baseCandidate);
                if (!string.IsNullOrWhiteSpace(baseDir) && IsDirectoryWritable(baseDir))
                    return baseCandidate;
            }

            return Path.GetFullPath(Path.Combine(DataDirectory, configuredPath));
        }

        public void SaveLastSubscription(string rawContent, string? base64Content = null)
        {
            try
            {
                lock (_saveLock)
                {
                    Directory.CreateDirectory(DataDirectory);
                    WriteTextAtomic(LastSubRawPath, ProtectCacheText(rawContent ?? string.Empty));
                    // Remove redundant base64 cache file if present (LocalSubscriptionServer encodes base64 on the fly)
                    try
                    {
                        if (File.Exists(LastSubBase64Path))
                            File.Delete(LastSubBase64Path);
                    }
                    catch { }
                }
            }
            catch
            {
                // Non-fatal persistence error
            }
        }

        public (string Raw, string Base64) LoadLastSubscription()
        {
            lock (_saveLock)
            {
                try
                {
                    bool legacyPlaintextDetected = false;
                    var raw = ReadCacheFile(LastSubRawPath, ref legacyPlaintextDetected);
                    var b64 = string.IsNullOrWhiteSpace(raw)
                        ? ReadCacheFile(LastSubBase64Path, ref legacyPlaintextDetected)
                        : string.Empty;

                    // Transparently upgrade any legacy plaintext cache files to DPAPI-protected storage
                    if (legacyPlaintextDetected && OperatingSystem.IsWindows() &&
                        (!string.IsNullOrWhiteSpace(raw) || !string.IsNullOrWhiteSpace(b64)))
                    {
                        var effectiveRaw = !string.IsNullOrWhiteSpace(raw)
                            ? raw
                            : (NodeParser.TryDecodeBase64(b64) ?? string.Empty);
                        if (!string.IsNullOrWhiteSpace(effectiveRaw))
                        {
                            SaveLastSubscription(effectiveRaw);
                            return (effectiveRaw, string.Empty);
                        }
                    }

                    return (raw, b64);
                }
                catch
                {
                    return (string.Empty, string.Empty);
                }
            }
        }

        private static string ReadCacheFile(string path, ref bool legacyPlaintextDetected)
        {
            if (!File.Exists(path))
                return string.Empty;

            var text = File.ReadAllText(path);
            if (string.IsNullOrEmpty(text))
                return string.Empty;

            if (text.StartsWith(DpapiMagicPrefix, StringComparison.Ordinal))
            {
                return UnprotectCacheText(text);
            }

            legacyPlaintextDetected = true;
            return text;
        }

        private static string ProtectCacheText(string plaintext)
        {
            if (string.IsNullOrEmpty(plaintext) || !OperatingSystem.IsWindows())
                return plaintext;

            var plainBytes = Encoding.UTF8.GetBytes(plaintext);
            if (TryDpapiProtect(plainBytes, CacheEntropy, out var protectedBytes))
            {
                return DpapiMagicPrefix + Convert.ToBase64String(protectedBytes);
            }

            // Fail closed on Windows: never silently downgrade credential-bearing cache to plaintext
            throw new CryptographicException("Windows DPAPI protection failed for subscription cache.");
        }

        private static string UnprotectCacheText(string stored)
        {
            if (!stored.StartsWith(DpapiMagicPrefix, StringComparison.Ordinal))
                return stored;

            if (!OperatingSystem.IsWindows())
                return string.Empty;

            try
            {
                var protectedBytes = Convert.FromBase64String(stored.Substring(DpapiMagicPrefix.Length));
                if (TryDpapiUnprotect(protectedBytes, CacheEntropy, out var plainBytes))
                {
                    return Encoding.UTF8.GetString(plainBytes);
                }
            }
            catch
            {
                // Corrupt or different-user DPAPI blob
            }

            return string.Empty;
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

        // =====================================================================
        // Win32 DPAPI (CryptProtectData / CryptUnprotectData, CurrentUser scope)
        // =====================================================================
        private const uint CryptProtectUiForbidden = 0x01;

        [StructLayout(LayoutKind.Sequential)]
        private struct DATA_BLOB
        {
            public int cbData;
            public IntPtr pbData;
        }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptProtectData(
            ref DATA_BLOB pDataIn,
            string? szDataDescr,
            ref DATA_BLOB pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            out DATA_BLOB pDataOut);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptUnprotectData(
            ref DATA_BLOB pDataIn,
            IntPtr ppszDataDescr,
            ref DATA_BLOB pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            out DATA_BLOB pDataOut);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        private static bool TryDpapiProtect(byte[] data, byte[] entropy, out byte[] protectedBytes)
        {
            protectedBytes = Array.Empty<byte>();
            if (data == null || data.Length == 0)
                return false;
            var inBlob = default(DATA_BLOB);
            var entBlob = default(DATA_BLOB);
            var outBlob = default(DATA_BLOB);

            try
            {
                inBlob = AllocBlob(data);
                entBlob = AllocBlob(entropy);

                if (!CryptProtectData(ref inBlob, "V2SubAuto Subscription Cache", ref entBlob, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out outBlob))
                    return false;

                protectedBytes = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, protectedBytes, 0, outBlob.cbData);
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (inBlob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(inBlob.pbData);
                if (entBlob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(entBlob.pbData);
                if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            }
        }

        private static bool TryDpapiUnprotect(byte[] protectedBytes, byte[] entropy, out byte[] plainBytes)
        {
            plainBytes = Array.Empty<byte>();
            if (protectedBytes == null || protectedBytes.Length == 0)
                return false;
            var inBlob = default(DATA_BLOB);
            var entBlob = default(DATA_BLOB);
            var outBlob = default(DATA_BLOB);

            try
            {
                inBlob = AllocBlob(protectedBytes);
                entBlob = AllocBlob(entropy);

                if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out outBlob))
                    return false;

                plainBytes = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, plainBytes, 0, outBlob.cbData);
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (inBlob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(inBlob.pbData);
                if (entBlob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(entBlob.pbData);
                if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            }
        }

        private static DATA_BLOB AllocBlob(byte[] bytes)
        {
            var ptr = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            return new DATA_BLOB { cbData = bytes.Length, pbData = ptr };
        }
    }
}
