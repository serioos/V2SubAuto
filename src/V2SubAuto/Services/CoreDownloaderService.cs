using System;
using System.Buffers;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace V2SubAuto.Services
{
    /// <summary>
    /// Downloads the latest official Windows x64 Xray-core and sing-box binaries from GitHub Releases
    /// with mandatory SHA-256 integrity verification and bounded download/extraction limits.
    /// </summary>
    public static class CoreDownloaderService
    {
        private const long MaxArchiveDownloadBytes = 150L * 1024 * 1024; // 150 MB
        private const long MaxExtractedBinaryBytes = 200L * 1024 * 1024; // 200 MB
        private const int MaxChecksumDownloadBytes = 1 * 1024 * 1024; // 1 MB
        private static readonly Regex Sha256HexRegex = new(@"^[0-9a-fA-F]{64}$", RegexOptions.Compiled);
        private static readonly Regex DgstSha256Regex = new(@"SHA2-256\s*=\s*([0-9a-fA-F]{64})", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        public static async Task<(bool XrayOk, bool SingboxOk)> DownloadLatestCoresAsync(
            string xrayTargetPath,
            string singboxTargetPath,
            Action<string> log,
            CancellationToken ct,
            bool useSystemProxy = false)
        {
            using var handler = new SocketsHttpHandler();
            DownloadProxyHelper.Configure(handler, useSystemProxy);
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(3) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("V2SubAuto/1.0");

            var xrayTask = DownloadCoreAsync(
                http,
                "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
                name => name.Equals("Xray-windows-64.zip", StringComparison.OrdinalIgnoreCase),
                "xray.exe",
                xrayTargetPath,
                log,
                ct);

            var singboxTask = DownloadCoreAsync(
                http,
                "https://api.github.com/repos/SagerNet/sing-box/releases/latest",
                name => name.EndsWith("-windows-amd64.zip", StringComparison.OrdinalIgnoreCase)
                    && !name.Contains("legacy", StringComparison.OrdinalIgnoreCase)
                    && !name.Contains("fips", StringComparison.OrdinalIgnoreCase),
                "sing-box.exe",
                singboxTargetPath,
                log,
                ct);

            await Task.WhenAll(xrayTask, singboxTask).ConfigureAwait(false);
            return (xrayTask.Result, singboxTask.Result);
        }

        private static async Task<bool> DownloadCoreAsync(
            HttpClient http,
            string releaseApiUrl,
            Func<string, bool> assetMatch,
            string exeFileName,
            string targetExePath,
            Action<string> log,
            CancellationToken ct)
        {
            string? tempZip = null;
            string? tempExe = null;
            try
            {
                if (string.IsNullOrWhiteSpace(targetExePath))
                {
                    log($"Target path for {exeFileName} is empty.");
                    return false;
                }

                log($"Checking latest release for {exeFileName}...");
                string json;
                using (var apiResp = await http.GetAsync(releaseApiUrl, ct).ConfigureAwait(false))
                {
                    if (apiResp.StatusCode == HttpStatusCode.Forbidden || apiResp.StatusCode == HttpStatusCode.TooManyRequests)
                    {
                        log($"GitHub API rate limit reached while checking {exeFileName} (HTTP {(int)apiResp.StatusCode}). Try again later or toggle 'Fetch configs & core downloads through system proxy / VPN'.");
                        return false;
                    }
                    apiResp.EnsureSuccessStatusCode();
                    json = await apiResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                }

                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                string releaseTag = root.TryGetProperty("tag_name", out var tagProp) && tagProp.ValueKind == JsonValueKind.String
                    ? tagProp.GetString() ?? "unknown"
                    : "unknown";

                string? assetName = null;
                string? downloadUrl = null;
                string? expectedSha256 = null;

                if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
                {
                    foreach (var asset in assets.EnumerateArray())
                    {
                        if (!asset.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String)
                            continue;

                        var name = nameProp.GetString() ?? string.Empty;
                        if (assetMatch(name) &&
                            asset.TryGetProperty("browser_download_url", out var urlProp) &&
                            urlProp.ValueKind == JsonValueKind.String)
                        {
                            assetName = name;
                            downloadUrl = urlProp.GetString();
                            expectedSha256 = TryExtractApiDigest(asset);
                            break;
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(assetName) && string.IsNullOrWhiteSpace(expectedSha256))
                    {
                        expectedSha256 = await TryFetchCompanionChecksumAsync(http, assets, assetName, ct).ConfigureAwait(false);
                    }
                }

                if (string.IsNullOrWhiteSpace(downloadUrl) || string.IsNullOrWhiteSpace(assetName))
                {
                    log($"Could not find Windows x64 archive for {exeFileName} in release {releaseTag}.");
                    return false;
                }

                if (!IsAllowedHttpsUrl(downloadUrl))
                {
                    log($"Refusing to download {assetName}: non-HTTPS or invalid download URL.");
                    return false;
                }

                if (string.IsNullOrWhiteSpace(expectedSha256))
                {
                    log($"Refusing to install {exeFileName} ({releaseTag} / {assetName}): no upstream SHA-256 digest was published for verification.");
                    return false;
                }

                log($"Downloading {assetName} ({releaseTag})...");
                tempZip = Path.Combine(Path.GetTempPath(), $"v2subauto_{Guid.NewGuid():N}.zip");
                string actualSha256;
                using (var resp = await http.GetAsync(downloadUrl, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
                {
                    resp.EnsureSuccessStatusCode();
                    if (resp.Content.Headers.ContentLength > MaxArchiveDownloadBytes)
                    {
                        log($"Aborted download of {assetName}: archive exceeds {MaxArchiveDownloadBytes / (1024 * 1024)} MB safety limit.");
                        return false;
                    }

                    await using var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                    await using var fs = File.Create(tempZip);
                    using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

                    var buffer = ArrayPool<byte>.Shared.Rent(81920);
                    try
                    {
                        long totalBytes = 0;
                        while (true)
                        {
                            int read = await netStream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                            if (read <= 0) break;

                            totalBytes += read;
                            if (totalBytes > MaxArchiveDownloadBytes)
                            {
                                log($"Aborted download of {assetName}: streamed size exceeded {MaxArchiveDownloadBytes / (1024 * 1024)} MB safety limit.");
                                return false;
                            }

                            sha.AppendData(buffer, 0, read);
                            await fs.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(buffer);
                    }

                    actualSha256 = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
                }

                if (!string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    log($"SHA-256 verification FAILED for {assetName} ({releaseTag}). Expected {expectedSha256}, got {actualSha256}. Installation aborted.");
                    return false;
                }

                log($"Verified SHA-256 for {assetName} ({releaseTag}): {actualSha256}");

                var fullTargetPath = Path.GetFullPath(targetExePath);
                var targetDir = Path.GetDirectoryName(fullTargetPath);
                if (!string.IsNullOrWhiteSpace(targetDir))
                {
                    Directory.CreateDirectory(targetDir);
                }

                using var archive = ZipFile.OpenRead(tempZip);
                var entry = archive.Entries.FirstOrDefault(e =>
                    e.Name.Equals(exeFileName, StringComparison.OrdinalIgnoreCase));
                if (entry == null)
                {
                    log($"{exeFileName} was not found inside the downloaded archive.");
                    return false;
                }

                if (entry.Length > MaxExtractedBinaryBytes)
                {
                    log($"Aborted extraction of {exeFileName}: uncompressed size ({entry.Length} bytes) exceeds {MaxExtractedBinaryBytes / (1024 * 1024)} MB limit.");
                    return false;
                }

                // Extract with bounded byte copy to a staging file in the same directory and atomically swap
                tempExe = fullTargetPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                await using (var entryStream = entry.Open())
                await using (var outFs = File.Create(tempExe))
                {
                    var copyBuf = ArrayPool<byte>.Shared.Rent(81920);
                    try
                    {
                        long extracted = 0;
                        while (true)
                        {
                            int read = await entryStream.ReadAsync(copyBuf.AsMemory(0, copyBuf.Length), ct).ConfigureAwait(false);
                            if (read <= 0) break;

                            extracted += read;
                            if (extracted > MaxExtractedBinaryBytes)
                            {
                                log($"Aborted extraction of {exeFileName}: extracted size exceeded {MaxExtractedBinaryBytes / (1024 * 1024)} MB limit.");
                                return false;
                            }

                            await outFs.WriteAsync(copyBuf.AsMemory(0, read), ct).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(copyBuf);
                    }
                }

                File.Move(tempExe, fullTargetPath, overwrite: true);
                tempExe = null;

                log($"Installed {exeFileName} {releaseTag} -> {fullTargetPath}");
                return true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                log($"Download of {exeFileName} cancelled.");
                return false;
            }
            catch (Exception ex)
            {
                log($"Failed to download {exeFileName}: {ex.Message}");
                return false;
            }
            finally
            {
                if (tempExe != null)
                {
                    try { if (File.Exists(tempExe)) File.Delete(tempExe); } catch { }
                }
                if (tempZip != null)
                {
                    try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
                }
            }
        }

        private static string? TryExtractApiDigest(JsonElement asset)
        {
            if (asset.TryGetProperty("digest", out var digestProp) && digestProp.ValueKind == JsonValueKind.String)
            {
                var raw = digestProp.GetString()?.Trim();
                if (!string.IsNullOrEmpty(raw) && raw.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                {
                    var hex = raw.Substring("sha256:".Length).Trim();
                    if (Sha256HexRegex.IsMatch(hex))
                        return hex.ToLowerInvariant();
                }
            }

            return null;
        }

        private static async Task<string?> TryFetchCompanionChecksumAsync(
            HttpClient http,
            JsonElement assets,
            string targetAssetName,
            CancellationToken ct)
        {
            string? dgstUrl = null;
            string? sumUrl = null;

            foreach (var asset in assets.EnumerateArray())
            {
                if (!asset.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String)
                    continue;
                if (!asset.TryGetProperty("browser_download_url", out var urlProp) || urlProp.ValueKind != JsonValueKind.String)
                    continue;

                var name = nameProp.GetString() ?? string.Empty;
                var url = urlProp.GetString();
                if (string.IsNullOrWhiteSpace(url))
                    continue;

                if (name.Equals(targetAssetName + ".dgst", StringComparison.OrdinalIgnoreCase))
                {
                    dgstUrl = url;
                    break;
                }

                if (sumUrl == null &&
                    (name.Contains("sha256", StringComparison.OrdinalIgnoreCase) ||
                     name.Contains("checksum", StringComparison.OrdinalIgnoreCase)) &&
                    !name.EndsWith(".sig", StringComparison.OrdinalIgnoreCase) &&
                    !name.EndsWith(".asc", StringComparison.OrdinalIgnoreCase))
                {
                    sumUrl = url;
                }
            }

            if (dgstUrl != null && IsAllowedHttpsUrl(dgstUrl))
            {
                var text = await ReadBoundedTextAsync(http, dgstUrl, MaxChecksumDownloadBytes, ct).ConfigureAwait(false);
                if (text != null)
                {
                    var m = DgstSha256Regex.Match(text);
                    if (m.Success)
                        return m.Groups[1].Value.ToLowerInvariant();
                }
            }

            if (sumUrl != null && IsAllowedHttpsUrl(sumUrl))
            {
                var text = await ReadBoundedTextAsync(http, sumUrl, MaxChecksumDownloadBytes, ct).ConfigureAwait(false);
                if (text != null)
                {
                    var escaped = Regex.Escape(targetAssetName);
                    var m = Regex.Match(text, $@"(?m)^([0-9a-fA-F]{{64}})\s+\*?{escaped}\s*$");
                    if (m.Success)
                        return m.Groups[1].Value.ToLowerInvariant();
                }
            }

            return null;
        }

        private static bool IsAllowedHttpsUrl(string? url)
        {
            return Uri.TryCreate(url, UriKind.Absolute, out var uri)
                && uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        }

        private static async Task<string?> ReadBoundedTextAsync(HttpClient http, string url, int maxBytes, CancellationToken ct)
        {
            using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            if (resp.Content.Headers.ContentLength > maxBytes)
                return null;

            await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var ms = new MemoryStream();
            var buf = ArrayPool<byte>.Shared.Rent(8192);
            try
            {
                int total = 0;
                while (true)
                {
                    int read = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false);
                    if (read <= 0) break;
                    total += read;
                    if (total > maxBytes) return null;
                    ms.Write(buf, 0, read);
                }
                return System.Text.Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }
    }
}
