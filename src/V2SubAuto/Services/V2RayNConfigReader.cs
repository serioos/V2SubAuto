using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using Microsoft.Data.Sqlite;

namespace V2SubAuto.Services
{
    public sealed class V2RayNFolderValidation
    {
        public bool IsValid { get; init; }
        public bool DirectoryExists { get; init; }
        public bool HasGuiNDb { get; init; }
        public bool HasGuiNConfig { get; init; }
        public string Message { get; init; } = string.Empty;
    }

    public sealed class V2RayNGroupLoadResult
    {
        public bool Success { get; init; }
        public bool IsTransientError { get; init; }
        public string ErrorMessage { get; init; } = string.Empty;
        public string ResolvedGroupName { get; init; } = string.Empty;
        public int ConfigCount { get; init; }
        public int SkippedCount { get; init; }
        public string RawContent { get; init; } = string.Empty;
        public string Base64Content { get; init; } = string.Empty;
    }

    /// <summary>
    /// Reads V2RayN's guiNDB.db (SQLite) and guiNConfig.json safely via read-only snapshot copies
    /// and converts all profiles in a selected subscription group to standard share URIs.
    /// Supports both V2RayN v6/v7 and v7.19+/v8 database schemas.
    /// </summary>
    public static class V2RayNConfigReader
    {
        public const string DbFileName = "guiNDB.db";
        public const string ConfigFileName = "guiNConfig.json";

        private static readonly JsonSerializerOptions CompactJsonOptions = new()
        {
            WriteIndented = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        public static V2RayNFolderValidation ValidateFolder(string? folderPath)
        {
            if (string.IsNullOrWhiteSpace(folderPath))
            {
                return new V2RayNFolderValidation
                {
                    IsValid = false,
                    Message = "Please select the V2RayN config folder containing guiNDB.db and guiNConfig.json."
                };
            }

            var trimmed = folderPath.Trim();
            if (!Directory.Exists(trimmed))
            {
                return new V2RayNFolderValidation
                {
                    IsValid = false,
                    DirectoryExists = false,
                    Message = "Selected folder does not exist."
                };
            }

            bool hasDb = File.Exists(Path.Combine(trimmed, DbFileName));
            bool hasConfig = File.Exists(Path.Combine(trimmed, ConfigFileName));

            if (hasDb && hasConfig)
            {
                return new V2RayNFolderValidation
                {
                    IsValid = true,
                    DirectoryExists = true,
                    HasGuiNDb = true,
                    HasGuiNConfig = true,
                    Message = "Valid V2RayN config folder (guiNDB.db and guiNConfig.json found)."
                };
            }

            var missing = new List<string>();
            if (!hasDb) missing.Add(DbFileName);
            if (!hasConfig) missing.Add(ConfigFileName);

            return new V2RayNFolderValidation
            {
                IsValid = false,
                DirectoryExists = true,
                HasGuiNDb = hasDb,
                HasGuiNConfig = hasConfig,
                Message = $"Missing required file(s): {string.Join(" and ", missing)}."
            };
        }

        public static List<string> GetSubscriptionGroups(string folderPath)
        {
            var validation = ValidateFolder(folderPath);
            if (!validation.IsValid)
                return new List<string>();

            var groups = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                WithDbSnapshot(folderPath.Trim(), conn =>
                {
                    foreach (var sub in ReadSubItems(conn, folderPath.Trim()))
                    {
                        if (!string.IsNullOrWhiteSpace(sub.Remarks) && seen.Add(sub.Remarks))
                        {
                            groups.Add(sub.Remarks);
                        }
                    }
                });
            }
            catch
            {
                // Fall back to empty list if DB is temporarily unreadable
            }

            return groups;
        }

        public static V2RayNGroupLoadResult LoadGroupConfigs(string folderPath, string groupName)
        {
            var validation = ValidateFolder(folderPath);
            if (!validation.IsValid)
            {
                return new V2RayNGroupLoadResult
                {
                    Success = false,
                    ErrorMessage = validation.Message
                };
            }

            var trimmedFolder = folderPath.Trim();
            var trimmedGroup = (groupName ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(trimmedGroup))
            {
                return new V2RayNGroupLoadResult
                {
                    Success = false,
                    ErrorMessage = "No V2RayN subscription group name is configured."
                };
            }

            try
            {
                V2RayNGroupLoadResult? result = null;
                WithDbSnapshot(trimmedFolder, conn =>
                {
                    var subItems = ReadSubItems(conn, trimmedFolder);
                    var matchedSub = subItems.FirstOrDefault(s =>
                        string.Equals(s.Remarks, trimmedGroup, StringComparison.OrdinalIgnoreCase))
                        ?? subItems.FirstOrDefault(s =>
                            string.Equals(s.Id, trimmedGroup, StringComparison.OrdinalIgnoreCase));

                    if (matchedSub == null)
                    {
                        var available = subItems
                            .Select(s => s.Remarks)
                            .Where(r => !string.IsNullOrWhiteSpace(r))
                            .Take(8)
                            .ToList();
                        var hint = available.Count > 0
                            ? $" Available groups: {string.Join(", ", available)}."
                            : string.Empty;

                        result = new V2RayNGroupLoadResult
                        {
                            Success = false,
                            ErrorMessage = $"V2RayN subscription group '{trimmedGroup}' was not found.{hint}"
                        };
                        return;
                    }

                    var profileTable = FindTableName(conn, "ProfileItem");
                    if (profileTable == null)
                    {
                        result = new V2RayNGroupLoadResult
                        {
                            Success = false,
                            ErrorMessage = "ProfileItem table was not found in guiNDB.db."
                        };
                        return;
                    }

                    var columns = GetTableColumns(conn, profileTable);
                    var subIdCol = columns.FirstOrDefault(c => c.Equals("Subid", StringComparison.OrdinalIgnoreCase))
                        ?? columns.FirstOrDefault(c => c.Equals("SubId", StringComparison.OrdinalIgnoreCase));

                    if (subIdCol == null)
                    {
                        result = new V2RayNGroupLoadResult
                        {
                            Success = false,
                            ErrorMessage = "ProfileItem table does not contain a Subid column."
                        };
                        return;
                    }

                    var sortCol = columns.FirstOrDefault(c => c.Equals("Sort", StringComparison.OrdinalIgnoreCase));
                    var orderClause = sortCol != null ? $"ORDER BY \"{sortCol}\" ASC, ROWID ASC" : "ORDER BY ROWID ASC";

                    var uris = new List<string>();
                    int skipped = 0;

                    using var cmd = conn.CreateCommand();
                    cmd.CommandText = $"SELECT * FROM \"{profileTable}\" WHERE \"{subIdCol}\" = @subId {orderClause}";
                    cmd.Parameters.AddWithValue("@subId", matchedSub.Id);

                    using var reader = cmd.ExecuteReader();
                    var rowAccessor = new RowAccessor(reader);
                    while (reader.Read())
                    {
                        var uri = ConvertProfileRowToShareUri(rowAccessor);
                        if (!string.IsNullOrWhiteSpace(uri))
                        {
                            uris.Add(uri);
                        }
                        else
                        {
                            skipped++;
                        }
                    }

                    var rawContent = string.Join("\n", uris);
                    // Base64 is streamed on demand by LocalSubscriptionServer to avoid duplicating large payloads in memory
                    var base64Content = string.Empty;

                    result = new V2RayNGroupLoadResult
                    {
                        Success = true,
                        ResolvedGroupName = string.IsNullOrWhiteSpace(matchedSub.Remarks) ? trimmedGroup : matchedSub.Remarks,
                        ConfigCount = uris.Count,
                        SkippedCount = skipped,
                        RawContent = rawContent,
                        Base64Content = base64Content
                    };
                });

                return result ?? new V2RayNGroupLoadResult
                {
                    Success = false,
                    ErrorMessage = "Unable to read V2RayN database."
                };
            }
            catch (Exception ex)
            {
                return new V2RayNGroupLoadResult
                {
                    Success = false,
                    IsTransientError = true,
                    ErrorMessage = $"Failed to read V2RayN database: {ex.Message}"
                };
            }
        }

        private sealed class SubItemEntry
        {
            public string Id { get; init; } = string.Empty;
            public string Remarks { get; init; } = string.Empty;
        }

        private static List<SubItemEntry> ReadSubItems(SqliteConnection conn, string folderPath)
        {
            var list = new List<SubItemEntry>();
            var subTable = FindTableName(conn, "SubItem");

            if (subTable != null)
            {
                var columns = GetTableColumns(conn, subTable);
                var sortCol = columns.FirstOrDefault(c => c.Equals("Sort", StringComparison.OrdinalIgnoreCase));
                var orderClause = sortCol != null ? $"ORDER BY \"{sortCol}\" ASC, ROWID ASC" : "ORDER BY ROWID ASC";

                using var cmd = conn.CreateCommand();
                cmd.CommandText = $"SELECT * FROM \"{subTable}\" {orderClause}";
                using var reader = cmd.ExecuteReader();
                var rowAccessor = new RowAccessor(reader);
                while (reader.Read())
                {
                    var id = rowAccessor.GetString("Id");
                    var remarks = rowAccessor.GetString("Remarks").Trim();
                    if (!string.IsNullOrEmpty(id))
                    {
                        list.Add(new SubItemEntry { Id = id, Remarks = remarks });
                    }
                }
            }

            // Fallback: check guiNConfig.json for older V2RayN layouts that stored subItem in JSON
            if (list.Count == 0)
            {
                try
                {
                    var configPath = Path.Combine(folderPath, ConfigFileName);
                    if (File.Exists(configPath))
                    {
                        using var fs = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        using var doc = JsonDocument.Parse(fs);
                        if (TryGetPropertyIgnoreCase(doc.RootElement, "subItem", out var subArr) &&
                            subArr.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var el in subArr.EnumerateArray())
                            {
                                if (el.ValueKind != JsonValueKind.Object) continue;
                                var id = GetJsonString(el, "id");
                                var remarks = GetJsonString(el, "remarks").Trim();
                                if (!string.IsNullOrEmpty(id))
                                {
                                    list.Add(new SubItemEntry { Id = id, Remarks = remarks });
                                }
                            }
                        }
                    }
                }
                catch
                {
                    // Non-fatal fallback error
                }
            }

            return list;
        }

        private static void WithDbSnapshot(string folderPath, Action<SqliteConnection> action)
        {
            var sourceDb = Path.Combine(folderPath, DbFileName);
            var sourceCsb = new SqliteConnectionStringBuilder
            {
                DataSource = sourceDb,
                Mode = SqliteOpenMode.ReadOnly,
                Cache = SqliteCacheMode.Private,
                Pooling = false,
                DefaultTimeout = 5
            };

            // Fast, low-memory path: query directly in read-only mode with a 512 KB page cache cap
            // instead of copying the entire SQLite database into an unmanaged :memory: database.
            try
            {
                using var directConn = new SqliteConnection(sourceCsb.ConnectionString);
                directConn.Open();
                ConfigureLowMemoryPragmas(directConn);
                action(directConn);
                return;
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode is 5 or 6 or 14) // SQLITE_BUSY, SQLITE_LOCKED, SQLITE_CANTOPEN
            {
                // Fall back to a temporary on-disk snapshot if V2RayN holds a conflicting lock
            }

            var tempDbPath = Path.Combine(Path.GetTempPath(), $"v2subauto_snap_{Guid.NewGuid():N}.db");
            try
            {
                var tempCsb = new SqliteConnectionStringBuilder
                {
                    DataSource = tempDbPath,
                    Mode = SqliteOpenMode.ReadWriteCreate,
                    Cache = SqliteCacheMode.Private,
                    Pooling = false,
                    DefaultTimeout = 5
                };

                using var snapConn = new SqliteConnection(tempCsb.ConnectionString);
                snapConn.Open();
                ConfigureLowMemoryPragmas(snapConn);

                for (int attempt = 1; ; attempt++)
                {
                    try
                    {
                        using var sourceConn = new SqliteConnection(sourceCsb.ConnectionString);
                        sourceConn.Open();
                        sourceConn.BackupDatabase(snapConn);
                        break;
                    }
                    catch (SqliteException) when (attempt < 3)
                    {
                        Thread.Sleep(150 * attempt);
                    }
                }

                action(snapConn);
            }
            finally
            {
                TryDeleteSnapshotFile(tempDbPath);
                TryDeleteSnapshotFile(tempDbPath + "-wal");
                TryDeleteSnapshotFile(tempDbPath + "-shm");
            }
        }

        private static void ConfigureLowMemoryPragmas(SqliteConnection conn)
        {
            try
            {
                using var pragma = conn.CreateCommand();
                pragma.CommandText = "PRAGMA cache_size = -512; PRAGMA temp_store = FILE;";
                pragma.ExecuteNonQuery();
            }
            catch
            {
                // Non-fatal pragma hint
            }
        }

        private static void TryDeleteSnapshotFile(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch { }
        }

        private static string? FindTableName(SqliteConnection conn, string expectedName)
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table'";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var name = reader.GetString(0);
                if (string.Equals(name, expectedName, StringComparison.OrdinalIgnoreCase))
                    return name;
            }
            return null;
        }

        private static List<string> GetTableColumns(SqliteConnection conn, string tableName)
        {
            var cols = new List<string>();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = $"PRAGMA table_info(\"{tableName}\")";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                cols.Add(reader.GetString(1));
            }
            return cols;
        }

        private static string? ConvertProfileRowToShareUri(RowAccessor row)
        {
            int configType = row.GetInt("ConfigType");
            string address = row.GetString("Address").Trim();
            int port = row.GetInt("Port");
            string remarks = row.GetString("Remarks").Trim();

            if (string.IsNullOrWhiteSpace(address) || port <= 0)
                return null;

            // V2RayN v7.19+/v8 uses Password + ProtoExtra/TransportExtra JSON; v6/v7 uses Id/Security/Flow/AlterId/Ports
            string rawPassword = row.GetString("Password");
            string rawId = row.GetString("Id");
            string password = FirstNonEmptyRaw(rawPassword, rawId);
            string username = row.GetString("Username");

            var protoExtra = TryParseJsonMap(row.GetString("ProtoExtra"));
            var transportExtra = TryParseJsonMap(row.GetString("TransportExtra"));

            string network = FirstNonEmpty(row.GetString("Network"), "tcp").Trim().ToLowerInvariant();
            if (network == "raw") network = "tcp";
            else if (network == "http") network = "h2";

            string headerType = FirstNonEmpty(
                row.GetString("HeaderType"),
                GetJsonString(transportExtra, "headerType"),
                GetJsonString(transportExtra, "xhttpMode"),
                GetJsonString(transportExtra, "grpcMode"));

            string requestHost = FirstNonEmpty(
                row.GetString("RequestHost"),
                GetJsonString(transportExtra, "host"),
                GetJsonString(transportExtra, "requestHost"),
                GetJsonString(transportExtra, "grpcAuthority"));

            string path = FirstNonEmpty(
                row.GetString("Path"),
                GetJsonString(transportExtra, "path"),
                GetJsonString(transportExtra, "serviceName"),
                GetJsonString(transportExtra, "kcpSeed"));

            string extra = FirstNonEmpty(
                row.GetString("Extra"),
                GetJsonString(transportExtra, "xhttpExtra"),
                GetJsonString(transportExtra, "extra"));

            string streamSecurity = row.GetString("StreamSecurity").Trim().ToLowerInvariant();
            string sni = row.GetString("Sni").Trim();
            string alpn = row.GetString("Alpn").Trim();
            string fingerprint = row.GetString("Fingerprint").Trim();
            string publicKey = row.GetString("PublicKey").Trim();
            string shortId = row.GetString("ShortId").Trim();
            string spiderX = row.GetString("SpiderX").Trim();
            bool allowInsecure = IsTruthy(row.GetString("AllowInsecure"));

            string legacySecurity = row.GetString("Security").Trim();
            string legacyFlow = row.GetString("Flow").Trim();
            int legacyAlterId = row.GetInt("AlterId");
            string legacyPorts = row.GetString("Ports").Trim();

            int legacyWgMtu = row.GetInt("Mtu");
            if (legacyWgMtu <= 0)
            {
                int.TryParse(shortId, NumberStyles.Integer, CultureInfo.InvariantCulture, out legacyWgMtu);
            }

            string tuicUuid = !string.IsNullOrWhiteSpace(username) ? username : rawId;
            string tuicPass = !string.IsNullOrWhiteSpace(username)
                ? password
                : FirstNonEmpty(rawPassword, legacySecurity);

            return configType switch
            {
                1 => BuildVmessUri(address, port, password, remarks,
                    GetJsonInt(protoExtra, "alterId", legacyAlterId),
                    FirstNonEmpty(GetJsonString(protoExtra, "vmessSecurity"), legacySecurity, "auto"),
                    network, headerType, requestHost, path, streamSecurity, sni, alpn, fingerprint, allowInsecure),

                3 => BuildShadowsocksUri(address, port, password, remarks,
                    FirstNonEmpty(GetJsonString(protoExtra, "ssMethod"), legacySecurity),
                    FirstNonEmpty(GetJsonString(protoExtra, "plugin"), row.GetString("Plugin"))),

                4 => BuildSocksUri(address, port, username, password, remarks),

                5 => BuildVlessUri(address, port, password, remarks,
                    FirstNonEmpty(GetJsonString(protoExtra, "vlessEncryption"), legacySecurity, "none"),
                    FirstNonEmpty(GetJsonString(protoExtra, "flow"), legacyFlow),
                    network, headerType, requestHost, path, extra,
                    streamSecurity, sni, alpn, fingerprint, publicKey, shortId, spiderX, allowInsecure),

                6 => BuildTrojanUri(address, port, password, remarks,
                    FirstNonEmpty(GetJsonString(protoExtra, "flow"), legacyFlow),
                    network, headerType, requestHost, path, extra,
                    streamSecurity, sni, alpn, fingerprint, publicKey, shortId, spiderX, allowInsecure),

                7 => BuildHysteria2Uri(address, port, password, remarks,
                    FirstNonEmpty(GetJsonString(protoExtra, "salamanderPass"), path),
                    FirstNonEmpty(GetJsonString(protoExtra, "ports"), legacyPorts),
                    FirstNonEmpty(GetJsonString(protoExtra, "hopInterval"), GetJsonString(protoExtra, "hop_interval")),
                    GetJsonString(protoExtra, "pinSHA256"),
                    sni, alpn, allowInsecure),

                8 => BuildTuicUri(address, port, tuicUuid, tuicPass, remarks,
                    FirstNonEmpty(GetJsonString(protoExtra, "congestionControl"), legacySecurity),
                    FirstNonEmpty(GetJsonString(protoExtra, "udpRelayMode"), headerType),
                    sni, alpn, allowInsecure),

                9 => BuildWireGuardUri(address, port, password, remarks,
                    FirstNonEmpty(GetJsonString(protoExtra, "wgPublicKey"), publicKey),
                    FirstNonEmpty(GetJsonString(protoExtra, "wgReserved"), path),
                    FirstNonEmpty(GetJsonString(protoExtra, "wgInterfaceAddress"), requestHost),
                    GetJsonInt(protoExtra, "wgMtu", legacyWgMtu > 0 ? legacyWgMtu : 1280)),

                10 => BuildHttpUri(address, port, username, password, remarks),

                11 => BuildAnyTlsUri(address, port, password, remarks, sni, alpn, fingerprint, allowInsecure),

                _ => null // Custom (2) / PolicyGroup (101) / ProxyChain (102) have no standard share URI
            };
        }

        private static string BuildVmessUri(
            string address, int port, string id, string remarks,
            int alterId, string security,
            string network, string headerType, string host, string path,
            string streamSecurity, string sni, string alpn, string fingerprint, bool allowInsecure)
        {
            var payload = new Dictionary<string, string>
            {
                ["v"] = "2",
                ["ps"] = remarks,
                ["add"] = address,
                ["port"] = port.ToString(CultureInfo.InvariantCulture),
                ["id"] = id,
                ["aid"] = alterId.ToString(CultureInfo.InvariantCulture),
                ["scy"] = string.IsNullOrWhiteSpace(security) ? "auto" : security,
                ["net"] = string.IsNullOrWhiteSpace(network) ? "tcp" : network,
                ["type"] = string.IsNullOrWhiteSpace(headerType) ? "none" : headerType,
                ["host"] = host,
                ["path"] = path,
                ["tls"] = string.Equals(streamSecurity, "tls", StringComparison.OrdinalIgnoreCase) ? "tls" : string.Empty,
                ["sni"] = string.Equals(streamSecurity, "tls", StringComparison.OrdinalIgnoreCase) ? sni : string.Empty,
                ["alpn"] = string.Equals(streamSecurity, "tls", StringComparison.OrdinalIgnoreCase) ? alpn : string.Empty,
                ["fp"] = string.Equals(streamSecurity, "tls", StringComparison.OrdinalIgnoreCase) ? fingerprint : string.Empty
            };
            if (allowInsecure)
            {
                payload["insecure"] = "1";
            }

            var json = JsonSerializer.Serialize(payload, CompactJsonOptions);
            return "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        }

        private static string BuildVlessUri(
            string address, int port, string uuid, string remarks,
            string encryption, string flow,
            string network, string headerType, string host, string path, string extra,
            string streamSecurity, string sni, string alpn, string fingerprint,
            string publicKey, string shortId, string spiderX, bool allowInsecure)
        {
            var query = new List<(string Key, string Value)>
            {
                ("encryption", string.IsNullOrWhiteSpace(encryption) ? "none" : encryption)
            };

            if (!string.IsNullOrWhiteSpace(flow))
                query.Add(("flow", flow));

            AppendStreamSecurityQuery(query, streamSecurity, sni, alpn, fingerprint, publicKey, shortId, spiderX, allowInsecure);
            AppendTransportQuery(query, network, headerType, host, path, extra);

            return BuildStandardUri("vless", Uri.EscapeDataString(uuid), address, port, query, remarks);
        }

        private static string BuildTrojanUri(
            string address, int port, string password, string remarks, string flow,
            string network, string headerType, string host, string path, string extra,
            string streamSecurity, string sni, string alpn, string fingerprint,
            string publicKey, string shortId, string spiderX, bool allowInsecure)
        {
            var query = new List<(string Key, string Value)>();
            if (!string.IsNullOrWhiteSpace(flow))
                query.Add(("flow", flow));
            var effectiveSecurity = string.IsNullOrWhiteSpace(streamSecurity) ? "tls" : streamSecurity;
            AppendStreamSecurityQuery(query, effectiveSecurity, sni, alpn, fingerprint, publicKey, shortId, spiderX, allowInsecure);
            AppendTransportQuery(query, network, headerType, host, path, extra);

            return BuildStandardUri("trojan", Uri.EscapeDataString(password), address, port, query, remarks);
        }

        private static string BuildShadowsocksUri(
            string address, int port, string password, string remarks,
            string method, string plugin)
        {
            if (string.IsNullOrWhiteSpace(method))
                return string.Empty;

            var userInfo = ToBase64Url($"{method}:{password}");
            var query = new List<(string Key, string Value)>();
            if (!string.IsNullOrWhiteSpace(plugin))
                query.Add(("plugin", plugin));

            return BuildStandardUri("ss", userInfo, address, port, query, remarks);
        }

        private static string BuildSocksUri(
            string address, int port, string username, string password, string remarks)
        {
            string? userInfo = null;
            if (!string.IsNullOrWhiteSpace(username) || !string.IsNullOrWhiteSpace(password))
            {
                userInfo = ToBase64Url($"{username}:{password}");
            }

            return BuildStandardUri("socks", userInfo, address, port, null, remarks);
        }

        private static string BuildHttpUri(
            string address, int port, string username, string password, string remarks)
        {
            string? userInfo = null;
            if (!string.IsNullOrWhiteSpace(username) || !string.IsNullOrWhiteSpace(password))
            {
                userInfo = $"{Uri.EscapeDataString(username)}:{Uri.EscapeDataString(password)}";
            }

            return BuildStandardUri("http", userInfo, address, port, null, remarks);
        }

        private static string BuildHysteria2Uri(
            string address, int port, string password, string remarks,
            string salamanderPass, string ports, string hopInterval, string pinSha256,
            string sni, string alpn, bool allowInsecure)
        {
            var query = new List<(string Key, string Value)>();
            if (!string.IsNullOrWhiteSpace(sni)) query.Add(("sni", sni));
            if (allowInsecure) query.Add(("insecure", "1"));
            if (!string.IsNullOrWhiteSpace(alpn)) query.Add(("alpn", alpn));
            if (!string.IsNullOrWhiteSpace(salamanderPass))
            {
                query.Add(("obfs", "salamander"));
                query.Add(("obfs-password", salamanderPass));
            }
            if (!string.IsNullOrWhiteSpace(ports)) query.Add(("mport", ports));
            if (!string.IsNullOrWhiteSpace(hopInterval)) query.Add(("hop_interval", hopInterval));
            if (!string.IsNullOrWhiteSpace(pinSha256)) query.Add(("pinSHA256", pinSha256));

            return BuildStandardUri("hysteria2", Uri.EscapeDataString(password), address, port, query, remarks);
        }

        private static string BuildTuicUri(
            string address, int port, string username, string password, string remarks,
            string congestionControl, string udpRelayMode,
            string sni, string alpn, bool allowInsecure)
        {
            string userInfo = !string.IsNullOrWhiteSpace(username)
                ? $"{Uri.EscapeDataString(username)}:{Uri.EscapeDataString(password)}"
                : Uri.EscapeDataString(password);

            var query = new List<(string Key, string Value)>();
            if (!string.IsNullOrWhiteSpace(sni)) query.Add(("sni", sni));
            if (!string.IsNullOrWhiteSpace(alpn)) query.Add(("alpn", alpn));
            if (!string.IsNullOrWhiteSpace(congestionControl)) query.Add(("congestion_control", congestionControl));
            if (!string.IsNullOrWhiteSpace(udpRelayMode)) query.Add(("udp_relay_mode", udpRelayMode));
            if (allowInsecure) query.Add(("allow_insecure", "1"));

            return BuildStandardUri("tuic", userInfo, address, port, query, remarks);
        }

        private static string BuildWireGuardUri(
            string address, int port, string privateKey, string remarks,
            string peerPublicKey, string reserved, string localAddress, int mtu)
        {
            var query = new List<(string Key, string Value)>();
            if (!string.IsNullOrWhiteSpace(peerPublicKey)) query.Add(("publickey", peerPublicKey));
            if (!string.IsNullOrWhiteSpace(reserved)) query.Add(("reserved", reserved));
            if (!string.IsNullOrWhiteSpace(localAddress)) query.Add(("address", localAddress));
            if (mtu > 0) query.Add(("mtu", mtu.ToString(CultureInfo.InvariantCulture)));

            return BuildStandardUri("wireguard", Uri.EscapeDataString(privateKey), address, port, query, remarks);
        }

        private static string BuildAnyTlsUri(
            string address, int port, string password, string remarks,
            string sni, string alpn, string fingerprint, bool allowInsecure)
        {
            var query = new List<(string Key, string Value)>();
            if (!string.IsNullOrWhiteSpace(sni)) query.Add(("sni", sni));
            if (!string.IsNullOrWhiteSpace(fingerprint)) query.Add(("fp", fingerprint));
            if (!string.IsNullOrWhiteSpace(alpn)) query.Add(("alpn", alpn));
            if (allowInsecure) query.Add(("insecure", "1"));

            return BuildStandardUri("anytls", Uri.EscapeDataString(password), address, port, query, remarks);
        }

        private static void AppendStreamSecurityQuery(
            List<(string Key, string Value)> query,
            string streamSecurity, string sni, string alpn, string fingerprint,
            string publicKey, string shortId, string spiderX, bool allowInsecure)
        {
            var sec = string.IsNullOrWhiteSpace(streamSecurity) ? "none" : streamSecurity;
            query.Add(("security", sec));

            if (sec == "tls" || sec == "reality")
            {
                if (!string.IsNullOrWhiteSpace(sni)) query.Add(("sni", sni));
                if (!string.IsNullOrWhiteSpace(fingerprint)) query.Add(("fp", fingerprint));
                if (!string.IsNullOrWhiteSpace(alpn)) query.Add(("alpn", alpn));
                if (allowInsecure) query.Add(("allowInsecure", "1"));
            }

            if (sec == "reality")
            {
                if (!string.IsNullOrWhiteSpace(publicKey)) query.Add(("pbk", publicKey));
                if (!string.IsNullOrWhiteSpace(shortId)) query.Add(("sid", shortId));
                if (!string.IsNullOrWhiteSpace(spiderX)) query.Add(("spx", spiderX));
            }
        }

        private static void AppendTransportQuery(
            List<(string Key, string Value)> query,
            string network, string headerType, string host, string path, string extra)
        {
            var net = string.IsNullOrWhiteSpace(network) ? "tcp" : network;
            query.Add(("type", net));

            switch (net)
            {
                case "tcp":
                    if (!string.IsNullOrWhiteSpace(headerType) && !headerType.Equals("none", StringComparison.OrdinalIgnoreCase))
                        query.Add(("headerType", headerType));
                    if (!string.IsNullOrWhiteSpace(host)) query.Add(("host", host));
                    if (!string.IsNullOrWhiteSpace(path)) query.Add(("path", path));
                    break;

                case "kcp":
                    if (!string.IsNullOrWhiteSpace(headerType) && !headerType.Equals("none", StringComparison.OrdinalIgnoreCase))
                        query.Add(("headerType", headerType));
                    if (!string.IsNullOrWhiteSpace(path)) query.Add(("seed", path));
                    break;

                case "grpc":
                    if (!string.IsNullOrWhiteSpace(path)) query.Add(("serviceName", path));
                    if (!string.IsNullOrWhiteSpace(host)) query.Add(("authority", host));
                    if (!string.IsNullOrWhiteSpace(headerType)) query.Add(("mode", headerType));
                    break;

                case "xhttp":
                case "splithttp":
                    if (!string.IsNullOrWhiteSpace(host)) query.Add(("host", host));
                    if (!string.IsNullOrWhiteSpace(path)) query.Add(("path", path));
                    if (!string.IsNullOrWhiteSpace(headerType)) query.Add(("mode", headerType));
                    if (!string.IsNullOrWhiteSpace(extra)) query.Add(("extra", extra));
                    break;

                default: // ws, h2, httpupgrade, etc.
                    if (!string.IsNullOrWhiteSpace(host)) query.Add(("host", host));
                    if (!string.IsNullOrWhiteSpace(path)) query.Add(("path", path));
                    break;
            }
        }

        private static string BuildStandardUri(
            string scheme, string? encodedUserInfo, string address, int port,
            List<(string Key, string Value)>? query, string remarks)
        {
            var hostFormatted = address.Contains(':') && !address.StartsWith('[')
                ? $"[{address}]"
                : address;

            var sb = new StringBuilder();
            sb.Append(scheme).Append("://");
            if (!string.IsNullOrEmpty(encodedUserInfo))
                sb.Append(encodedUserInfo).Append('@');
            sb.Append(hostFormatted).Append(':').Append(port.ToString(CultureInfo.InvariantCulture));

            if (query != null && query.Count > 0)
            {
                sb.Append('?');
                for (int i = 0; i < query.Count; i++)
                {
                    if (i > 0) sb.Append('&');
                    sb.Append(Uri.EscapeDataString(query[i].Key));
                    sb.Append('=');
                    sb.Append(Uri.EscapeDataString(query[i].Value));
                }
            }

            if (!string.IsNullOrWhiteSpace(remarks))
            {
                sb.Append('#').Append(Uri.EscapeDataString(remarks));
            }

            return sb.ToString();
        }

        private readonly struct RowAccessor
        {
            private readonly SqliteDataReader _reader;
            private readonly Dictionary<string, int> _ordinals;

            public RowAccessor(SqliteDataReader reader)
            {
                _reader = reader;
                _ordinals = new Dictionary<string, int>(reader.FieldCount, StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < reader.FieldCount; i++)
                {
                    _ordinals[reader.GetName(i)] = i;
                }
            }

            public string GetString(string key)
            {
                if (!_ordinals.TryGetValue(key, out int ord) || _reader.IsDBNull(ord))
                    return string.Empty;
                return Convert.ToString(_reader.GetValue(ord), CultureInfo.InvariantCulture) ?? string.Empty;
            }

            public int GetInt(string key)
            {
                if (!_ordinals.TryGetValue(key, out int ord) || _reader.IsDBNull(ord))
                    return 0;
                var val = _reader.GetValue(ord);
                try
                {
                    return Convert.ToInt32(val, CultureInfo.InvariantCulture);
                }
                catch
                {
                    return int.TryParse(Convert.ToString(val, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
                        ? parsed
                        : 0;
                }
            }
        }

        private static string ToBase64Url(string text)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(text))
                .Replace('+', '-')
                .Replace('/', '_')
                .TrimEnd('=');
        }

        private static Dictionary<string, string>? TryParseJsonMap(string json)
        {
            if (string.IsNullOrWhiteSpace(json))
                return null;
            try
            {
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                    return null;

                var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    map[prop.Name] = prop.Value.ValueKind switch
                    {
                        JsonValueKind.String => prop.Value.GetString() ?? string.Empty,
                        JsonValueKind.Number => prop.Value.GetRawText(),
                        JsonValueKind.True => "true",
                        JsonValueKind.False => "false",
                        JsonValueKind.Object or JsonValueKind.Array => prop.Value.GetRawText(),
                        _ => string.Empty
                    };
                }
                return map;
            }
            catch
            {
                return null;
            }
        }

        private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
        {
            if (obj.ValueKind == JsonValueKind.Object)
            {
                if (obj.TryGetProperty(name, out value))
                    return true;
                foreach (var prop in obj.EnumerateObject())
                {
                    if (prop.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                    {
                        value = prop.Value;
                        return true;
                    }
                }
            }
            value = default;
            return false;
        }

        private static string GetJsonString(JsonElement obj, string name)
        {
            if (!TryGetPropertyIgnoreCase(obj, name, out var val))
                return string.Empty;
            return val.ValueKind switch
            {
                JsonValueKind.String => val.GetString() ?? string.Empty,
                JsonValueKind.Number => val.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                JsonValueKind.Object or JsonValueKind.Array => val.GetRawText(),
                _ => string.Empty
            };
        }

        private static string GetJsonString(Dictionary<string, string>? map, string name)
        {
            return map != null && map.TryGetValue(name, out var val) ? val : string.Empty;
        }

        private static int GetJsonInt(Dictionary<string, string>? map, string name, int fallback)
        {
            if (map != null && map.TryGetValue(name, out var val) &&
                int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
            {
                return parsed;
            }
            return fallback;
        }

        private static string FirstNonEmpty(params string[] values)
        {
            foreach (var v in values)
            {
                if (!string.IsNullOrWhiteSpace(v))
                    return v.Trim();
            }
            return string.Empty;
        }

        private static string FirstNonEmptyRaw(params string[] values)
        {
            foreach (var v in values)
            {
                if (!string.IsNullOrEmpty(v))
                    return v;
            }
            return string.Empty;
        }

        private static bool IsTruthy(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return false;
            var v = value.Trim();
            return v.Equals("true", StringComparison.OrdinalIgnoreCase) || v == "1";
        }
    }
}
