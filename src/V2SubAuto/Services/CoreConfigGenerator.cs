using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using V2SubAuto.Models;

namespace V2SubAuto.Services
{
    public static class PortAllocator
    {
        private const int MinPort = 20000;
        private const int MaxPort = 48000;

        private static readonly object LockObj = new();
        private static readonly HashSet<int> LeasedPorts = new();
        private static int _cursor = MinPort;

        public static List<int> AllocatePorts(int count)
        {
            var allocated = new List<int>(count);
            if (count <= 0) return allocated;

            var osUsed = new HashSet<int>();
            try
            {
                var props = IPGlobalProperties.GetIPGlobalProperties();
                foreach (var ep in props.GetActiveTcpListeners()) osUsed.Add(ep.Port);
                foreach (var ep in props.GetActiveUdpListeners()) osUsed.Add(ep.Port);
                foreach (var conn in props.GetActiveTcpConnections()) osUsed.Add(conn.LocalEndPoint.Port);
            }
            catch
            {
                // Ignore OS query errors and rely on leased set + cursor
            }

            lock (LockObj)
            {
                var used = osUsed;
                used.UnionWith(LeasedPorts);

                int rangeSize = MaxPort - MinPort + 1;
                int attempts = 0;
                while (allocated.Count < count && attempts < rangeSize)
                {
                    attempts++;
                    _cursor++;
                    if (_cursor > MaxPort) _cursor = MinPort;
                    if (!used.Contains(_cursor))
                    {
                        used.Add(_cursor);
                        LeasedPorts.Add(_cursor);
                        allocated.Add(_cursor);
                    }
                }

                // If we couldn't satisfy the entire request, release partial leases
                if (allocated.Count < count)
                {
                    foreach (var p in allocated) LeasedPorts.Remove(p);
                    allocated.Clear();
                }
            }
            return allocated;
        }

        public static void ReleasePorts(IEnumerable<int>? ports)
        {
            if (ports == null) return;
            lock (LockObj)
            {
                foreach (var p in ports)
                {
                    LeasedPorts.Remove(p);
                }
            }
        }
    }

    public static class CoreConfigGenerator
    {
        private static readonly HashSet<string> ValidXrayNetworks = new(StringComparer.OrdinalIgnoreCase)
        {
            "tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp", "splithttp", "kcp"
        };

        private static readonly HashSet<string> ValidSingboxNetworks = new(StringComparer.OrdinalIgnoreCase)
        {
            "tcp", "ws", "grpc", "h2", "httpupgrade"
        };

        private static readonly HashSet<string> ValidXraySsMethods = new(StringComparer.OrdinalIgnoreCase)
        {
            "aes-128-gcm", "aes-256-gcm",
            "chacha20-poly1305", "chacha20-ietf-poly1305",
            "xchacha20-poly1305", "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
            "none", "plain"
        };

        private static readonly HashSet<string> ValidVmessSecurity = new(StringComparer.OrdinalIgnoreCase)
        {
            "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"
        };

        private static readonly HashSet<string> ValidVlessFlows = new(StringComparer.OrdinalIgnoreCase)
        {
            "", "xtls-rprx-vision", "xtls-rprx-vision-udp443"
        };

        private static readonly HashSet<string> ValidFingerprints = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"
        };

        private static readonly HashSet<string> ValidXhttpModes = new(StringComparer.OrdinalIgnoreCase)
        {
            "auto", "packet-up", "stream-up", "stream-one"
        };

        private static readonly HashSet<string> ValidKcpHeaders = new(StringComparer.OrdinalIgnoreCase)
        {
            "none", "srtp", "utp", "wechat-video", "dtls", "wireguard"
        };

        private static readonly HashSet<string> ValidTuicCongestionControls = new(StringComparer.OrdinalIgnoreCase)
        {
            "cubic", "new_reno", "bbr"
        };

        /// <summary>
        /// Returns true if the server address is a loopback, private RFC1918, link-local, or local domain.
        /// Xray-core v26.7.11+ only permits unencrypted VLESS/Trojan to private addresses.
        /// </summary>
        public static bool IsPrivateAddress(string? address)
        {
            if (string.IsNullOrWhiteSpace(address)) return false;
            var host = address.Trim();

            if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (IPAddress.TryParse(host, out var ip))
            {
                if (IPAddress.IsLoopback(ip)) return true;

                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    var b = ip.GetAddressBytes();
                    return b[0] == 10
                        || b[0] == 127
                        || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                        || (b[0] == 192 && b[1] == 168)
                        || (b[0] == 169 && b[1] == 254);
                }

                if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal) return true;
                    var b = ip.GetAddressBytes();
                    return (b[0] & 0xFE) == 0xFC; // fc00::/7 Unique Local
                }
            }

            return false;
        }

        /// <summary>
        /// Returns true if this is a public VLESS or Trojan node without TLS/Reality (or VLESS encryption),
        /// which Xray-core v26.7.11+ rejects on startup.
        /// </summary>
        public static bool IsUnencryptedVlessOrTrojan(ProxyNode n)
        {
            bool hasTransportSecurity = string.Equals(n.StreamSecurity, "tls", StringComparison.OrdinalIgnoreCase)
                || string.Equals(n.StreamSecurity, "reality", StringComparison.OrdinalIgnoreCase);

            if (hasTransportSecurity || IsPrivateAddress(n.Address))
                return false;

            if (n.Protocol == ProxyProtocol.Vless)
            {
                bool hasVlessEnc = !string.IsNullOrWhiteSpace(n.VlessEncryption)
                    && !string.Equals(n.VlessEncryption.Trim(), "none", StringComparison.OrdinalIgnoreCase);
                return !hasVlessEnc;
            }

            return n.Protocol == ProxyProtocol.Trojan;
        }

        /// <summary>
        /// Returns true if the node uses TLS with allowInsecure enabled (which Xray-core v26.2.6+ removed).
        /// </summary>
        public static bool IsInsecureTlsNode(ProxyNode n)
        {
            return string.Equals(n.StreamSecurity, "tls", StringComparison.OrdinalIgnoreCase) && n.AllowInsecure;
        }

        /// <summary>
        /// Returns true if this Shadowsocks node requires a SIP003 transport plugin that is not executed
        /// by V2SubAuto's bundled Xray/sing-box cores (and therefore must not be silently tested as plain Shadowsocks).
        /// </summary>
        public static bool IsUnsupportedShadowsocksPlugin(ProxyNode n)
        {
            return n.Protocol == ProxyProtocol.Shadowsocks && !string.IsNullOrWhiteSpace(n.SsPlugin);
        }

        /// <summary>
        /// Returns true if sing-box natively supports this node's protocol and transport.
        /// </summary>
        public static bool CanRunInSingbox(ProxyNode n)
        {
            if (n.CoreType == CoreEngineType.SingBox)
                return true;

            if (n.Protocol is not (ProxyProtocol.Vless or ProxyProtocol.Vmess or ProxyProtocol.Trojan))
                return false;

            if (string.Equals(n.StreamSecurity, "reality", StringComparison.OrdinalIgnoreCase))
                return false;

            var net = string.IsNullOrWhiteSpace(n.Network) ? "tcp" : n.Network.ToLowerInvariant();
            if (!ValidSingboxNetworks.Contains(net))
                return false;

            if (net == "tcp" && string.Equals(n.RawHeaderType, "http", StringComparison.OrdinalIgnoreCase))
                return false;

            if (n.Protocol == ProxyProtocol.Vless)
            {
                bool hasVlessEnc = !string.IsNullOrWhiteSpace(n.VlessEncryption)
                    && !string.Equals(n.VlessEncryption.Trim(), "none", StringComparison.OrdinalIgnoreCase);
                if (hasVlessEnc) return false;
            }

            return true;
        }

        /// <summary>
        /// Selects which core engine should test a node.
        /// - Routes WebSocket (ws) nodes to sing-box when sing-box is available, since Xray-core
        ///   deprecated WebSocket transport and plans to remove it in favor of XHTTP.
        /// - When AllowInsecureAndUnencrypted is enabled, routes unencrypted VLESS/Trojan and insecure TLS
        ///   nodes on sing-box-compatible transports to sing-box (which natively allows plaintext
        ///   VLESS/Trojan and tls.insecure=true).
        /// </summary>
        public static CoreEngineType ResolveCoreEngine(ProxyNode n, bool allowInsecureAndUnencrypted, bool singboxAvailable = true)
        {
            if (n.CoreType == CoreEngineType.SingBox)
                return CoreEngineType.SingBox;

            if (singboxAvailable &&
                string.Equals(n.Network, "ws", StringComparison.OrdinalIgnoreCase) &&
                CanRunInSingbox(n))
            {
                return CoreEngineType.SingBox;
            }

            if (allowInsecureAndUnencrypted &&
                (IsUnencryptedVlessOrTrojan(n) || IsInsecureTlsNode(n)) &&
                CanRunInSingbox(n))
            {
                return CoreEngineType.SingBox;
            }

            return CoreEngineType.Xray;
        }

        /// <summary>
        /// Zero-allocation structural validation used before Tcping so malformed (or disallowed unencrypted)
        /// nodes never waste sockets or crash core batches.
        /// </summary>
        public static bool IsStructurallyValid(ProxyNode n, bool allowInsecureAndUnencrypted = false, bool singboxAvailable = true)
        {
            if (string.IsNullOrWhiteSpace(n.Address) || n.Port <= 0 || n.Port > 65535)
                return false;

            if (!allowInsecureAndUnencrypted && IsUnencryptedVlessOrTrojan(n))
                return false;

            var engine = ResolveCoreEngine(n, allowInsecureAndUnencrypted, singboxAvailable);
            if (engine == CoreEngineType.Xray)
            {
                switch (n.Protocol)
                {
                    case ProxyProtocol.Vmess:
                    case ProxyProtocol.Vless:
                        if (!Guid.TryParse(n.Password, out _)) return false;
                        if (n.Protocol == ProxyProtocol.Vless && !IsValidXrayVlessEncryption(n.VlessEncryption)) return false;
                        return IsValidXrayStream(n);

                    case ProxyProtocol.Trojan:
                        if (string.IsNullOrWhiteSpace(n.Password)) return false;
                        return IsValidXrayStream(n);

                    case ProxyProtocol.Shadowsocks:
                        if (string.IsNullOrWhiteSpace(n.SsMethod) || !ValidXraySsMethods.Contains(n.SsMethod))
                            return false;
                        if (string.IsNullOrWhiteSpace(n.Password))
                            return false;
                        if (n.SsMethod.StartsWith("2022-blake3-", StringComparison.OrdinalIgnoreCase) &&
                            !IsValidSs2022Password(n.SsMethod, n.Password))
                            return false;
                        return true;

                    case ProxyProtocol.Socks:
                    case ProxyProtocol.Http:
                        return true;

                    default:
                        return false;
                }
            }
            else
            {
                switch (n.Protocol)
                {
                    case ProxyProtocol.Hysteria2:
                        return !string.IsNullOrWhiteSpace(n.Password);

                    case ProxyProtocol.Trojan:
                        return !string.IsNullOrWhiteSpace(n.Password) && IsValidSingboxTransport(n);

                    case ProxyProtocol.Tuic:
                        return Guid.TryParse(n.Username, out _);

                    case ProxyProtocol.Vless:
                    case ProxyProtocol.Vmess:
                        return Guid.TryParse(n.Password, out _) && IsValidSingboxTransport(n);

                    case ProxyProtocol.WireGuard:
                        return IsValidWgKey(n.Password) && IsValidWgKey(n.PublicKey);

                    case ProxyProtocol.AnyTls:
                        return !string.IsNullOrWhiteSpace(n.Password);

                    default:
                        return false;
                }
            }
        }

        /// <summary>
        /// Validates a VLESS "encryption" value exactly the way Xray-core's infra/conf/vless.go and
        /// Go's crypto/mlkem expect it. Rejects truncated/malformed keys, invalid padding specs, and
        /// 1184-byte ML-KEM-768 keys whose 12-bit polynomial coefficients are >= q (3329), which
        /// otherwise cause Xray to abort startup with "mlkem: invalid polynomial encoding" (or panic)
        /// and tear down the entire multi-inbound batch.
        /// </summary>
        public static bool IsValidXrayVlessEncryption(string? encryption)
        {
            var enc = string.IsNullOrWhiteSpace(encryption) ? "none" : encryption.Trim();
            if (enc.Equals("none", StringComparison.OrdinalIgnoreCase))
                return true;

            var parts = enc.Split('.');
            if (parts.Length < 4 || parts[0] != "mlkem768x25519plus")
                return false;
            if (parts[1] is not ("native" or "xorpub" or "random"))
                return false;
            if (parts[2] is not ("0rtt" or "1rtt"))
                return false;

            int i = 3;
            // Leading short tokens are optional padding/delay specs (probability-min-max)
            while (i < parts.Length && parts[i].Length < 20)
            {
                if (!IsValidVlessPaddingSpec(parts[i]))
                    return false;
                i++;
            }

            // At least one key token must remain, and every remaining token must be a valid key
            if (i >= parts.Length) return false;
            for (; i < parts.Length; i++)
            {
                var token = parts[i];
                if (token.Length < 20) return false;
                if (!TryDecodeBase64Url(token, out var rawBytes))
                    return false;

                if (rawBytes.Length == 32)
                    continue;

                if (rawBytes.Length == 1184)
                {
                    if (!IsValidMlKem768EncapsulationKey(rawBytes))
                        return false;
                    continue;
                }

                return false;
            }
            return true;
        }

        private static bool IsValidVlessPaddingSpec(string token)
        {
            var segs = token.Split('-');
            if (segs.Length != 3)
                return false;

            if (!int.TryParse(segs[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var prob) ||
                !int.TryParse(segs[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var min) ||
                !int.TryParse(segs[2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var max))
                return false;

            return prob <= 100 && min <= max;
        }

        /// <summary>
        /// Validates a FIPS 203 ML-KEM-768 encapsulation key (1184 bytes = 3 * 384-byte polynomials + 32-byte seed).
        /// Matches Go's crypto/mlkem.NewEncapsulationKey768 modulus check: every 12-bit coefficient in the
        /// first 1152 bytes must be strictly less than q = 3329, otherwise Xray fails with
        /// "mlkem: invalid polynomial encoding".
        /// </summary>
        private static bool IsValidMlKem768EncapsulationKey(byte[] key)
        {
            if (key.Length != 1184)
                return false;

            const int MlKemModulus = 3329;
            for (int offset = 0; offset < 1152; offset += 3)
            {
                int b0 = key[offset];
                int b1 = key[offset + 1];
                int b2 = key[offset + 2];
                int c0 = b0 | ((b1 & 0x0F) << 8);
                int c1 = (b1 >> 4) | (b2 << 4);
                if (c0 >= MlKemModulus || c1 >= MlKemModulus)
                    return false;
            }

            return true;
        }

        private static bool TryDecodeBase64Url(string s, out byte[] bytes)
        {
            bytes = Array.Empty<byte>();
            if (string.IsNullOrEmpty(s) || s.Length % 4 == 1)
                return false;

            int padLen = (4 - (s.Length % 4)) % 4;
            int totalLen = s.Length + padLen;
            char[]? rentedChars = null;
            Span<char> chars = totalLen <= 2048
                ? stackalloc char[totalLen]
                : (rentedChars = System.Buffers.ArrayPool<char>.Shared.Rent(totalLen)).AsSpan(0, totalLen);

            try
            {
                for (int i = 0; i < s.Length; i++)
                {
                    char c = s[i];
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
                        chars[i] = c;
                    else if (c == '-')
                        chars[i] = '+';
                    else if (c == '_')
                        chars[i] = '/';
                    else
                        return false;
                }
                for (int i = s.Length; i < totalLen; i++)
                    chars[i] = '=';

                int maxByteLen = (totalLen / 4) * 3;
                var buffer = new byte[maxByteLen];
                if (!Convert.TryFromBase64Chars(chars, buffer, out int bytesWritten))
                    return false;

                bytes = bytesWritten == buffer.Length ? buffer : buffer[..bytesWritten];
                return true;
            }
            finally
            {
                if (rentedChars != null)
                    System.Buffers.ArrayPool<char>.Shared.Return(rentedChars);
            }
        }

        private static bool IsValidUrlPath(string? path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            for (int i = 0; i < path.Length; i++)
            {
                char c = path[i];
                if (c < 0x20 || c == 0x7F) return false;
                if (c == '%')
                {
                    if (i + 2 >= path.Length || !IsHexDigit(path[i + 1]) || !IsHexDigit(path[i + 2]))
                        return false;
                    i += 2;
                }
            }
            return true;
        }

        private static bool IsHexDigit(char c) =>
            (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

        private static bool IsValidSingboxTransport(ProxyNode n)
        {
            var net = string.IsNullOrWhiteSpace(n.Network) ? "tcp" : n.Network.ToLowerInvariant();
            if (net is "ws" or "httpupgrade" or "h2")
                return IsValidUrlPath(n.Path);
            return true;
        }

        private static bool IsValidXrayStream(ProxyNode n)
        {
            var net = string.IsNullOrWhiteSpace(n.Network) ? "tcp" : n.Network;
            if (!ValidXrayNetworks.Contains(net))
                return false;

            if (net.Equals("ws", StringComparison.OrdinalIgnoreCase) ||
                net.Equals("httpupgrade", StringComparison.OrdinalIgnoreCase) ||
                net.Equals("h2", StringComparison.OrdinalIgnoreCase) ||
                net.Equals("xhttp", StringComparison.OrdinalIgnoreCase) ||
                net.Equals("splithttp", StringComparison.OrdinalIgnoreCase))
            {
                if (!IsValidUrlPath(n.Path))
                    return false;
            }

            if (string.Equals(n.StreamSecurity, "reality", StringComparison.OrdinalIgnoreCase))
            {
                if (!IsValidRealityPublicKey(n.PublicKey))
                    return false;
                var shortId = (n.ShortId ?? string.Empty).Trim();
                if (!IsValidRealityShortId(shortId))
                    return false;
            }

            return true;
        }

        public static string? GenerateXraySpeedtestConfig(
            IList<ProxyNode> nodes,
            bool allowInsecureAndUnencrypted,
            out List<ProxyNode> testableNodes,
            out List<int> leasedPorts,
            out bool portAllocationFailed)
        {
            testableNodes = new List<ProxyNode>();
            leasedPorts = new List<int>();
            portAllocationFailed = false;

            int relayCount = allowInsecureAndUnencrypted
                ? nodes.Count(IsUnencryptedVlessOrTrojan)
                : 0;
            int totalPortsNeeded = nodes.Count + relayCount;

            var ports = PortAllocator.AllocatePorts(totalPortsNeeded);
            if (ports.Count < totalPortsNeeded)
            {
                portAllocationFailed = true;
                return null;
            }

            var inbounds = new JsonArray();
            var outbounds = new JsonArray();
            var rules = new JsonArray();
            var unusedPorts = new List<int>();
            int nextRelayPortIndex = nodes.Count;

            for (int i = 0; i < nodes.Count; i++)
            {
                var node = nodes[i];
                var port = ports[i];
                var outboundTag = $"proxy{port}";
                var inboundTag = $"mixed{port}";

                bool needsLoopbackRelay = IsUnencryptedVlessOrTrojan(node);
                if (needsLoopbackRelay && !allowInsecureAndUnencrypted)
                {
                    unusedPorts.Add(port);
                    continue;
                }

                string? overrideAddr = null;
                int? overridePort = null;
                int relayPort = 0;

                if (needsLoopbackRelay)
                {
                    relayPort = ports[nextRelayPortIndex++];
                    overrideAddr = "127.0.0.1";
                    overridePort = relayPort;
                }

                var outbound = BuildXrayOutbound(node, outboundTag, overrideAddr, overridePort);
                if (outbound == null)
                {
                    unusedPorts.Add(port);
                    if (relayPort > 0) unusedPorts.Add(relayPort);
                    continue;
                }

                node.LocalTestPort = port;
                testableNodes.Add(node);
                leasedPorts.Add(port);

                inbounds.Add(new JsonObject
                {
                    ["tag"] = inboundTag,
                    ["listen"] = "127.0.0.1",
                    ["port"] = port,
                    ["protocol"] = "mixed",
                    ["settings"] = new JsonObject
                    {
                        ["auth"] = "noauth",
                        ["udp"] = true
                    }
                });

                outbounds.Add(outbound);

                rules.Add(new JsonObject
                {
                    ["type"] = "field",
                    ["inboundTag"] = new JsonArray { inboundTag },
                    ["outboundTag"] = outboundTag
                });

                if (relayPort > 0)
                {
                    leasedPorts.Add(relayPort);
                    var relayTag = $"relay{port}";
                    inbounds.Add(new JsonObject
                    {
                        ["tag"] = relayTag,
                        ["listen"] = "127.0.0.1",
                        ["port"] = relayPort,
                        ["protocol"] = "dokodemo-door",
                        ["settings"] = new JsonObject
                        {
                            ["address"] = node.Address,
                            ["port"] = node.Port,
                            ["network"] = "tcp,udp"
                        }
                    });
                    rules.Add(new JsonObject
                    {
                        ["type"] = "field",
                        ["inboundTag"] = new JsonArray { relayTag },
                        ["outboundTag"] = "direct"
                    });
                }
            }

            for (int r = nextRelayPortIndex; r < ports.Count; r++)
            {
                unusedPorts.Add(ports[r]);
            }

            if (unusedPorts.Count > 0)
            {
                PortAllocator.ReleasePorts(unusedPorts);
            }

            if (testableNodes.Count == 0)
            {
                PortAllocator.ReleasePorts(leasedPorts);
                leasedPorts.Clear();
                return null;
            }

            outbounds.Add(new JsonObject
            {
                ["tag"] = "direct",
                ["protocol"] = "freedom"
            });

            var root = new JsonObject
            {
                ["log"] = new JsonObject { ["loglevel"] = "none" },
                ["inbounds"] = inbounds,
                ["outbounds"] = outbounds,
                ["routing"] = new JsonObject
                {
                    ["domainStrategy"] = "AsIs",
                    ["rules"] = rules
                }
            };

            return root.ToJsonString();
        }

        public static string? GenerateSingboxSpeedtestConfig(
            IList<ProxyNode> nodes,
            bool allowInsecureAndUnencrypted,
            out List<ProxyNode> testableNodes,
            out List<int> leasedPorts,
            out bool portAllocationFailed)
        {
            testableNodes = new List<ProxyNode>();
            leasedPorts = new List<int>();
            portAllocationFailed = false;

            var ports = PortAllocator.AllocatePorts(nodes.Count);
            if (ports.Count < nodes.Count)
            {
                portAllocationFailed = true;
                return null;
            }

            var inbounds = new JsonArray();
            var outbounds = new JsonArray();
            var endpoints = new JsonArray();
            var rules = new JsonArray();
            var unusedPorts = new List<int>();

            for (int i = 0; i < nodes.Count; i++)
            {
                var node = nodes[i];
                var port = ports[i];
                var targetTag = $"proxy{port}";
                var inboundTag = $"mixed{port}";

                if (node.Protocol == ProxyProtocol.WireGuard)
                {
                    var endpoint = BuildSingboxWireGuardEndpoint(node, targetTag);
                    if (endpoint == null)
                    {
                        unusedPorts.Add(port);
                        continue;
                    }
                    endpoints.Add(endpoint);
                }
                else
                {
                    var outbound = BuildSingboxOutbound(node, targetTag, allowInsecureAndUnencrypted);
                    if (outbound == null)
                    {
                        unusedPorts.Add(port);
                        continue;
                    }
                    outbounds.Add(outbound);
                }

                node.LocalTestPort = port;
                testableNodes.Add(node);
                leasedPorts.Add(port);

                inbounds.Add(new JsonObject
                {
                    ["type"] = "mixed",
                    ["tag"] = inboundTag,
                    ["listen"] = "127.0.0.1",
                    ["listen_port"] = port
                });

                rules.Add(new JsonObject
                {
                    ["inbound"] = new JsonArray { inboundTag },
                    ["outbound"] = targetTag
                });
            }

            if (unusedPorts.Count > 0)
            {
                PortAllocator.ReleasePorts(unusedPorts);
            }

            if (testableNodes.Count == 0)
            {
                PortAllocator.ReleasePorts(leasedPorts);
                leasedPorts.Clear();
                return null;
            }

            outbounds.Add(new JsonObject
            {
                ["type"] = "direct",
                ["tag"] = "direct"
            });

            var root = new JsonObject
            {
                ["log"] = new JsonObject { ["level"] = "fatal" },
                ["inbounds"] = inbounds,
                ["outbounds"] = outbounds,
                ["route"] = new JsonObject
                {
                    ["rules"] = rules,
                    ["final"] = "direct"
                }
            };

            if (endpoints.Count > 0)
            {
                root["endpoints"] = endpoints;
            }

            return root.ToJsonString();
        }

        private static JsonObject? BuildXrayOutbound(
            ProxyNode n,
            string tag,
            string? overrideAddress = null,
            int? overridePort = null)
        {
            if (string.IsNullOrWhiteSpace(n.Address) || n.Port <= 0 || n.Port > 65535)
                return null;

            var targetAddr = overrideAddress ?? n.Address;
            var targetPort = overridePort ?? n.Port;
            var relayFallbackHost = overrideAddress != null ? n.Address : null;

            switch (n.Protocol)
            {
                case ProxyProtocol.Vmess:
                {
                    if (!Guid.TryParse(n.Password, out _))
                        return null;
                    var stream = BuildXrayStreamSettings(n, relayFallbackHost);
                    if (stream == null) return null;

                    var sec = ValidVmessSecurity.Contains(n.VmessSecurity) ? n.VmessSecurity : "auto";
                    return new JsonObject
                    {
                        ["tag"] = tag,
                        ["protocol"] = "vmess",
                        ["settings"] = new JsonObject
                        {
                            ["address"] = targetAddr,
                            ["port"] = targetPort,
                            ["id"] = n.Password,
                            ["security"] = sec
                        },
                        ["streamSettings"] = stream
                    };
                }

                case ProxyProtocol.Vless:
                {
                    if (!Guid.TryParse(n.Password, out _))
                        return null;

                    // Malformed post-quantum encryption strings make Xray panic and take the whole batch down
                    if (!IsValidXrayVlessEncryption(n.VlessEncryption))
                        return null;
                    var encryption = string.IsNullOrWhiteSpace(n.VlessEncryption) || n.VlessEncryption.Trim().Equals("none", StringComparison.OrdinalIgnoreCase)
                        ? "none"
                        : n.VlessEncryption.Trim();
                    bool hasTransportSecurity = string.Equals(n.StreamSecurity, "tls", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(n.StreamSecurity, "reality", StringComparison.OrdinalIgnoreCase);

                    var stream = BuildXrayStreamSettings(n, relayFallbackHost);
                    if (stream == null) return null;

                    var flow = ValidVlessFlows.Contains(n.Flow ?? string.Empty) ? (n.Flow ?? string.Empty) : string.Empty;
                    // XTLS Vision flow is only valid over TCP + TLS/Reality
                    if (!string.IsNullOrEmpty(flow) &&
                        (!string.Equals(n.Network, "tcp", StringComparison.OrdinalIgnoreCase) || !hasTransportSecurity))
                    {
                        flow = string.Empty;
                    }

                    var vlessSettings = new JsonObject
                    {
                        ["address"] = targetAddr,
                        ["port"] = targetPort,
                        ["id"] = n.Password,
                        ["encryption"] = encryption
                    };
                    if (!string.IsNullOrEmpty(flow))
                    {
                        vlessSettings["flow"] = flow;
                    }

                    return new JsonObject
                    {
                        ["tag"] = tag,
                        ["protocol"] = "vless",
                        ["settings"] = vlessSettings,
                        ["streamSettings"] = stream
                    };
                }

                case ProxyProtocol.Trojan:
                {
                    if (string.IsNullOrWhiteSpace(n.Password))
                        return null;
                    var stream = BuildXrayStreamSettings(n, relayFallbackHost);
                    if (stream == null) return null;

                    return new JsonObject
                    {
                        ["tag"] = tag,
                        ["protocol"] = "trojan",
                        ["settings"] = new JsonObject
                        {
                            ["address"] = targetAddr,
                            ["port"] = targetPort,
                            ["password"] = n.Password
                        },
                        ["streamSettings"] = stream
                    };
                }

                case ProxyProtocol.Shadowsocks:
                {
                    // Do not silently strip SIP003 plugins and test plugin-enabled nodes as plain Shadowsocks
                    if (IsUnsupportedShadowsocksPlugin(n))
                        return null;
                    if (string.IsNullOrWhiteSpace(n.SsMethod) || !ValidXraySsMethods.Contains(n.SsMethod))
                        return null;
                    if (string.IsNullOrWhiteSpace(n.Password))
                        return null;
                    if (n.SsMethod.StartsWith("2022-blake3-", StringComparison.OrdinalIgnoreCase) &&
                        !IsValidSs2022Password(n.SsMethod, n.Password))
                        return null;

                    return new JsonObject
                    {
                        ["tag"] = tag,
                        ["protocol"] = "shadowsocks",
                        ["settings"] = new JsonObject
                        {
                            ["address"] = targetAddr,
                            ["port"] = targetPort,
                            ["method"] = n.SsMethod.ToLowerInvariant(),
                            ["password"] = n.Password
                        }
                    };
                }

                case ProxyProtocol.Socks:
                    return BuildXraySocksOutbound(n, tag);

                case ProxyProtocol.Http:
                    return BuildXrayHttpOutbound(n, tag);

                default:
                    return null;
            }
        }

        private static JsonObject BuildXraySocksOutbound(ProxyNode n, string tag)
        {
            var settings = new JsonObject
            {
                ["address"] = n.Address,
                ["port"] = n.Port
            };
            if (!string.IsNullOrEmpty(n.Username) || !string.IsNullOrEmpty(n.Password))
            {
                settings["user"] = n.Username;
                settings["pass"] = n.Password;
            }

            return new JsonObject
            {
                ["tag"] = tag,
                ["protocol"] = "socks",
                ["settings"] = settings
            };
        }

        private static JsonObject BuildXrayHttpOutbound(ProxyNode n, string tag)
        {
            var server = new JsonObject
            {
                ["address"] = n.Address,
                ["port"] = n.Port
            };
            if (!string.IsNullOrEmpty(n.Username) || !string.IsNullOrEmpty(n.Password))
            {
                server["users"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["user"] = n.Username,
                        ["pass"] = n.Password
                    }
                };
            }

            return new JsonObject
            {
                ["tag"] = tag,
                ["protocol"] = "http",
                ["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray { server }
                }
            };
        }

        private static JsonObject? BuildXrayStreamSettings(ProxyNode n, string? fallbackHost = null)
        {
            var net = string.IsNullOrWhiteSpace(n.Network) ? "tcp" : n.Network.ToLowerInvariant();
            if (!ValidXrayNetworks.Contains(net))
                return null;
            if (net is "ws" or "httpupgrade" or "h2" or "xhttp" or "splithttp" && !IsValidUrlPath(n.Path))
                return null;

            // Normalize legacy "splithttp" alias to canonical "xhttp" for future Xray compatibility
            var effectiveNet = net == "splithttp" ? "xhttp" : net;
            var stream = new JsonObject
            {
                ["network"] = effectiveNet
            };

            // Security
            if (string.Equals(n.StreamSecurity, "reality", StringComparison.OrdinalIgnoreCase))
            {
                if (!IsValidRealityPublicKey(n.PublicKey))
                    return null;

                var shortId = (n.ShortId ?? string.Empty).Trim();
                if (!IsValidRealityShortId(shortId))
                    return null;

                stream["security"] = "reality";
                stream["realitySettings"] = new JsonObject
                {
                    ["serverName"] = !string.IsNullOrEmpty(n.Sni) ? n.Sni : n.Address,
                    ["fingerprint"] = ValidFingerprints.Contains(n.Fingerprint) ? n.Fingerprint.ToLowerInvariant() : "chrome",
                    ["publicKey"] = NormalizeRealityPublicKey(n.PublicKey),
                    ["shortId"] = shortId,
                    ["spiderX"] = string.IsNullOrEmpty(n.SpiderX) ? "/" : n.SpiderX
                };
            }
            else if (string.Equals(n.StreamSecurity, "tls", StringComparison.OrdinalIgnoreCase))
            {
                stream["security"] = "tls";
                var tlsFallbackHost = FirstHost(n.Host);
                var tls = new JsonObject
                {
                    ["serverName"] = !string.IsNullOrEmpty(n.Sni) ? n.Sni : (!string.IsNullOrEmpty(tlsFallbackHost) ? tlsFallbackHost : n.Address)
                };
                // Note: Xray-core v26.2.6+ removed tlsSettings.allowInsecure and fails to start if present.
                // Insecure TLS nodes are routed to sing-box when AllowInsecureAndUnencrypted is enabled.
                if (!string.IsNullOrEmpty(n.Fingerprint) && ValidFingerprints.Contains(n.Fingerprint))
                {
                    tls["fingerprint"] = n.Fingerprint.ToLowerInvariant();
                }
                if (!string.IsNullOrEmpty(n.Alpn))
                {
                    var alpnArr = new JsonArray();
                    foreach (var a in n.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        alpnArr.Add(a);
                    if (alpnArr.Count > 0) tls["alpn"] = alpnArr;
                }
                stream["tlsSettings"] = tls;
            }
            else
            {
                stream["security"] = "none";
            }

            var effectiveHost = !string.IsNullOrEmpty(n.Host) ? n.Host : (fallbackHost ?? string.Empty);

            // Transport
            switch (net)
            {
                case "ws":
                {
                    var ws = new JsonObject
                    {
                        ["path"] = string.IsNullOrEmpty(n.Path) ? "/" : n.Path
                    };
                    if (!string.IsNullOrEmpty(effectiveHost))
                    {
                        ws["host"] = effectiveHost;
                    }
                    stream["wsSettings"] = ws;
                    break;
                }
                case "httpupgrade":
                {
                    var hu = new JsonObject
                    {
                        ["path"] = string.IsNullOrEmpty(n.Path) ? "/" : n.Path
                    };
                    if (!string.IsNullOrEmpty(effectiveHost)) hu["host"] = effectiveHost;
                    stream["httpupgradeSettings"] = hu;
                    break;
                }
                case "xhttp":
                case "splithttp":
                {
                    var xh = new JsonObject
                    {
                        ["path"] = string.IsNullOrEmpty(n.Path) ? "/" : n.Path
                    };
                    if (!string.IsNullOrEmpty(effectiveHost)) xh["host"] = effectiveHost;
                    if (!string.IsNullOrEmpty(n.XhttpMode) && ValidXhttpModes.Contains(n.XhttpMode))
                        xh["mode"] = n.XhttpMode.ToLowerInvariant();
                    if (!string.IsNullOrWhiteSpace(n.XhttpExtra))
                    {
                        try
                        {
                            var extraNode = JsonNode.Parse(n.XhttpExtra);
                            if (extraNode is JsonObject) xh["extra"] = extraNode;
                        }
                        catch
                        {
                            // Ignore malformed extra JSON
                        }
                    }
                    stream["xhttpSettings"] = xh;
                    break;
                }
                case "grpc":
                {
                    var grpc = new JsonObject
                    {
                        ["serviceName"] = n.GrpcServiceName ?? string.Empty,
                        ["multiMode"] = string.Equals(n.GrpcMode, "multi", StringComparison.OrdinalIgnoreCase)
                    };
                    if (!string.IsNullOrEmpty(n.GrpcAuthority)) grpc["authority"] = n.GrpcAuthority;
                    stream["grpcSettings"] = grpc;
                    break;
                }
                case "h2":
                {
                    var h2 = new JsonObject
                    {
                        ["path"] = string.IsNullOrEmpty(n.Path) ? "/" : n.Path
                    };
                    if (!string.IsNullOrEmpty(effectiveHost))
                    {
                        var hosts = new JsonArray();
                        foreach (var h in effectiveHost.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            hosts.Add(h);
                        h2["host"] = hosts;
                    }
                    stream["httpSettings"] = h2;
                    break;
                }
                case "kcp":
                {
                    var hdr = ValidKcpHeaders.Contains(n.KcpHeaderType)
                        ? n.KcpHeaderType.ToLowerInvariant()
                        : "none";
                    var kcp = new JsonObject
                    {
                        ["header"] = new JsonObject { ["type"] = hdr }
                    };
                    if (!string.IsNullOrEmpty(n.KcpSeed)) kcp["seed"] = n.KcpSeed;
                    stream["kcpSettings"] = kcp;
                    break;
                }
                case "tcp":
                {
                    if (string.Equals(n.RawHeaderType, "http", StringComparison.OrdinalIgnoreCase))
                    {
                        var paths = new JsonArray();
                        if (!string.IsNullOrWhiteSpace(n.Path))
                        {
                            foreach (var p in n.Path.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                                paths.Add(p);
                        }
                        if (paths.Count == 0) paths.Add("/");

                        var req = new JsonObject
                        {
                            ["path"] = paths
                        };
                        if (!string.IsNullOrWhiteSpace(n.Host))
                        {
                            var hosts = new JsonArray();
                            foreach (var h in n.Host.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                                hosts.Add(h);
                            if (hosts.Count > 0)
                            {
                                req["headers"] = new JsonObject
                                {
                                    ["Host"] = hosts
                                };
                            }
                        }
                        stream["tcpSettings"] = new JsonObject
                        {
                            ["header"] = new JsonObject
                            {
                                ["type"] = "http",
                                ["request"] = req
                            }
                        };
                    }
                    break;
                }
            }

            return stream;
        }

        private static bool IsValidSs2022Password(string method, string password)
        {
            int expectedBytes = method.Contains("aes-128", StringComparison.OrdinalIgnoreCase) ? 16 : 32;
            var parts = password.Split(':');
            if (parts.Length == 0 || parts.Length > 2) return false;
            foreach (var p in parts)
            {
                if (string.IsNullOrWhiteSpace(p)) return false;
                try
                {
                    var raw = Convert.FromBase64String(p.Trim());
                    if (raw.Length != expectedBytes) return false;
                }
                catch
                {
                    return false;
                }
            }
            return true;
        }

        private static bool TryDecodeBase64Key32(string? key, out byte[] raw)
        {
            raw = Array.Empty<byte>();
            if (string.IsNullOrWhiteSpace(key)) return false;

            var trimmed = key.AsSpan().Trim();
            int mod = trimmed.Length % 4;
            if (trimmed.Length == 0 || mod == 1 || trimmed.Length > 64) return false;

            int padLen = mod == 0 ? 0 : 4 - mod;
            int totalLen = trimmed.Length + padLen;
            Span<char> chars = stackalloc char[totalLen];
            for (int i = 0; i < trimmed.Length; i++)
            {
                char c = trimmed[i];
                chars[i] = c switch
                {
                    '-' => '+',
                    '_' => '/',
                    _ => c
                };
            }
            for (int i = trimmed.Length; i < totalLen; i++)
                chars[i] = '=';

            Span<byte> decoded = stackalloc byte[48];
            if (!Convert.TryFromBase64Chars(chars, decoded, out int bytesWritten) || bytesWritten != 32)
                return false;

            raw = decoded[..32].ToArray();
            return true;
        }

        private static bool IsValidRealityPublicKey(string? pbk)
            => TryDecodeBase64Key32(pbk, out _);

        private static string NormalizeRealityPublicKey(string pbk)
        {
            if (TryDecodeBase64Key32(pbk, out var raw))
            {
                return Convert.ToBase64String(raw).Replace('+', '-').Replace('/', '_').TrimEnd('=');
            }
            return pbk.Trim().Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        private static bool IsValidRealityShortId(string sid)
        {
            if (sid.Length == 0) return true;
            if (sid.Length > 16 || sid.Length % 2 != 0) return false;
            foreach (var c in sid)
            {
                bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!isHex) return false;
            }
            return true;
        }

        private static bool IsValidWgKey(string? key)
            => TryDecodeBase64Key32(key, out _);

        private static string NormalizeWgKey(string key)
        {
            return TryDecodeBase64Key32(key, out var raw)
                ? Convert.ToBase64String(raw)
                : key.Trim();
        }

        private static bool TryNormalizeCidr(string candidate, out string normalized)
        {
            normalized = string.Empty;
            if (string.IsNullOrWhiteSpace(candidate)) return false;

            var slashIdx = candidate.IndexOf('/');
            if (slashIdx >= 0)
            {
                var ipPart = candidate[..slashIdx].Trim();
                var prefixPart = candidate[(slashIdx + 1)..].Trim();
                if (!IPAddress.TryParse(ipPart, out var ip) || !int.TryParse(prefixPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out var prefix))
                    return false;

                int maxPrefix = ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
                if (prefix < 0 || prefix > maxPrefix)
                    return false;

                normalized = $"{ip}/{prefix}";
                return true;
            }

            if (!IPAddress.TryParse(candidate.Trim(), out var parsedIp))
                return false;

            normalized = parsedIp.AddressFamily == AddressFamily.InterNetworkV6
                ? $"{parsedIp}/128"
                : $"{parsedIp}/32";
            return true;
        }

        private static JsonObject? BuildSingboxOutbound(ProxyNode n, string tag, bool allowInsecureAndUnencrypted)
        {
            if (string.IsNullOrWhiteSpace(n.Address) || n.Port <= 0 || n.Port > 65535)
                return null;

            switch (n.Protocol)
            {
                case ProxyProtocol.Hysteria2:
                {
                    if (string.IsNullOrWhiteSpace(n.Password)) return null;
                    var tlsObj = BuildSingboxTls(n, allowInsecureAndUnencrypted, forceEnabled: true);
                    if (tlsObj == null) return null;

                    var obj = new JsonObject
                    {
                        ["type"] = "hysteria2",
                        ["tag"] = tag,
                        ["server"] = n.Address,
                        ["password"] = n.Password,
                        ["tls"] = tlsObj
                    };

                    var serverPorts = ParseSingboxServerPorts(n.Hysteria2Ports);
                    if (serverPorts != null && serverPorts.Count > 0)
                    {
                        obj["server_ports"] = serverPorts;
                        if (!string.IsNullOrWhiteSpace(n.Hysteria2HopInterval))
                        {
                            var normalizedHop = NormalizeHopInterval(n.Hysteria2HopInterval);
                            if (normalizedHop != null)
                            {
                                obj["hop_interval"] = normalizedHop;
                            }
                        }
                    }
                    else
                    {
                        obj["server_port"] = n.Port;
                    }

                    if (!string.IsNullOrEmpty(n.SalamanderPass))
                    {
                        obj["obfs"] = new JsonObject
                        {
                            ["type"] = "salamander",
                            ["password"] = n.SalamanderPass
                        };
                    }
                    return obj;
                }
                case ProxyProtocol.AnyTls:
                {
                    if (string.IsNullOrWhiteSpace(n.Password)) return null;
                    var tlsObj = BuildSingboxTls(n, allowInsecureAndUnencrypted, forceEnabled: false);
                    if (tlsObj == null) return null;

                    return new JsonObject
                    {
                        ["type"] = "anytls",
                        ["tag"] = tag,
                        ["server"] = n.Address,
                        ["server_port"] = n.Port,
                        ["password"] = n.Password,
                        ["tls"] = tlsObj
                    };
                }
                case ProxyProtocol.Tuic:
                {
                    if (!Guid.TryParse(n.Username, out _)) return null;
                    var tlsObj = BuildSingboxTls(n, allowInsecureAndUnencrypted, forceEnabled: true);
                    if (tlsObj == null) return null;

                    return new JsonObject
                    {
                        ["type"] = "tuic",
                        ["tag"] = tag,
                        ["server"] = n.Address,
                        ["server_port"] = n.Port,
                        ["uuid"] = n.Username,
                        ["password"] = n.Password,
                        ["congestion_control"] = !string.IsNullOrWhiteSpace(n.CongestionControl) && ValidTuicCongestionControls.Contains(n.CongestionControl.Trim())
                            ? n.CongestionControl.Trim().ToLowerInvariant()
                            : "bbr",
                        ["tls"] = tlsObj
                    };
                }
                case ProxyProtocol.Vless:
                {
                    if (!Guid.TryParse(n.Password, out _)) return null;
                    if (!IsValidSingboxTransport(n)) return null;
                    var obj = new JsonObject
                    {
                        ["type"] = "vless",
                        ["tag"] = tag,
                        ["server"] = n.Address,
                        ["server_port"] = n.Port,
                        ["uuid"] = n.Password
                    };
                    bool hasTls = string.Equals(n.StreamSecurity, "tls", StringComparison.OrdinalIgnoreCase);
                    if (hasTls)
                    {
                        var tlsObj = BuildSingboxTls(n, allowInsecureAndUnencrypted, forceEnabled: false);
                        if (tlsObj == null) return null;
                        obj["tls"] = tlsObj;
                        // sing-box only supports xtls-rprx-vision (not xtls-rprx-vision-udp443)
                        if (string.Equals(n.Flow, "xtls-rprx-vision", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(n.Network, "tcp", StringComparison.OrdinalIgnoreCase))
                        {
                            obj["flow"] = "xtls-rprx-vision";
                        }
                    }
                    var transport = BuildSingboxTransport(n);
                    if (transport != null) obj["transport"] = transport;
                    return obj;
                }
                case ProxyProtocol.Trojan:
                {
                    if (string.IsNullOrWhiteSpace(n.Password)) return null;
                    if (!IsValidSingboxTransport(n)) return null;
                    var obj = new JsonObject
                    {
                        ["type"] = "trojan",
                        ["tag"] = tag,
                        ["server"] = n.Address,
                        ["server_port"] = n.Port,
                        ["password"] = n.Password
                    };
                    if (string.Equals(n.StreamSecurity, "tls", StringComparison.OrdinalIgnoreCase))
                    {
                        var tlsObj = BuildSingboxTls(n, allowInsecureAndUnencrypted, forceEnabled: false);
                        if (tlsObj == null) return null;
                        obj["tls"] = tlsObj;
                    }
                    var transport = BuildSingboxTransport(n);
                    if (transport != null) obj["transport"] = transport;
                    return obj;
                }
                case ProxyProtocol.Vmess:
                {
                    if (!Guid.TryParse(n.Password, out _)) return null;
                    if (!IsValidSingboxTransport(n)) return null;
                    var sec = ValidVmessSecurity.Contains(n.VmessSecurity) ? n.VmessSecurity : "auto";
                    var obj = new JsonObject
                    {
                        ["type"] = "vmess",
                        ["tag"] = tag,
                        ["server"] = n.Address,
                        ["server_port"] = n.Port,
                        ["uuid"] = n.Password,
                        ["security"] = sec,
                        ["alter_id"] = Math.Clamp(n.VmessAlterId, 0, 65535)
                    };
                    if (string.Equals(n.StreamSecurity, "tls", StringComparison.OrdinalIgnoreCase))
                    {
                        var tlsObj = BuildSingboxTls(n, allowInsecureAndUnencrypted, forceEnabled: false);
                        if (tlsObj == null) return null;
                        obj["tls"] = tlsObj;
                    }
                    var transport = BuildSingboxTransport(n);
                    if (transport != null) obj["transport"] = transport;
                    return obj;
                }
                default:
                    return null;
            }
        }

        private static JsonObject? BuildSingboxTransport(ProxyNode n)
        {
            var net = string.IsNullOrWhiteSpace(n.Network) ? "tcp" : n.Network.ToLowerInvariant();
            switch (net)
            {
                case "ws":
                {
                    ParseSingboxWsPath(n.Path, out var wsPath, out var maxEarlyData);
                    var ws = new JsonObject
                    {
                        ["type"] = "ws",
                        ["path"] = wsPath
                    };
                    var host = FirstHost(n.Host);
                    if (!string.IsNullOrEmpty(host))
                    {
                        ws["headers"] = new JsonObject { ["Host"] = host };
                    }
                    if (maxEarlyData > 0)
                    {
                        ws["max_early_data"] = maxEarlyData;
                        ws["early_data_header_name"] = "Sec-WebSocket-Protocol";
                    }
                    return ws;
                }
                case "grpc":
                {
                    return new JsonObject
                    {
                        ["type"] = "grpc",
                        ["service_name"] = n.GrpcServiceName ?? string.Empty
                    };
                }
                case "httpupgrade":
                {
                    var hu = new JsonObject
                    {
                        ["type"] = "httpupgrade",
                        ["path"] = string.IsNullOrEmpty(n.Path) ? "/" : n.Path
                    };
                    var huHost = FirstHost(n.Host);
                    if (!string.IsNullOrEmpty(huHost)) hu["host"] = huHost;
                    return hu;
                }
                case "h2":
                {
                    var h2 = new JsonObject
                    {
                        ["type"] = "http",
                        ["path"] = string.IsNullOrEmpty(n.Path) ? "/" : n.Path
                    };
                    if (!string.IsNullOrEmpty(n.Host))
                    {
                        var hosts = new JsonArray();
                        foreach (var h in n.Host.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            hosts.Add(h);
                        if (hosts.Count > 0) h2["host"] = hosts;
                    }
                    return h2;
                }
                default:
                    return null;
            }
        }

        /// <summary>
        /// Builds a sing-box 1.11+/1.12+ top-level WireGuard endpoint object.
        /// </summary>
        private static JsonObject? BuildSingboxWireGuardEndpoint(ProxyNode n, string tag)
        {
            if (string.IsNullOrWhiteSpace(n.Address) || n.Port <= 0 || n.Port > 65535)
                return null;
            if (!IsValidWgKey(n.Password) || !IsValidWgKey(n.PublicKey))
                return null;

            var addrs = new JsonArray();
            var rawAddrs = string.IsNullOrWhiteSpace(n.WgLocalAddress) ? "172.16.0.2/32" : n.WgLocalAddress;
            foreach (var a in rawAddrs.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (TryNormalizeCidr(a, out var cidr))
                {
                    addrs.Add(cidr);
                }
            }
            if (addrs.Count == 0) addrs.Add("172.16.0.2/32");

            var peer = new JsonObject
            {
                ["address"] = n.Address,
                ["port"] = n.Port,
                ["public_key"] = NormalizeWgKey(n.PublicKey),
                ["allowed_ips"] = new JsonArray("0.0.0.0/0", "::/0")
            };

            var reserved = ParseWgReserved(n.WgReserved);
            if (reserved != null)
            {
                peer["reserved"] = new JsonArray(reserved[0], reserved[1], reserved[2]);
            }

            return new JsonObject
            {
                ["type"] = "wireguard",
                ["tag"] = tag,
                ["address"] = addrs,
                ["private_key"] = NormalizeWgKey(n.Password),
                ["mtu"] = n.WgMtu > 0 ? Math.Clamp(n.WgMtu, 1280, 65535) : 1280,
                ["peers"] = new JsonArray { peer }
            };
        }

        private static int[]? ParseWgReserved(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            var trimmed = raw.Trim();

            if (trimmed.Contains(','))
            {
                var parts = trimmed.Split(',', StringSplitOptions.TrimEntries);
                if (parts.Length != 3) return null;
                var nums = new int[3];
                for (int i = 0; i < 3; i++)
                {
                    if (!int.TryParse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) || v < 0 || v > 255)
                        return null;
                    nums[i] = v;
                }
                return nums;
            }

            // Support Base64-encoded 3-byte reserved field
            try
            {
                var s = trimmed.Replace('-', '+').Replace('_', '/');
                int mod = s.Length % 4;
                if (mod > 0) s = s.PadRight(s.Length + (4 - mod), '=');
                var bytes = Convert.FromBase64String(s);
                if (bytes.Length == 3)
                    return new int[] { bytes[0], bytes[1], bytes[2] };
            }
            catch { }

            return null;
        }

        /// <summary>
        /// Translates Xray-style WebSocket early-data query parameters (e.g. "/?ed=2048")
        /// into sing-box's max_early_data + Sec-WebSocket-Protocol header fields.
        /// </summary>
        private static void ParseSingboxWsPath(string? rawPath, out string cleanPath, out int maxEarlyData)
        {
            maxEarlyData = 0;
            if (string.IsNullOrEmpty(rawPath))
            {
                cleanPath = "/";
                return;
            }

            int qIdx = rawPath.IndexOf('?');
            if (qIdx < 0)
            {
                cleanPath = rawPath;
                return;
            }

            var basePath = qIdx == 0 ? "/" : rawPath[..qIdx];
            var queryPart = rawPath[(qIdx + 1)..];
            var keptParams = new List<string>();
            bool foundEd = false;

            foreach (var segment in queryPart.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eqIdx = segment.IndexOf('=');
                if (!foundEd && eqIdx > 0 &&
                    segment.AsSpan(0, eqIdx).Equals("ed", StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(segment.AsSpan(eqIdx + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int edVal) &&
                    edVal > 0)
                {
                    maxEarlyData = edVal;
                    foundEd = true;
                    continue;
                }
                keptParams.Add(segment);
            }

            if (!foundEd)
            {
                cleanPath = rawPath;
                return;
            }

            cleanPath = keptParams.Count > 0
                ? $"{basePath}?{string.Join('&', keptParams)}"
                : basePath;
        }

        private static string FirstHost(string? host)
        {
            if (string.IsNullOrWhiteSpace(host)) return string.Empty;
            int comma = host.IndexOf(',');
            return (comma >= 0 ? host[..comma] : host).Trim();
        }

        private static JsonArray? ParseSingboxServerPorts(string? rawPorts)
        {
            if (string.IsNullOrWhiteSpace(rawPorts))
                return null;

            var result = new JsonArray();
            foreach (var token in rawPorts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                int sep = token.AsSpan().IndexOfAny('-', ':');
                if (sep > 0)
                {
                    var left = token[..sep].Trim();
                    var right = token[(sep + 1)..].Trim();
                    if (int.TryParse(left, NumberStyles.None, CultureInfo.InvariantCulture, out int start) &&
                        int.TryParse(right, NumberStyles.None, CultureInfo.InvariantCulture, out int end) &&
                        start >= 1 && start <= 65535 && end >= start && end <= 65535)
                    {
                        result.Add($"{start}:{end}");
                    }
                }
                else if (int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out int singlePort) &&
                         singlePort >= 1 && singlePort <= 65535)
                {
                    result.Add($"{singlePort}:{singlePort}");
                }
            }

            return result.Count > 0 ? result : null;
        }

        private static readonly Regex GoDurationRegex = new(@"^\d+(\.\d+)?(s|m|h)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static string? NormalizeHopInterval(string rawInterval)
        {
            var trimmed = rawInterval.Trim();
            if (int.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out int seconds) && seconds > 0)
                return $"{seconds}s";
            return GoDurationRegex.IsMatch(trimmed) ? trimmed : null;
        }

        private static bool TryNormalizeSha256PinBase64(string rawPin, out string base64Pin)
        {
            base64Pin = string.Empty;
            var s = rawPin.Trim();
            if (s.StartsWith("sha256/", StringComparison.OrdinalIgnoreCase))
                s = s.Substring("sha256/".Length).Trim();
            else if (s.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                s = s.Substring("sha256:".Length).Trim();

            if (string.IsNullOrEmpty(s))
                return false;

            // Colon-separated or plain 64-character hex digest (32 bytes)
            var hexCandidate = s.Replace(":", string.Empty).Replace("-", string.Empty);
            if (hexCandidate.Length == 64 && hexCandidate.All(Uri.IsHexDigit))
            {
                try
                {
                    var bytes = Convert.FromHexString(hexCandidate);
                    if (bytes.Length == 32)
                    {
                        base64Pin = Convert.ToBase64String(bytes);
                        return true;
                    }
                }
                catch { }
            }

            // Standard or URL-safe Base64 encoding of a 32-byte SHA-256 digest
            try
            {
                var b64 = s.Replace('-', '+').Replace('_', '/');
                int mod = b64.Length % 4;
                if (mod != 1)
                {
                    if (mod > 0) b64 = b64.PadRight(b64.Length + (4 - mod), '=');
                    var bytes = Convert.FromBase64String(b64);
                    if (bytes.Length == 32)
                    {
                        base64Pin = Convert.ToBase64String(bytes);
                        return true;
                    }
                }
            }
            catch { }

            return false;
        }

        private static JsonObject? BuildSingboxTls(ProxyNode n, bool allowInsecureAndUnencrypted, bool forceEnabled)
        {
            bool insecure = allowInsecureAndUnencrypted && n.AllowInsecure;
            var fallbackHost = FirstHost(n.Host);
            var serverName = !string.IsNullOrEmpty(n.Sni)
                ? n.Sni
                : (!string.IsNullOrEmpty(fallbackHost) ? fallbackHost : n.Address);

            var tls = new JsonObject
            {
                ["enabled"] = true,
                ["server_name"] = serverName,
                ["insecure"] = insecure
            };
            if (!string.IsNullOrEmpty(n.Alpn))
            {
                var arr = new JsonArray();
                foreach (var a in n.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    arr.Add(a);
                if (arr.Count > 0) tls["alpn"] = arr;
            }
            if (!string.IsNullOrWhiteSpace(n.CertificatePinSha256))
            {
                if (!TryNormalizeSha256PinBase64(n.CertificatePinSha256, out var normalizedPin))
                {
                    // Reject malformed pin rather than silently dropping server authentication pinning
                    return null;
                }
                tls["certificate_public_key_sha256"] = new JsonArray { normalizedPin };
            }
            if (!forceEnabled && !string.IsNullOrEmpty(n.Fingerprint) && ValidFingerprints.Contains(n.Fingerprint))
            {
                tls["utls"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["fingerprint"] = n.Fingerprint.ToLowerInvariant()
                };
            }
            return tls;
        }
    }
}
