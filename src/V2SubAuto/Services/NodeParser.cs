using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using V2SubAuto.Models;

namespace V2SubAuto.Services
{
    public enum UriParseFailureReason
    {
        None,
        UnsupportedScheme,
        InvalidUri,
        InvalidEndpoint,
        MalformedPayload
    }

    public sealed record SubscriptionParseResult(
        List<ProxyNode> Nodes,
        int UnsupportedSchemeCount,
        int InvalidUriCount,
        int InvalidEndpointCount,
        int MalformedPayloadCount,
        List<string> SampleDiagnostics)
    {
        public int TotalSkippedCount =>
            UnsupportedSchemeCount + InvalidUriCount + InvalidEndpointCount + MalformedPayloadCount;
    }

    public static class NodeParser
    {
        private const int MaxDiagnosticSamples = 5;

        private static readonly JsonSerializerOptions RelaxedJsonOptions = new()
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        private static readonly JsonDocumentOptions LenientJsonDocOptions = new()
        {
            AllowTrailingCommas = true,
            CommentHandling = JsonCommentHandling.Skip
        };

        public static List<ProxyNode> ParseSubscriptionContent(string rawText, string sourceName)
            => ParseSubscriptionContentWithDiagnostics(rawText, sourceName).Nodes;

        public static SubscriptionParseResult ParseSubscriptionContentWithDiagnostics(string rawText, string sourceName)
        {
            var results = new List<ProxyNode>();
            var samples = new List<string>();
            int unsupportedSchemeCount = 0;
            int invalidUriCount = 0;
            int invalidEndpointCount = 0;
            int malformedPayloadCount = 0;

            if (string.IsNullOrWhiteSpace(rawText))
            {
                return new SubscriptionParseResult(results, 0, 0, 0, 0, samples);
            }

            var trimmed = rawText.TrimStart('\uFEFF').Trim();
            string decoded = trimmed;

            // If it does not directly contain protocol schemes, try Base64 decoding
            if (!LooksLikeUriList(trimmed))
            {
                var maybeDecoded = TryDecodeBase64(trimmed);
                if (!string.IsNullOrWhiteSpace(maybeDecoded) && LooksLikeUriList(maybeDecoded))
                {
                    decoded = maybeDecoded;
                }
            }

            using var reader = new StringReader(decoded);
            int lineNumber = 0;
            string? rawLine;
            while ((rawLine = reader.ReadLine()) != null)
            {
                lineNumber++;
                var line = rawLine.TrimStart('\uFEFF').Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith('#') || line.StartsWith("//", StringComparison.Ordinal))
                    continue;

                var (node, reason, schemeHint) = ParseSingleUriDetailed(line, sourceName);
                if (node != null)
                {
                    if (!string.IsNullOrWhiteSpace(node.Address) && node.Port > 0 && node.Port <= 65535)
                    {
                        results.Add(node);
                    }
                    else
                    {
                        invalidEndpointCount++;
                        if (samples.Count < MaxDiagnosticSamples)
                            samples.Add($"line {lineNumber}: invalid host/port ({schemeHint})");
                    }
                }
                else
                {
                    switch (reason)
                    {
                        case UriParseFailureReason.UnsupportedScheme:
                            unsupportedSchemeCount++;
                            if (samples.Count < MaxDiagnosticSamples)
                                samples.Add($"line {lineNumber}: unsupported scheme '{schemeHint}'");
                            break;
                        case UriParseFailureReason.InvalidEndpoint:
                            invalidEndpointCount++;
                            if (samples.Count < MaxDiagnosticSamples)
                                samples.Add($"line {lineNumber}: invalid host/port ({schemeHint})");
                            break;
                        case UriParseFailureReason.MalformedPayload:
                            malformedPayloadCount++;
                            if (samples.Count < MaxDiagnosticSamples)
                                samples.Add($"line {lineNumber}: malformed payload ({schemeHint})");
                            break;
                        default:
                            invalidUriCount++;
                            if (samples.Count < MaxDiagnosticSamples)
                                samples.Add($"line {lineNumber}: invalid URI ({schemeHint})");
                            break;
                    }
                }
            }

            return new SubscriptionParseResult(
                results,
                unsupportedSchemeCount,
                invalidUriCount,
                invalidEndpointCount,
                malformedPayloadCount,
                samples);
        }

        public static ProxyNode? ParseSingleUri(string uri, string sourceName = "")
            => ParseSingleUriDetailed(uri, sourceName).Node;

        private static (ProxyNode? Node, UriParseFailureReason Reason, string SchemeHint) ParseSingleUriDetailed(string uri, string sourceName)
        {
            try
            {
                if (uri.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseVmess(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "vmess") : (null, UriParseFailureReason.MalformedPayload, "vmess");
                }
                if (uri.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseVless(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "vless") : (null, UriParseFailureReason.InvalidUri, "vless");
                }
                if (uri.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseTrojan(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "trojan") : (null, UriParseFailureReason.InvalidUri, "trojan");
                }
                if (uri.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseShadowsocks(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "ss") : (null, UriParseFailureReason.MalformedPayload, "ss");
                }
                if (uri.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase) ||
                    uri.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseHysteria2(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "hysteria2") : (null, UriParseFailureReason.InvalidUri, "hysteria2");
                }
                if (uri.StartsWith("tuic://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseTuic(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "tuic") : (null, UriParseFailureReason.InvalidUri, "tuic");
                }
                if (uri.StartsWith("socks://", StringComparison.OrdinalIgnoreCase) ||
                    uri.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase) ||
                    uri.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseSocks(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "socks") : (null, UriParseFailureReason.InvalidUri, "socks");
                }
                if (uri.StartsWith("wireguard://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseWireGuard(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "wireguard") : (null, UriParseFailureReason.InvalidUri, "wireguard");
                }
                if (uri.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseHttpProxy(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "http") : (null, UriParseFailureReason.InvalidUri, "http");
                }
                if (uri.StartsWith("anytls://", StringComparison.OrdinalIgnoreCase))
                {
                    var node = ParseAnyTls(uri, sourceName);
                    return node != null ? (node, UriParseFailureReason.None, "anytls") : (null, UriParseFailureReason.InvalidUri, "anytls");
                }

                return (null, UriParseFailureReason.UnsupportedScheme, ExtractSafeSchemeHint(uri));
            }
            catch
            {
                return (null, UriParseFailureReason.MalformedPayload, ExtractSafeSchemeHint(uri));
            }
        }

        private static string ExtractSafeSchemeHint(string line)
        {
            int idx = line.IndexOf("://", StringComparison.Ordinal);
            if (idx > 0 && idx <= 20)
            {
                var scheme = line[..idx].Trim().ToLowerInvariant();
                if (scheme.All(c => char.IsLetterOrDigit(c) || c == '+' || c == '-' || c == '.'))
                    return scheme;
            }
            return "unknown";
        }

        private static ProxyNode? ParseVmess(string rawUri, string sourceName)
        {
            var payload = rawUri.Substring("vmess://".Length).Trim();
            var hashIdx = payload.IndexOf('#');
            if (hashIdx >= 0) payload = payload[..hashIdx];

            var jsonStr = TryDecodeBase64(payload);
            if (string.IsNullOrWhiteSpace(jsonStr))
            {
                var unescaped = SafeUnescape(payload);
                if (!string.Equals(unescaped, payload, StringComparison.Ordinal))
                    jsonStr = TryDecodeBase64(unescaped);
            }
            if (string.IsNullOrWhiteSpace(jsonStr))
            {
                var qIdx = payload.IndexOf('?');
                if (qIdx > 0)
                    jsonStr = TryDecodeBase64(SafeUnescape(payload[..qIdx]));
            }
            if (string.IsNullOrWhiteSpace(jsonStr))
                return null;

            using var doc = JsonDocument.Parse(jsonStr, LenientJsonDocOptions);
            var root = doc.RootElement;

            var address = UnwrapIpv6(GetJsonString(root, "add").Trim());
            var port = GetJsonInt(root, "port");
            var id = GetJsonString(root, "id");
            if (string.IsNullOrWhiteSpace(address) || port <= 0 || port > 65535 || string.IsNullOrWhiteSpace(id))
                return null;

            var net = NormalizeNetwork(GetJsonString(root, "net", "tcp"));
            var headerType = GetJsonString(root, "type");
            var host = GetJsonString(root, "host");
            var path = GetJsonString(root, "path");
            var tls = GetJsonString(root, "tls");
            var sni = GetJsonString(root, "sni");
            bool isTls = string.Equals(tls, "tls", StringComparison.OrdinalIgnoreCase);

            var scy = GetJsonString(root, "scy");
            if (string.IsNullOrWhiteSpace(scy))
                scy = GetJsonString(root, "security");
            if (string.IsNullOrWhiteSpace(scy))
                scy = "auto";

            var node = new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Vmess,
                Remarks = GetJsonString(root, "ps", $"{address}:{port}"),
                Address = address,
                Port = port,
                Password = id,
                VmessAlterId = GetJsonInt(root, "aid"),
                VmessSecurity = scy,
                Network = net,
                StreamSecurity = isTls ? "tls" : string.Empty,
                Sni = isTls ? (!string.IsNullOrWhiteSpace(sni) ? sni : FirstHost(host)) : string.Empty,
                Alpn = isTls ? GetJsonString(root, "alpn") : string.Empty,
                Fingerprint = isTls ? GetJsonString(root, "fp") : string.Empty,
                AllowInsecure = isTls && (GetJsonBool(root, "insecure") || GetJsonBool(root, "allowInsecure"))
            };

            var mode = string.Equals(net, "grpc", StringComparison.OrdinalIgnoreCase) ? headerType : GetJsonString(root, "mode");
            var extra = GetJsonString(root, "extra");
            ApplyTransportFields(node, net, headerType, host, path, string.Empty, string.Empty, mode, extra, string.Empty);
            return node;
        }

        private static ProxyNode? ParseVless(string rawUri, string sourceName)
        {
            if (!TrySplitProxyUri(rawUri, "vless://", defaultPort: 0, out var userInfo, out var host, out var port, out var queryPart, out var fragment))
                return null;

            var query = ParseQuery(queryPart);
            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");
            var net = NormalizeNetwork(GetQuery(query, "type", "tcp"));
            var security = GetQuery(query, "security", string.Empty).ToLowerInvariant();
            if (security == "none") security = string.Empty;

            var node = new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Vless,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Password = SafeUnescape(userInfo),
                VlessEncryption = GetQuery(query, "encryption", "none"),
                Flow = GetQuery(query, "flow", string.Empty),
                Network = net,
                StreamSecurity = security,
                Sni = GetQuery(query, "sni", GetQuery(query, "peer", string.Empty)),
                Alpn = GetQuery(query, "alpn", string.Empty),
                Fingerprint = GetQuery(query, "fp", string.Empty),
                PublicKey = GetQuery(query, "pbk", string.Empty),
                ShortId = GetQuery(query, "sid", string.Empty),
                SpiderX = GetQuery(query, "spx", string.Empty),
                AllowInsecure = IsTrue(GetQuery(query, "allowInsecure", GetQuery(query, "insecure", "0")))
            };

            ApplyTransportFields(
                node,
                net,
                GetQuery(query, "headerType", string.Empty),
                GetQuery(query, "host", string.Empty),
                GetQuery(query, "path", string.Empty),
                GetQuery(query, "serviceName", string.Empty),
                GetQuery(query, "authority", string.Empty),
                GetQuery(query, "mode", string.Empty),
                GetQuery(query, "extra", string.Empty),
                GetQuery(query, "seed", string.Empty));

            return node;
        }

        private static ProxyNode? ParseTrojan(string rawUri, string sourceName)
        {
            if (!TrySplitProxyUri(rawUri, "trojan://", defaultPort: 0, out var userInfo, out var host, out var port, out var queryPart, out var fragment))
                return null;

            var query = ParseQuery(queryPart);
            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");
            var net = NormalizeNetwork(GetQuery(query, "type", "tcp"));
            var security = GetQuery(query, "security", "tls").ToLowerInvariant();
            if (security == "none") security = string.Empty;

            var node = new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Trojan,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Password = SafeUnescape(userInfo),
                Flow = GetQuery(query, "flow", string.Empty),
                Network = net,
                StreamSecurity = security,
                Sni = GetQuery(query, "sni", GetQuery(query, "peer", string.Empty)),
                Alpn = GetQuery(query, "alpn", string.Empty),
                Fingerprint = GetQuery(query, "fp", string.Empty),
                PublicKey = GetQuery(query, "pbk", string.Empty),
                ShortId = GetQuery(query, "sid", string.Empty),
                SpiderX = GetQuery(query, "spx", string.Empty),
                AllowInsecure = IsTrue(GetQuery(query, "allowInsecure", GetQuery(query, "insecure", "0")))
            };

            ApplyTransportFields(
                node,
                net,
                GetQuery(query, "headerType", string.Empty),
                GetQuery(query, "host", string.Empty),
                GetQuery(query, "path", string.Empty),
                GetQuery(query, "serviceName", string.Empty),
                GetQuery(query, "authority", string.Empty),
                GetQuery(query, "mode", string.Empty),
                GetQuery(query, "extra", string.Empty),
                GetQuery(query, "seed", string.Empty));

            return node;
        }

        private static ProxyNode? ParseShadowsocks(string rawUri, string sourceName)
        {
            var body = rawUri.Substring("ss://".Length);
            string remarks = string.Empty;
            var hashIdx = body.IndexOf('#');
            if (hashIdx >= 0)
            {
                remarks = SafeUnescape(body[(hashIdx + 1)..]);
                body = body[..hashIdx];
            }

            // Preserve optional plugin query for deduplication
            string ssPlugin = string.Empty;
            var qIdx = body.IndexOf('?');
            if (qIdx >= 0)
            {
                var qDict = ParseQuery(body[qIdx..]);
                ssPlugin = GetQuery(qDict, "plugin", string.Empty);
                body = body[..qIdx];
            }

            string method, password, host;
            int port;

            var atIdx = body.LastIndexOf('@');
            if (atIdx >= 0)
            {
                var userInfoPart = body[..atIdx];
                var hostPortPart = body[(atIdx + 1)..];
                if (!userInfoPart.Contains(':'))
                {
                    var unescapedUserInfo = SafeUnescape(userInfoPart);
                    var decodedUserInfo = TryDecodeBase64(unescapedUserInfo) ?? TryDecodeBase64(userInfoPart);
                    userInfoPart = !string.IsNullOrEmpty(decodedUserInfo) && decodedUserInfo.Contains(':')
                        ? decodedUserInfo
                        : unescapedUserInfo;
                }
                else
                {
                    userInfoPart = SafeUnescape(userInfoPart);
                }

                var colon = userInfoPart.IndexOf(':');
                if (colon <= 0) return null;
                method = userInfoPart[..colon];
                password = userInfoPart[(colon + 1)..];

                var pathSlash = hostPortPart.IndexOf('/');
                if (pathSlash >= 0) hostPortPart = hostPortPart[..pathSlash];
                if (!TrySplitHostPort(hostPortPart, out host, out port))
                    return null;
            }
            else
            {
                var trimmedBody = body.Trim().TrimEnd('/');
                var decoded = TryDecodeBase64(trimmedBody) ?? TryDecodeBase64(SafeUnescape(trimmedBody));
                if (string.IsNullOrWhiteSpace(decoded)) return null;
                var decHash = decoded.IndexOf('#');
                if (decHash >= 0)
                {
                    if (string.IsNullOrWhiteSpace(remarks))
                        remarks = SafeUnescape(decoded[(decHash + 1)..]);
                    decoded = decoded[..decHash];
                }
                var decAt = decoded.LastIndexOf('@');
                if (decAt <= 0) return null;
                var userInfo = decoded[..decAt];
                var hostPort = decoded[(decAt + 1)..];
                var decQ = hostPort.IndexOf('?');
                if (decQ >= 0)
                {
                    if (string.IsNullOrEmpty(ssPlugin))
                    {
                        var decQDict = ParseQuery(hostPort[decQ..]);
                        ssPlugin = GetQuery(decQDict, "plugin", string.Empty);
                    }
                    hostPort = hostPort[..decQ];
                }
                var colon = userInfo.IndexOf(':');
                if (colon <= 0) return null;
                method = userInfo[..colon];
                password = userInfo[(colon + 1)..];

                if (!TrySplitHostPort(hostPort, out host, out port))
                    return null;
            }

            var cleanHost = UnwrapIpv6(host);
            return new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Shadowsocks,
                Remarks = string.IsNullOrWhiteSpace(remarks) ? $"{cleanHost}:{port}" : remarks,
                Address = cleanHost,
                Port = port,
                SsMethod = method,
                SsPlugin = ssPlugin,
                Password = password,
                Network = "tcp"
            };
        }

        private static ProxyNode? ParseHysteria2(string rawUri, string sourceName)
        {
            var schemePrefix = rawUri.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase)
                ? "hy2://"
                : "hysteria2://";

            string authorityMport = string.Empty;
            if (!TrySplitProxyUri(rawUri, schemePrefix, defaultPort: 443, out var userInfo, out var host, out var port, out var queryPart, out var fragment))
            {
                if (!TrySplitHysteria2MultiPortUri(rawUri, schemePrefix, out userInfo, out host, out port, out authorityMport, out queryPart, out fragment))
                    return null;
            }

            var query = ParseQuery(queryPart);
            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");
            var obfs = GetQuery(query, "obfs", string.Empty);
            var salamanderPass = (string.IsNullOrEmpty(obfs) || obfs.Equals("salamander", StringComparison.OrdinalIgnoreCase))
                ? GetQuery(query, "obfs-password", string.Empty)
                : string.Empty;

            var mport = GetQuery(query, "mport", GetQuery(query, "ports", authorityMport));
            var hopInterval = GetQuery(query, "hop_interval", GetQuery(query, "hop-interval", string.Empty));
            var pinSha256 = GetQuery(query, "pinSHA256", string.Empty);

            return new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Hysteria2,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Password = SafeUnescape(userInfo),
                SalamanderPass = salamanderPass,
                Hysteria2Ports = mport,
                Hysteria2HopInterval = hopInterval,
                CertificatePinSha256 = pinSha256,
                StreamSecurity = "tls",
                Sni = GetQuery(query, "sni", cleanHost),
                Alpn = GetQuery(query, "alpn", string.Empty),
                AllowInsecure = IsTrue(GetQuery(query, "insecure", GetQuery(query, "allowInsecure", "0")))
            };
        }

        private static ProxyNode? ParseTuic(string rawUri, string sourceName)
        {
            if (!TrySplitProxyUri(rawUri, "tuic://", defaultPort: 443, out var rawUserInfo, out var host, out var port, out var queryPart, out var fragment))
                return null;

            var query = ParseQuery(queryPart);
            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");

            var parts = rawUserInfo.Split(':', 2);
            var uuid = parts.Length > 0 ? SafeUnescape(parts[0]) : string.Empty;
            var password = parts.Length > 1 ? SafeUnescape(parts[1]) : string.Empty;

            return new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Tuic,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Username = uuid,
                Password = password,
                CongestionControl = GetQuery(query, "congestion_control", "bbr"),
                StreamSecurity = "tls",
                Sni = GetQuery(query, "sni", cleanHost),
                Alpn = GetQuery(query, "alpn", "h3"),
                AllowInsecure = IsTrue(GetQuery(query, "allow_insecure", GetQuery(query, "insecure", "0")))
            };
        }

        private static ProxyNode? ParseSocks(string rawUri, string sourceName)
        {
            var schemePrefix = rawUri.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase)
                ? "socks5h://"
                : rawUri.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase)
                    ? "socks5://"
                    : "socks://";

            if (!TrySplitProxyUri(rawUri, schemePrefix, defaultPort: 0, out var rawUserInfo, out var host, out var port, out _, out var fragment))
                return null;

            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");
            string user = string.Empty, pass = string.Empty;

            if (!string.IsNullOrEmpty(rawUserInfo))
            {
                var info = rawUserInfo;
                bool wasBase64 = false;
                if (!info.Contains(':'))
                {
                    var unescaped = SafeUnescape(info);
                    var decoded = TryDecodeBase64(unescaped) ?? TryDecodeBase64(info);
                    if (!string.IsNullOrEmpty(decoded))
                    {
                        info = decoded;
                        wasBase64 = true;
                    }
                    else
                    {
                        info = unescaped;
                    }
                }
                var parts = info.Split(':', 2);
                user = wasBase64 ? parts[0] : SafeUnescape(parts[0]);
                if (parts.Length > 1) pass = wasBase64 ? parts[1] : SafeUnescape(parts[1]);
            }

            return new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Socks,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Username = user,
                Password = pass
            };
        }

        private static ProxyNode? ParseWireGuard(string rawUri, string sourceName)
        {
            if (!TrySplitProxyUri(rawUri, "wireguard://", defaultPort: 0, out var rawUserInfo, out var host, out var port, out var queryPart, out var fragment))
                return null;

            if (string.IsNullOrEmpty(rawUserInfo))
                return null;

            var privateKey = SafeUnescape(rawUserInfo).Trim();
            var query = ParseQuery(queryPart);
            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");

            int.TryParse(GetQuery(query, "mtu", "1280"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var mtu);
            if (mtu <= 0) mtu = 1280;

            return new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.WireGuard,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Password = privateKey,
                PublicKey = GetQuery(query, "publickey", string.Empty),
                WgReserved = GetQuery(query, "reserved", string.Empty),
                WgLocalAddress = GetQuery(query, "address", "172.16.0.2/32"),
                WgMtu = mtu
            };
        }

        private static ProxyNode? ParseHttpProxy(string rawUri, string sourceName)
        {
            if (!TrySplitProxyUri(rawUri, "http://", defaultPort: 0, out var rawUserInfo, out var host, out var port, out _, out var fragment))
                return null;

            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");
            string user = string.Empty, pass = string.Empty;

            if (!string.IsNullOrEmpty(rawUserInfo))
            {
                var parts = rawUserInfo.Split(':', 2);
                user = SafeUnescape(parts[0]);
                if (parts.Length > 1) pass = SafeUnescape(parts[1]);
            }

            return new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.Http,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Username = user,
                Password = pass
            };
        }

        private static ProxyNode? ParseAnyTls(string rawUri, string sourceName)
        {
            if (!TrySplitProxyUri(rawUri, "anytls://", defaultPort: 443, out var rawUserInfo, out var host, out var port, out var queryPart, out var fragment))
                return null;

            var query = ParseQuery(queryPart);
            var cleanHost = UnwrapIpv6(host);
            var remarks = DecodeFragment(fragment, $"{cleanHost}:{port}");

            return new ProxyNode
            {
                RawUri = rawUri,
                SourceName = sourceName,
                Protocol = ProxyProtocol.AnyTls,
                Remarks = remarks,
                Address = cleanHost,
                Port = port,
                Password = SafeUnescape(rawUserInfo),
                StreamSecurity = "tls",
                Sni = GetQuery(query, "sni", cleanHost),
                Alpn = GetQuery(query, "alpn", string.Empty),
                Fingerprint = GetQuery(query, "fp", string.Empty),
                AllowInsecure = IsTrue(GetQuery(query, "insecure", GetQuery(query, "allowInsecure", "0")))
            };
        }

        /// <summary>
        /// Splits scheme://[userinfo@]host[:port][/path][?query][#fragment] without throwing on unescaped
        /// password characters (%, +, /, [, ], etc.) that System.Uri rejects.
        /// </summary>
        private static bool TrySplitProxyUri(
            string rawUri,
            string schemePrefix,
            int defaultPort,
            out string userInfo,
            out string host,
            out int port,
            out string queryPart,
            out string fragment)
        {
            userInfo = string.Empty;
            host = string.Empty;
            port = 0;
            queryPart = string.Empty;
            fragment = string.Empty;

            if (!rawUri.StartsWith(schemePrefix, StringComparison.OrdinalIgnoreCase))
                return false;

            var body = rawUri.Substring(schemePrefix.Length);

            var hashIdx = body.IndexOf('#');
            if (hashIdx >= 0)
            {
                fragment = body[hashIdx..];
                body = body[..hashIdx];
            }

            var qIdx = body.IndexOf('?');
            if (qIdx >= 0)
            {
                queryPart = body[qIdx..];
                body = body[..qIdx];
            }

            // Try splitting userinfo@host[:port][/path] from right to left so both unescaped '/' in userinfo
            // (e.g., WireGuard Base64 keys) and '@' inside a path segment are handled cleanly.
            int searchAt = body.Length - 1;
            while (searchAt >= 0)
            {
                int atIdx = body.LastIndexOf('@', searchAt);
                if (atIdx < 0) break;

                var candidateUserInfo = body[..atIdx];
                var afterAt = body[(atIdx + 1)..];
                int slashIdx = afterAt.IndexOf('/');
                var candidateHostPort = slashIdx >= 0 ? afterAt[..slashIdx] : afterAt;

                if (TryParseAuthorityHostPort(candidateHostPort, defaultPort, out host, out port))
                {
                    userInfo = candidateUserInfo;
                    return true;
                }

                searchAt = atIdx - 1;
            }

            // No valid '@' split found — treat the segment before the first '/' as host[:port] without userinfo
            int firstSlash = body.IndexOf('/');
            var hostOnlyAuthority = firstSlash >= 0 ? body[..firstSlash] : body;
            if (TryParseAuthorityHostPort(hostOnlyAuthority, defaultPort, out host, out port))
            {
                userInfo = string.Empty;
                return true;
            }

            return false;
        }

        private static bool TryParseAuthorityHostPort(string hostPortPart, int defaultPort, out string host, out int port)
        {
            host = string.Empty;
            port = 0;

            if (TrySplitHostPort(hostPortPart, out host, out port))
                return !string.IsNullOrWhiteSpace(host) && port > 0 && port <= 65535;

            var trimmedHostOnly = hostPortPart.Trim().TrimEnd('/');
            if (defaultPort > 0 && !string.IsNullOrWhiteSpace(trimmedHostOnly) && IsHostWithoutPort(trimmedHostOnly))
            {
                host = UnwrapIpv6(trimmedHostOnly);
                port = defaultPort;
                return !string.IsNullOrWhiteSpace(host);
            }

            return false;
        }

        private static bool IsHostWithoutPort(string candidate)
        {
            if (candidate.StartsWith('['))
            {
                return candidate.EndsWith(']') && candidate.IndexOf(']') == candidate.Length - 1;
            }

            return !candidate.Contains(':');
        }

        /// <summary>
        /// Returns the node's share URI, optionally appending latency and speed metrics to remarks.
        /// </summary>
        public static string FormatExportUri(ProxyNode node, bool appendMetrics)
        {
            if (!appendMetrics)
                return node.RawUri;

            string tag;
            if (node.RealDelayMs > 0 && node.DownloadSpeedMBps > 0)
                tag = string.Create(CultureInfo.InvariantCulture, $"[{node.RealDelayMs}ms | {node.DownloadSpeedMBps:0.0}MB/s]");
            else if (node.DownloadSpeedMBps > 0)
                tag = string.Create(CultureInfo.InvariantCulture, $"[{node.DownloadSpeedMBps:0.0}MB/s]");
            else if (node.RealDelayMs > 0)
                tag = string.Create(CultureInfo.InvariantCulture, $"[{node.RealDelayMs}ms]");
            else if (node.TcpingMs > 0)
                tag = string.Create(CultureInfo.InvariantCulture, $"[tcp:{node.TcpingMs}ms]");
            else
                return node.RawUri;

            if (node.Protocol == ProxyProtocol.Vmess && node.RawUri.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var vmessPayload = node.RawUri.Substring("vmess://".Length).Trim();
                    var vmessHash = vmessPayload.IndexOf('#');
                    if (vmessHash >= 0) vmessPayload = vmessPayload[..vmessHash];

                    var decoded = TryDecodeBase64(vmessPayload);
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        var jsonNode = JsonNode.Parse(decoded)?.AsObject();
                        if (jsonNode != null)
                        {
                            string oldPs = node.Remarks;
                            if (jsonNode["ps"] is JsonValue jv)
                            {
                                oldPs = jv.TryGetValue<string>(out var strPs) ? strPs : jv.ToJsonString();
                            }
                            var cleanPs = StripTrailingMetricTags(oldPs);
                            jsonNode["ps"] = $"{cleanPs} {tag}".Trim();
                            var updated = Convert.ToBase64String(Encoding.UTF8.GetBytes(jsonNode.ToJsonString(RelaxedJsonOptions)));
                            return "vmess://" + updated;
                        }
                    }
                }
                catch
                {
                    return node.RawUri;
                }
            }

            var hashIdx = node.RawUri.IndexOf('#');
            var basePart = hashIdx >= 0 ? node.RawUri[..hashIdx] : node.RawUri;
            var cleanRemark = StripTrailingMetricTags(node.Remarks);
            var newRemark = $"{cleanRemark} {tag}".Trim();
            return $"{basePart}#{Uri.EscapeDataString(newRemark)}";
        }

        private static void ApplyTransportFields(
            ProxyNode node, string net, string headerType, string host, string path,
            string serviceName, string authority, string mode, string extra, string seed)
        {
            switch (net)
            {
                case "tcp":
                    node.RawHeaderType = headerType;
                    node.Host = host;
                    node.Path = path;
                    break;
                case "ws":
                case "httpupgrade":
                case "h2":
                    node.Host = host;
                    node.Path = string.IsNullOrEmpty(path) ? "/" : path;
                    break;
                case "xhttp":
                case "splithttp":
                    node.Host = host;
                    node.Path = string.IsNullOrEmpty(path) ? "/" : path;
                    node.XhttpMode = mode;
                    node.XhttpExtra = extra;
                    break;
                case "grpc":
                    node.GrpcServiceName = !string.IsNullOrEmpty(serviceName) ? serviceName : path;
                    node.GrpcAuthority = authority;
                    node.GrpcMode = string.IsNullOrEmpty(mode) ? "gun" : mode;
                    break;
                case "kcp":
                    node.KcpHeaderType = headerType;
                    node.KcpSeed = !string.IsNullOrEmpty(seed) ? seed : path;
                    break;
                default:
                    node.Host = host;
                    node.Path = path;
                    break;
            }
        }

        private static string NormalizeNetwork(string net)
        {
            var n = (net ?? "tcp").Trim().ToLowerInvariant();
            return n switch
            {
                "" or "raw" => "tcp",
                "http" => "h2",
                _ => n
            };
        }

        private static bool LooksLikeUriList(string text)
        {
            if (text.Contains("vmess://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("vless://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("trojan://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("ss://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("hy2://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("hysteria2://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("tuic://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("socks://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("socks5://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("socks5h://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("wireguard://", StringComparison.OrdinalIgnoreCase)
                || text.Contains("anytls://", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Recognize plain-text HTTP proxy lists only when a line starts directly with http:// (avoids false positives on HTML pages)
            using var reader = new StringReader(text);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                var trimmed = line.TrimStart('\uFEFF').Trim();
                if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        private static readonly UTF8Encoding LenientUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);
        private static readonly Regex TrailingMetricTagRegex = new(@"(?:\s*\[(?:tcp:\d+ms|\d+ms|\d+(?:\.\d+)?MB/s(?:\s*\|\s*\d+ms)?)\])+$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static string StripTrailingMetricTags(string? remark)
        {
            if (string.IsNullOrWhiteSpace(remark)) return string.Empty;
            return TrailingMetricTagRegex.Replace(remark.Trim(), string.Empty).Trim();
        }

        private static bool TrySplitHysteria2MultiPortUri(
            string rawUri,
            string schemePrefix,
            out string userInfo,
            out string host,
            out int port,
            out string mport,
            out string queryPart,
            out string fragment)
        {
            userInfo = host = mport = queryPart = fragment = string.Empty;
            port = 0;
            if (!rawUri.StartsWith(schemePrefix, StringComparison.OrdinalIgnoreCase))
                return false;

            var rest = rawUri.Substring(schemePrefix.Length);
            int hashIdx = rest.IndexOf('#');
            if (hashIdx >= 0)
            {
                fragment = rest[hashIdx..];
                rest = rest[..hashIdx];
            }
            int qIdx = rest.IndexOf('?');
            if (qIdx >= 0)
            {
                queryPart = rest[qIdx..];
                rest = rest[..qIdx];
            }
            int slashIdx = rest.IndexOf('/');
            if (slashIdx >= 0) rest = rest[..slashIdx];

            int atIdx = rest.LastIndexOf('@');
            if (atIdx < 0) return false;
            userInfo = rest[..atIdx];
            var authority = rest[(atIdx + 1)..].Trim();

            string portSpec;
            if (authority.StartsWith('['))
            {
                int closeIdx = authority.IndexOf(']');
                if (closeIdx < 0 || closeIdx + 2 > authority.Length || authority[closeIdx + 1] != ':')
                    return false;
                host = authority[1..closeIdx];
                portSpec = authority[(closeIdx + 2)..];
            }
            else
            {
                int colon = authority.LastIndexOf(':');
                if (colon <= 0 || authority.IndexOf(':') != colon) return false;
                host = authority[..colon];
                portSpec = authority[(colon + 1)..];
            }

            if (string.IsNullOrWhiteSpace(host) || string.IsNullOrWhiteSpace(portSpec))
                return false;

            // Extract first valid port from range/list (e.g. "1000-2000" or "443,5000-6000")
            int firstPort = 0;
            foreach (var tok in portSpec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                int dash = tok.IndexOf('-');
                var firstStr = dash > 0 ? tok[..dash].Trim() : tok;
                if (int.TryParse(firstStr, NumberStyles.None, CultureInfo.InvariantCulture, out int p) && p is >= 1 and <= 65535)
                {
                    firstPort = p;
                    break;
                }
            }
            if (firstPort <= 0) return false;

            port = firstPort;
            mport = portSpec.Trim();
            return true;
        }

        public static string? TryDecodeBase64(string input)
        {
            if (string.IsNullOrWhiteSpace(input)) return null;
            char[]? charBuf = null;
            byte[]? byteBuf = null;
            try
            {
                var span = input.AsSpan().TrimStart('\uFEFF').Trim();
                charBuf = ArrayPool<char>.Shared.Rent(span.Length + 4);
                int len = 0;
                for (int i = 0; i < span.Length; i++)
                {
                    char c = span[i];
                    if (c is '\r' or '\n' or ' ' or '\t') continue;
                    charBuf[len++] = c switch
                    {
                        '-' => '+',
                        '_' => '/',
                        _ => c
                    };
                }

                if (len == 0) return null;
                int mod = len % 4;
                if (mod == 1) return null;
                if (mod > 0)
                {
                    int pad = 4 - mod;
                    for (int i = 0; i < pad; i++) charBuf[len++] = '=';
                }

                int maxBytes = (len / 4) * 3;
                byteBuf = ArrayPool<byte>.Shared.Rent(maxBytes);
                if (!Convert.TryFromBase64Chars(charBuf.AsSpan(0, len), byteBuf, out int bytesWritten))
                    return null;

                return LenientUtf8.GetString(byteBuf, 0, bytesWritten);
            }
            catch
            {
                return null;
            }
            finally
            {
                if (charBuf != null) ArrayPool<char>.Shared.Return(charBuf);
                if (byteBuf != null) ArrayPool<byte>.Shared.Return(byteBuf);
            }
        }

        private static string SafeUnescape(string value)
        {
            if (string.IsNullOrEmpty(value)) return string.Empty;
            try
            {
                return Uri.UnescapeDataString(value);
            }
            catch
            {
                return value;
            }
        }

        private static Dictionary<string, string> ParseQuery(string query)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(query)) return dict;
            var remaining = query.AsSpan().TrimStart('?');
            while (!remaining.IsEmpty)
            {
                int ampIdx = remaining.IndexOf('&');
                ReadOnlySpan<char> pair;
                if (ampIdx >= 0)
                {
                    pair = remaining[..ampIdx];
                    remaining = remaining[(ampIdx + 1)..];
                }
                else
                {
                    pair = remaining;
                    remaining = ReadOnlySpan<char>.Empty;
                }

                if (pair.IsEmpty) continue;
                int eqIdx = pair.IndexOf('=');
                if (eqIdx >= 0)
                {
                    var key = SafeUnescape(pair[..eqIdx].ToString());
                    // Preserve literal '+' characters (common in Base64 publickey/pbk/reserved parameters)
                    var val = SafeUnescape(pair[(eqIdx + 1)..].ToString());
                    dict[key] = val;
                }
                else
                {
                    dict[SafeUnescape(pair.ToString())] = string.Empty;
                }
            }
            return dict;
        }

        private static string GetQuery(Dictionary<string, string> q, string key, string fallback)
            => q.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : fallback;

        private static string DecodeFragment(string fragment, string fallback)
        {
            var f = fragment.TrimStart('#');
            if (string.IsNullOrWhiteSpace(f)) return fallback;
            return SafeUnescape(f);
        }

        private static string FirstHost(string? host)
        {
            if (string.IsNullOrWhiteSpace(host)) return string.Empty;
            int comma = host.IndexOf(',');
            return (comma >= 0 ? host[..comma] : host).Trim();
        }

        private static string UnwrapIpv6(string host)
            => host.Length >= 2 && host[0] == '[' && host[^1] == ']' ? host[1..^1] : host;

        private static bool TrySplitHostPort(string hostPort, out string host, out int port)
        {
            host = string.Empty;
            port = 0;
            hostPort = hostPort.Trim().TrimEnd('/');
            if (hostPort.StartsWith('['))
            {
                var closeIdx = hostPort.IndexOf(']');
                if (closeIdx < 0 || closeIdx + 2 > hostPort.Length || hostPort[closeIdx + 1] != ':')
                    return false;
                host = hostPort[1..closeIdx];
                return int.TryParse(hostPort[(closeIdx + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out port)
                    && port is >= 1 and <= 65535;
            }

            var colon = hostPort.LastIndexOf(':');
            // Reject unbracketed IPv6 literals (multiple colons) so they are not misparsed as host:port
            if (colon <= 0 || hostPort.IndexOf(':') != colon) return false;
            host = hostPort[..colon];
            return int.TryParse(hostPort[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port)
                && port is >= 1 and <= 65535;
        }

        private static bool IsTrue(string value)
            => value == "1" || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);

        private static string GetJsonString(JsonElement el, string prop, string fallback = "")
        {
            if (!el.TryGetProperty(prop, out var v)) return fallback;
            return v.ValueKind switch
            {
                JsonValueKind.String => v.GetString() ?? fallback,
                JsonValueKind.Number => v.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                _ => fallback
            };
        }

        private static int GetJsonInt(JsonElement el, string prop, int fallback = 0)
        {
            if (!el.TryGetProperty(prop, out var v)) return fallback;
            if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)) return n;
            if (v.ValueKind == JsonValueKind.String && int.TryParse(v.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)) return parsed;
            return fallback;
        }

        private static bool GetJsonBool(JsonElement el, string prop)
        {
            if (!el.TryGetProperty(prop, out var v)) return false;
            if (v.ValueKind == JsonValueKind.True) return true;
            if (v.ValueKind == JsonValueKind.String) return IsTrue(v.GetString() ?? "");
            if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)) return n != 0;
            return false;
        }
    }
}
