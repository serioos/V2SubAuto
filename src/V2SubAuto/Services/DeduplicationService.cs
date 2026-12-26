using System;
using System.Collections.Generic;
using V2SubAuto.Models;

namespace V2SubAuto.Services
{
    /// <summary>
    /// High-throughput port of V2RayN's ConfigDbHandler.DedupServerList & CompareProfileItem,
    /// using an IEqualityComparer&lt;ProxyNode&gt; over protocol-scoped identity, normalized transport, and TLS/Reality fields.
    /// </summary>
    public static class DeduplicationService
    {
        public static List<ProxyNode> RemoveDuplicates(IReadOnlyList<ProxyNode> nodes, bool keepOlderDedupl)
        {
            if (nodes.Count <= 1)
                return new List<ProxyNode>(nodes);

            var seen = new HashSet<ProxyNode>(nodes.Count, ProxyNodeEqualityComparer.Instance);
            var kept = new List<ProxyNode>(nodes.Count);

            if (keepOlderDedupl)
            {
                for (int i = 0; i < nodes.Count; i++)
                {
                    var item = nodes[i];
                    if (seen.Add(item))
                    {
                        kept.Add(item);
                    }
                }
            }
            else
            {
                for (int i = nodes.Count - 1; i >= 0; i--)
                {
                    var item = nodes[i];
                    if (seen.Add(item))
                    {
                        kept.Add(item);
                    }
                }
                kept.Reverse();
            }

            return kept;
        }

        private sealed class ProxyNodeEqualityComparer : IEqualityComparer<ProxyNode>
        {
            public static readonly ProxyNodeEqualityComparer Instance = new();

            private static ReadOnlySpan<char> TrimSpan(string? s) =>
                string.IsNullOrEmpty(s) ? ReadOnlySpan<char>.Empty : s.AsSpan().Trim();

            private static string NormalizeSecurity(string? s)
            {
                var span = TrimSpan(s);
                if (span.IsEmpty || span.Equals("none", StringComparison.OrdinalIgnoreCase))
                    return string.Empty;
                return span.ToString().ToLowerInvariant();
            }

            private static string NormalizeNet(string? s)
            {
                var span = TrimSpan(s);
                if (span.IsEmpty || span.Equals("raw", StringComparison.OrdinalIgnoreCase))
                    return "tcp";
                if (span.Equals("http", StringComparison.OrdinalIgnoreCase))
                    return "h2";
                return span.ToString().ToLowerInvariant();
            }

            private static string CanonicalizeCsv(string? s)
            {
                if (string.IsNullOrWhiteSpace(s)) return string.Empty;
                if (!s.Contains(',')) return s.Trim().ToLowerInvariant();
                var parts = s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                for (int i = 0; i < parts.Length; i++) parts[i] = parts[i].ToLowerInvariant();
                Array.Sort(parts, StringComparer.Ordinal);
                return string.Join(',', parts);
            }

            private static bool EqExact(string? a, string? b) =>
                string.Equals(a ?? string.Empty, b ?? string.Empty, StringComparison.Ordinal);

            private static bool EqTrimIgnoreCase(string? a, string? b) =>
                TrimSpan(a).Equals(TrimSpan(b), StringComparison.OrdinalIgnoreCase);

            private static void AddTrimIgnoreCase(ref HashCode hc, string? s)
            {
                var span = TrimSpan(s);
                hc.Add(string.GetHashCode(span, StringComparison.OrdinalIgnoreCase));
            }

            private static void AddExact(ref HashCode hc, string? s)
            {
                hc.Add(s ?? string.Empty, StringComparer.Ordinal);
            }

            public bool Equals(ProxyNode? x, ProxyNode? y)
            {
                if (ReferenceEquals(x, y)) return true;
                if (x is null || y is null) return false;

                var secX = NormalizeSecurity(x.StreamSecurity);
                var secY = NormalizeSecurity(y.StreamSecurity);
                if (!string.Equals(secX, secY, StringComparison.Ordinal))
                    return false;

                bool hasSec = secX.Length > 0;
                bool isReality = secX == "reality";

                return x.Protocol == y.Protocol
                    && x.Port == y.Port
                    && x.VmessAlterId == y.VmessAlterId
                    && x.WgMtu == y.WgMtu
                    && (!hasSec || x.AllowInsecure == y.AllowInsecure)
                    && EqTrimIgnoreCase(x.Address, y.Address)
                    && EqExact(x.Password, y.Password)
                    && EqExact(x.Username, y.Username)
                    && EqTrimIgnoreCase(x.VlessEncryption, y.VlessEncryption)
                    && EqTrimIgnoreCase(x.SsMethod, y.SsMethod)
                    && EqExact(x.SsPlugin, y.SsPlugin)
                    && EqTrimIgnoreCase(x.VmessSecurity, y.VmessSecurity)
                    && string.Equals(NormalizeNet(x.Network), NormalizeNet(y.Network), StringComparison.Ordinal)
                    && EqTrimIgnoreCase(x.RawHeaderType, y.RawHeaderType)
                    && EqTrimIgnoreCase(x.Host, y.Host)
                    && EqExact(x.Path, y.Path)
                    && EqTrimIgnoreCase(x.XhttpMode, y.XhttpMode)
                    && EqExact(x.XhttpExtra, y.XhttpExtra)
                    && EqTrimIgnoreCase(x.GrpcAuthority, y.GrpcAuthority)
                    && EqExact(x.GrpcServiceName, y.GrpcServiceName)
                    && EqTrimIgnoreCase(x.GrpcMode, y.GrpcMode)
                    && EqTrimIgnoreCase(x.KcpHeaderType, y.KcpHeaderType)
                    && EqExact(x.KcpSeed, y.KcpSeed)
                    && EqTrimIgnoreCase(x.Flow, y.Flow)
                    && EqExact(x.SalamanderPass, y.SalamanderPass)
                    && string.Equals(CanonicalizeCsv(x.Hysteria2Ports), CanonicalizeCsv(y.Hysteria2Ports), StringComparison.Ordinal)
                    && EqTrimIgnoreCase(x.Hysteria2HopInterval, y.Hysteria2HopInterval)
                    && EqTrimIgnoreCase(x.CongestionControl, y.CongestionControl)
                    && (!hasSec || EqTrimIgnoreCase(x.Sni, y.Sni))
                    && (!hasSec || string.Equals(CanonicalizeCsv(x.Alpn), CanonicalizeCsv(y.Alpn), StringComparison.Ordinal))
                    && (!hasSec || EqTrimIgnoreCase(x.Fingerprint, y.Fingerprint))
                    && (!isReality || EqExact(x.PublicKey, y.PublicKey))
                    && (!isReality || EqExact(x.ShortId, y.ShortId))
                    && (!isReality || EqExact(x.SpiderX, y.SpiderX))
                    && (!hasSec || EqExact(x.CertificatePinSha256, y.CertificatePinSha256))
                    && EqExact(x.WgLocalAddress, y.WgLocalAddress)
                    && EqExact(x.WgReserved, y.WgReserved);
            }

            public int GetHashCode(ProxyNode n)
            {
                var sec = NormalizeSecurity(n.StreamSecurity);
                bool hasSec = sec.Length > 0;
                bool isReality = sec == "reality";

                var hc = new HashCode();
                hc.Add((int)n.Protocol);
                hc.Add(n.Port);
                hc.Add(n.VmessAlterId);
                hc.Add(n.WgMtu);
                hc.Add(hasSec && n.AllowInsecure);
                AddTrimIgnoreCase(ref hc, n.Address);
                AddExact(ref hc, n.Password);
                AddExact(ref hc, n.Username);
                AddTrimIgnoreCase(ref hc, n.VlessEncryption);
                AddTrimIgnoreCase(ref hc, n.SsMethod);
                AddExact(ref hc, n.SsPlugin);
                AddTrimIgnoreCase(ref hc, n.VmessSecurity);
                AddExact(ref hc, NormalizeNet(n.Network));
                AddTrimIgnoreCase(ref hc, n.RawHeaderType);
                AddTrimIgnoreCase(ref hc, n.Host);
                AddExact(ref hc, n.Path);
                AddTrimIgnoreCase(ref hc, n.XhttpMode);
                AddExact(ref hc, n.XhttpExtra);
                AddTrimIgnoreCase(ref hc, n.GrpcAuthority);
                AddExact(ref hc, n.GrpcServiceName);
                AddTrimIgnoreCase(ref hc, n.GrpcMode);
                AddTrimIgnoreCase(ref hc, n.KcpHeaderType);
                AddExact(ref hc, n.KcpSeed);
                AddExact(ref hc, sec);
                AddTrimIgnoreCase(ref hc, n.Flow);
                AddExact(ref hc, n.SalamanderPass);
                AddExact(ref hc, CanonicalizeCsv(n.Hysteria2Ports));
                AddTrimIgnoreCase(ref hc, n.Hysteria2HopInterval);
                AddTrimIgnoreCase(ref hc, n.CongestionControl);
                if (hasSec)
                {
                    AddTrimIgnoreCase(ref hc, n.Sni);
                    AddExact(ref hc, CanonicalizeCsv(n.Alpn));
                    AddTrimIgnoreCase(ref hc, n.Fingerprint);
                    AddExact(ref hc, n.CertificatePinSha256);
                }
                if (isReality)
                {
                    AddExact(ref hc, n.PublicKey);
                    AddExact(ref hc, n.ShortId);
                    AddExact(ref hc, n.SpiderX);
                }
                AddExact(ref hc, n.WgLocalAddress);
                AddExact(ref hc, n.WgReserved);
                return hc.ToHashCode();
            }
        }
    }
}
