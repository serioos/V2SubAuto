using System;
using System.Collections.Generic;
using V2SubAuto.Models;

namespace V2SubAuto.Services
{
    /// <summary>
    /// High-throughput port of V2RayN's ConfigDbHandler.DedupServerList & CompareProfileItem,
    /// using a zero-allocation IEqualityComparer&lt;ProxyNode&gt; over all identity, transport, and TLS/Reality fields.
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

                return x.Protocol == y.Protocol
                    && x.Port == y.Port
                    && x.VmessAlterId == y.VmessAlterId
                    && x.WgMtu == y.WgMtu
                    && x.AllowInsecure == y.AllowInsecure
                    && EqTrimIgnoreCase(x.Address, y.Address)
                    && EqExact(x.Password, y.Password)
                    && EqExact(x.Username, y.Username)
                    && EqTrimIgnoreCase(x.VlessEncryption, y.VlessEncryption)
                    && EqTrimIgnoreCase(x.SsMethod, y.SsMethod)
                    && EqExact(x.SsPlugin, y.SsPlugin)
                    && EqTrimIgnoreCase(x.VmessSecurity, y.VmessSecurity)
                    && EqTrimIgnoreCase(x.Network, y.Network)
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
                    && EqTrimIgnoreCase(x.StreamSecurity, y.StreamSecurity)
                    && EqTrimIgnoreCase(x.Flow, y.Flow)
                    && EqExact(x.SalamanderPass, y.SalamanderPass)
                    && EqTrimIgnoreCase(x.Hysteria2Ports, y.Hysteria2Ports)
                    && EqTrimIgnoreCase(x.Hysteria2HopInterval, y.Hysteria2HopInterval)
                    && EqTrimIgnoreCase(x.CongestionControl, y.CongestionControl)
                    && EqTrimIgnoreCase(x.Sni, y.Sni)
                    && EqTrimIgnoreCase(x.Alpn, y.Alpn)
                    && EqTrimIgnoreCase(x.Fingerprint, y.Fingerprint)
                    && EqExact(x.PublicKey, y.PublicKey)
                    && EqExact(x.ShortId, y.ShortId)
                    && EqExact(x.SpiderX, y.SpiderX)
                    && EqExact(x.CertificatePinSha256, y.CertificatePinSha256)
                    && EqExact(x.WgLocalAddress, y.WgLocalAddress)
                    && EqExact(x.WgReserved, y.WgReserved);
            }

            public int GetHashCode(ProxyNode n)
            {
                var hc = new HashCode();
                hc.Add((int)n.Protocol);
                hc.Add(n.Port);
                hc.Add(n.VmessAlterId);
                hc.Add(n.WgMtu);
                hc.Add(n.AllowInsecure);
                AddTrimIgnoreCase(ref hc, n.Address);
                AddExact(ref hc, n.Password);
                AddExact(ref hc, n.Username);
                AddTrimIgnoreCase(ref hc, n.VlessEncryption);
                AddTrimIgnoreCase(ref hc, n.SsMethod);
                AddExact(ref hc, n.SsPlugin);
                AddTrimIgnoreCase(ref hc, n.VmessSecurity);
                AddTrimIgnoreCase(ref hc, n.Network);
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
                AddTrimIgnoreCase(ref hc, n.StreamSecurity);
                AddTrimIgnoreCase(ref hc, n.Flow);
                AddExact(ref hc, n.SalamanderPass);
                AddTrimIgnoreCase(ref hc, n.Hysteria2Ports);
                AddTrimIgnoreCase(ref hc, n.Hysteria2HopInterval);
                AddTrimIgnoreCase(ref hc, n.CongestionControl);
                AddTrimIgnoreCase(ref hc, n.Sni);
                AddTrimIgnoreCase(ref hc, n.Alpn);
                AddTrimIgnoreCase(ref hc, n.Fingerprint);
                AddExact(ref hc, n.PublicKey);
                AddExact(ref hc, n.ShortId);
                AddExact(ref hc, n.SpiderX);
                AddExact(ref hc, n.CertificatePinSha256);
                AddExact(ref hc, n.WgLocalAddress);
                AddExact(ref hc, n.WgReserved);
                return hc.ToHashCode();
            }
        }
    }
}
