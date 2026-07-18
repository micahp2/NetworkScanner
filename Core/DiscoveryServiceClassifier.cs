using System;
using System.Collections.Generic;
using System.Linq;

namespace NetworkScanner.Core
{
    /// <summary>
    /// Classifies common LAN discovery service types from mDNS names and SSDP headers.
    /// </summary>
    public static class DiscoveryServiceClassifier
    {
        public const string ProtocolMdns = "mDNS";
        public const string ProtocolSsdp = "SSDP";

        private static readonly (string Token, string Label)[] KnownServices =
        {
            ("_matter._tcp", "Matter"),
            ("_matterc._udp", "Matter"),
            ("_matterd._udp", "Matter"),
            ("_hap._tcp", "HomeKit"),
            ("_homekit._tcp", "HomeKit"),
            ("_airplay._tcp", "AirPlay"),
            ("_raop._tcp", "AirPlay"),
            ("_googlecast._tcp", "Cast"),
            ("_companion-link._tcp", "Companion"),
            ("_printer._tcp", "Printer"),
            ("_ipp._tcp", "Printer"),
            ("_ipps._tcp", "Printer"),
            ("_pdl-datastream._tcp", "Printer"),
            ("_http._tcp", "HTTP"),
            ("_https._tcp", "HTTPS"),
            ("_ssh._tcp", "SSH"),
            ("_smb._tcp", "SMB"),
            ("_afpovertcp._tcp", "AFP"),
            ("_device-info._tcp", "DeviceInfo"),
            ("_services._dns-sd._udp", "DNS-SD"),
            ("_spotify-connect._tcp", "Spotify"),
            ("_sonos._tcp", "Sonos"),
            ("_androidtvremote2._tcp", "AndroidTV"),
            ("_nvstream._tcp", "GameStream"),
            ("_xbox._tcp", "Xbox"),
            ("_rfb._tcp", "VNC"),
            ("_workstation._tcp", "Workstation"),
            ("_lb._dns-sd._udp", "DNS-SD"),
        };

        public static IReadOnlyList<string> ClassifyDnsNames(IEnumerable<string> names)
        {
            var labels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in names)
            {
                if (string.IsNullOrWhiteSpace(name)) continue;
                foreach (var (token, label) in KnownServices)
                {
                    if (name.Contains(token, StringComparison.OrdinalIgnoreCase))
                        labels.Add(label);
                }
            }

            if (labels.Count == 0)
                labels.Add("mDNS");

            return labels.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        }

        public static IReadOnlyList<string> ClassifySsdpHeaders(string? st, string? nt, string? usn, string? server)
        {
            var blob = $"{st} {nt} {usn} {server}";
            var labels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (ContainsAny(blob, "mediaserver", "mediaRenderer", "avtransport", "renderingcontrol"))
                labels.Add("UPnP-AV");
            if (ContainsAny(blob, "InternetGatewayDevice", "WANIPConnection", "WANPPPConnection", "WFADevice"))
                labels.Add("Router");
            if (ContainsAny(blob, "Basic:1", "rootdevice", "upnp:rootdevice"))
                labels.Add("UPnP");
            if (ContainsAny(blob, "roku", "dial"))
                labels.Add("Cast");
            if (ContainsAny(blob, "printer", "PrintBasic", "PrintEnhanced"))
                labels.Add("Printer");
            if (ContainsAny(blob, "ssdp:all", "ssdp:discover"))
                labels.Add("SSDP-Discover");

            if (labels.Count == 0)
                labels.Add("SSDP");

            return labels.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        }

        public static string PrimaryLabel(IReadOnlyList<string> labels) =>
            labels.Count == 0 ? "Unknown" : labels[0];

        public static string JoinLabels(IReadOnlyList<string> labels) =>
            labels.Count == 0 ? "Unknown" : string.Join(", ", labels);

        public static bool IsMatter(IReadOnlyList<string> labels) =>
            labels.Any(l => string.Equals(l, "Matter", StringComparison.OrdinalIgnoreCase));

        private static bool ContainsAny(string haystack, params string[] needles) =>
            needles.Any(n => haystack.Contains(n, StringComparison.OrdinalIgnoreCase));
    }
}
