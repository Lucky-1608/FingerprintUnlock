using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace FingerprintUnlock.Service;

/// <summary>
/// Minimal RFC 6762 / RFC 6763 mDNS responder advertising _fingerprintunlock._tcp.local.
/// Allows paired Android devices to discover the PC's current LAN IP automatically after Wi-Fi/DHCP changes.
/// </summary>
public sealed class MdnsAdvertiser : BackgroundService
{
    public const string ServiceType = "_fingerprintunlock._tcp.local";
    private const string ServicesMetaQuery = "_services._dns-sd._udp.local";
    private const int MdnsPort = 5353;
    private static readonly IPAddress MulticastAddress = IPAddress.Parse("224.0.0.251");
    private static readonly IPEndPoint MulticastEndPoint = new(MulticastAddress, MdnsPort);

    private readonly string _machineName;
    private readonly string _instanceName;
    private readonly string _hostName;
    private readonly string _fpPrefix;
    private readonly ushort _port;
    private readonly ILogger<MdnsAdvertiser> _logger;

    public MdnsAdvertiser(string fingerprintHex, int port, ILogger<MdnsAdvertiser> logger)
    {
        _machineName = SanitizeLabel(Environment.MachineName);
        _instanceName = $"{_machineName}.{ServiceType}";
        _hostName = $"{_machineName}.local";
        _fpPrefix = fingerprintHex.Length >= 16 ? fingerprintHex[..16].ToLowerInvariant() : fingerprintHex.ToLowerInvariant();
        _port = (ushort)port;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        UdpClient? udp = null;
        NetworkAddressChangedEventHandler? onAddrChanged = null;
        try
        {
            udp = new UdpClient { ExclusiveAddressUse = false };
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, MdnsPort));
            udp.JoinMulticastGroup(MulticastAddress);

            // Announce on startup and whenever the network interface/IP changes
            SendAnnouncement(udp);
            onAddrChanged = (_, _) =>
            {
                try { SendAnnouncement(udp); } catch { }
            };
            NetworkChange.NetworkAddressChanged += onAddrChanged;

            _logger.LogInformation("mDNS advertiser listening on 224.0.0.251:5353 for {Instance}", _instanceName);

            while (!stoppingToken.IsCancellationRequested)
            {
                var result = await udp.ReceiveAsync(stoppingToken);
                if (IsMatchingQuery(result.Buffer, _instanceName, _hostName))
                {
                    SendAnnouncement(udp);
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "mDNS advertiser stopped (non-fatal; manual IP still works)");
        }
        finally
        {
            if (onAddrChanged is not null) NetworkChange.NetworkAddressChanged -= onAddrChanged;
            udp?.Dispose();
        }
    }

    private void SendAnnouncement(UdpClient udp)
    {
        var ip = GetLocalIpv4();
        if (ip is null) return;
        var packet = BuildAnnouncementPacket(_instanceName, _hostName, _machineName, _fpPrefix, _port, ip);
        udp.Send(packet, packet.Length, MulticastEndPoint);
    }

    public static byte[] BuildAnnouncementPacket(
        string instanceName,
        string hostName,
        string displayHost,
        string fpPrefix,
        ushort port,
        IPAddress ipv4,
        uint ttlSeconds = 120)
    {
        using var ms = new MemoryStream(256);

        // DNS Header: ID=0, Flags=0x8400 (Response + Authoritative), QD=0, AN=4, NS=0, AR=0
        WriteUInt16BE(ms, 0x0000);
        WriteUInt16BE(ms, 0x8400);
        WriteUInt16BE(ms, 0);
        WriteUInt16BE(ms, 4);
        WriteUInt16BE(ms, 0);
        WriteUInt16BE(ms, 0);

        // 1. PTR: _fingerprintunlock._tcp.local -> <instance>
        var ptrData = EncodeDnsName(instanceName);
        WriteRecord(ms, ServiceType, type: 12, rrClass: 0x0001, ttlSeconds, ptrData);

        // 2. SRV: <instance> -> priority=0, weight=0, port, target=<hostName>
        using (var srv = new MemoryStream(64))
        {
            WriteUInt16BE(srv, 0);
            WriteUInt16BE(srv, 0);
            WriteUInt16BE(srv, port);
            var target = EncodeDnsName(hostName);
            srv.Write(target, 0, target.Length);
            WriteRecord(ms, instanceName, type: 33, rrClass: 0x8001, ttlSeconds, srv.ToArray());
        }

        // 3. TXT: <instance> -> "fp=<prefix>", "host=<displayHost>"
        using (var txt = new MemoryStream(64))
        {
            WriteTxtEntry(txt, $"fp={fpPrefix}");
            WriteTxtEntry(txt, $"host={displayHost}");
            WriteRecord(ms, instanceName, type: 16, rrClass: 0x8001, ttlSeconds, txt.ToArray());
        }

        // 4. A: <hostName> -> IPv4 bytes
        var addrBytes = ipv4.GetAddressBytes();
        WriteRecord(ms, hostName, type: 1, rrClass: 0x8001, ttlSeconds, addrBytes);

        return ms.ToArray();
    }

    public static bool IsMatchingQuery(ReadOnlySpan<byte> packet, string instanceName, string hostName)
    {
        if (packet.Length < 12) return false;
        var flags = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        if ((flags & 0x8000) != 0) return false; // Ignore responses

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        var offset = 12;
        for (int i = 0; i < qdCount && offset < packet.Length; i++)
        {
            if (!TryReadDnsName(packet, ref offset, out var qname)) return false;
            if (offset + 4 > packet.Length) return false;
            offset += 4; // QTYPE + QCLASS

            if (qname.Equals(ServiceType, StringComparison.OrdinalIgnoreCase) ||
                qname.Equals(ServicesMetaQuery, StringComparison.OrdinalIgnoreCase) ||
                qname.Equals(instanceName, StringComparison.OrdinalIgnoreCase) ||
                qname.Equals(hostName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool TryReadDnsName(ReadOnlySpan<byte> packet, ref int offset, out string name)
    {
        var sb = new StringBuilder();
        var jumped = false;
        var cursor = offset;
        var jumps = 0;

        while (cursor < packet.Length)
        {
            var len = packet[cursor];
            if (len == 0)
            {
                cursor++;
                if (!jumped) offset = cursor;
                name = sb.ToString();
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (cursor + 1 >= packet.Length || ++jumps > 8) { name = ""; return false; }
                var ptr = ((len & 0x3F) << 8) | packet[cursor + 1];
                if (!jumped) offset = cursor + 2;
                jumped = true;
                cursor = ptr;
                continue;
            }
            cursor++;
            if (cursor + len > packet.Length) { name = ""; return false; }
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(packet.Slice(cursor, len)));
            cursor += len;
        }
        name = "";
        return false;
    }

    private static void WriteRecord(MemoryStream ms, string name, ushort type, ushort rrClass, uint ttl, byte[] rdata)
    {
        var encoded = EncodeDnsName(name);
        ms.Write(encoded, 0, encoded.Length);
        WriteUInt16BE(ms, type);
        WriteUInt16BE(ms, rrClass);
        WriteUInt32BE(ms, ttl);
        WriteUInt16BE(ms, (ushort)rdata.Length);
        ms.Write(rdata, 0, rdata.Length);
    }

    private static byte[] EncodeDnsName(string name)
    {
        using var ms = new MemoryStream(name.Length + 2);
        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            var bytes = Encoding.UTF8.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes, 0, bytes.Length);
        }
        ms.WriteByte(0);
        return ms.ToArray();
    }

    private static void WriteTxtEntry(MemoryStream ms, string entry)
    {
        var bytes = Encoding.UTF8.GetBytes(entry);
        ms.WriteByte((byte)bytes.Length);
        ms.Write(bytes, 0, bytes.Length);
    }

    private static void WriteUInt16BE(MemoryStream ms, ushort val)
    {
        ms.WriteByte((byte)(val >> 8));
        ms.WriteByte((byte)(val & 0xFF));
    }

    private static void WriteUInt32BE(MemoryStream ms, uint val)
    {
        ms.WriteByte((byte)(val >> 24));
        ms.WriteByte((byte)((val >> 16) & 0xFF));
        ms.WriteByte((byte)((val >> 8) & 0xFF));
        ms.WriteByte((byte)(val & 0xFF));
    }

    private static string SanitizeLabel(string raw)
    {
        var sb = new StringBuilder();
        foreach (var c in raw)
            if (char.IsLetterOrDigit(c) || c == '-') sb.Append(c);
        return sb.Length > 0 ? sb.ToString() : "WindowsPC";
    }

    private static IPAddress? GetLocalIpv4()
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, 0);
            s.Connect("8.8.8.8", 65530);
            return (s.LocalEndPoint as IPEndPoint)?.Address;
        }
        catch { return null; }
    }
}
