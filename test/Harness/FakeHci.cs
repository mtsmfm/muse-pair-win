// A fake USB Bluetooth radio with a phone connected to it, for driving HciGattServer without hardware. It answers
// HCI commands like a controller, returns ACL buffer credits, splits the phone's L2CAP frames into 27-byte ACL
// fragments, and plays the phone's GATT client: discovery from scratch, MTU exchange, subscribing to TX.
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using MusePair;

sealed class FakeHci : IHciTransport
{
    const ushort Conn = 0x0040;
    const int AclLen = 27;
    public event Action<byte[]>? Event;
    public event Action<byte[]>? Acl;
    readonly BlockingCollection<(bool evt, byte[] p)> _toHost = new();
    readonly BlockingCollection<byte[]> _attResponses = new();
    readonly List<byte> _fromHost = new();
    int _fromHostExpected;
    public readonly Dictionary<ushort, byte[]> Commands = new();
    public Action<byte[]>? OnNotification;
    public Action? OnDisconnectCommand;
    public static void Check(bool ok, string what)
    {
        Console.Error.WriteLine((ok ? "PASS " : "FAIL ") + what);
        if (!ok) Environment.Exit(1);
    }

    public void Start()
    {
        new Thread(() =>
        {
            foreach (var (evt, p) in _toHost.GetConsumingEnumerable())
                if (evt) Event?.Invoke(p); else Acl?.Invoke(p);
        }) { IsBackground = true }.Start();
    }

    void PushEvent(byte code, params byte[] p) => _toHost.Add((true, [code, (byte)p.Length, .. p]));

    public void SendCommand(byte[] packet)
    {
        ushort op = BinaryPrimitives.ReadUInt16LittleEndian(packet);
        lock (Commands) Commands[op] = packet[3..];
        byte[] ret = op switch
        {
            0x1001 => [0, 0x0B, 0, 0, 0x0B, 0x5D, 0x00, 0x34, 0x12],
            0x1009 => [0, 1, 2, 3, 4, 5, 6],
            0x2002 => [0, AclLen, 0, 3],                 // 3 buffers: makes the host wait for credits
            _ => [0],
        };
        if (op == 0x0406)
        {
            PushEvent(0x0F, 0, 1, 0x06, 0x04);
            OnDisconnectCommand?.Invoke();
            PushEvent(0x05, 0, (byte)Conn, Conn >> 8, 0x16);
            return;
        }
        PushEvent(0x0E, [1, (byte)op, (byte)(op >> 8), .. ret]);
    }

    public void SendAcl(byte[] packet)
    {
        ushort hf = BinaryPrimitives.ReadUInt16LittleEndian(packet);
        int len = BinaryPrimitives.ReadUInt16LittleEndian(packet.AsSpan(2));
        if (len > AclLen) Check(false, $"host sent an ACL fragment of {len} > {AclLen}");
        var data = packet[4..];
        PushEvent(0x13, 1, (byte)Conn, Conn >> 8, 1, 0);       // Number Of Completed Packets
        if ((hf >> 12 & 3) == 0) { _fromHost.Clear(); _fromHostExpected = BinaryPrimitives.ReadUInt16LittleEndian(data) + 4; }
        _fromHost.AddRange(data);
        if (_fromHost.Count < _fromHostExpected) return;
        var frame = _fromHost.ToArray();
        _fromHost.Clear();
        int cid = BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan(2));
        var pdu = frame[4..];
        if (cid != 4) return;
        if (pdu[0] == 0x1B) OnNotification?.Invoke(pdu);
        else _attResponses.Add(pdu);
    }

    // -- the phone ------------------------------------------------------------------------

    public void Connect() => PushEvent(0x3E, 0x01, 0, (byte)Conn, Conn >> 8, 0x01, 0, 1, 2, 3, 4, 5, 6, 24, 0, 0, 0, 0xF4, 0x01, 0);

    public void PhoneSend(byte[] pdu)
    {
        byte[] frame = [(byte)pdu.Length, (byte)(pdu.Length >> 8), 4, 0, .. pdu];
        for (int off = 0; off < frame.Length; off += AclLen)
        {
            int n = Math.Min(AclLen, frame.Length - off);
            int hf = Conn | ((off == 0 ? 2 : 1) << 12);
            _toHost.Add((false, [(byte)hf, (byte)(hf >> 8), (byte)n, (byte)(n >> 8), .. frame.AsSpan(off, n)]));
        }
    }

    public byte[] Request(params byte[] pdu)
    {
        PhoneSend(pdu);
        if (!_attResponses.TryTake(out var r, 3000)) Check(false, $"no ATT response to {pdu[0]:x2}");
        return r!;
    }

    static ushort U16(byte[] b, int at) => BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(at));
    static byte[] Uuid128(string s) { var b = Convert.FromHexString(s.Replace("-", "")); Array.Reverse(b); return b; }

    /// <summary>GATT client discovery like a phone's; returns (RX value handle, TX value handle, TX CCCD handle).</summary>
    public (ushort rx, ushort tx, ushort cccd, int mtu) Discover(string expectedName)
    {
        // The first request goes out before the connection event, as it can over USB (ACL and events come on
        // different pipes): the host must hold it, not drop it.
        PhoneSend([0x02, 185, 0]);
        Connect();
        if (!_attResponses.TryTake(out var mtuResp, 5000)) Check(false, "ACL before the connection event was dropped");
        Check(mtuResp[0] == 0x03, $"MTU exchange answered (server {U16(mtuResp, 1)})");
        int mtu = Math.Min(185, (int)U16(mtuResp, 1));

        // primary services
        var services = new List<(ushort start, ushort end, byte[] uuid)>();
        ushort from = 1;
        while (true)
        {
            var r = Request(0x10, (byte)from, (byte)(from >> 8), 0xFF, 0xFF, 0x00, 0x28);
            if (r[0] == 0x01) { Check(r[4] == 0x0A, "service discovery ends with Attribute Not Found"); break; }
            int len = r[1];
            for (int i = 2; i + len <= r.Length; i += len)
                services.Add((U16(r, i), U16(r, i + 2), r[(i + 4)..(i + len)]));
            ushort last = services[^1].end;
            if (last == 0xFFFF) break;
            from = (ushort)(last + 1);
        }
        Check(services.Count == 3, $"3 primary services ({services.Count})");
        var setup = services.FirstOrDefault(s => s.uuid.SequenceEqual(Uuid128("7fdd3d1c-38ea-46cf-8b46-314ecf5f240c")));
        Check(setup.start != 0, "setup service found by its 128-bit UUID");

        // Find By Type Value for the setup service (iOS does this)
        var fbt = Request([0x06, 1, 0, 0xFF, 0xFF, 0x00, 0x28, .. Uuid128("7fdd3d1c-38ea-46cf-8b46-314ecf5f240c")]);
        Check(fbt[0] == 0x07 && U16(fbt, 1) == setup.start && U16(fbt, 3) == setup.end, "Find By Type Value finds the setup service");

        // characteristics in the setup service
        var chars = new List<(ushort decl, byte props, ushort value, byte[] uuid)>();
        from = setup.start;
        while (from <= setup.end)
        {
            var r = Request(0x08, (byte)from, (byte)(from >> 8), (byte)setup.end, (byte)(setup.end >> 8), 0x03, 0x28);
            if (r[0] == 0x01) break;
            int len = r[1];
            for (int i = 2; i + len <= r.Length; i += len)
                chars.Add((U16(r, i), r[i + 2], U16(r, i + 3), r[(i + 5)..(i + len)]));
            from = (ushort)(chars[^1].value + 1);
        }
        var rx = chars.First(c => c.uuid.SequenceEqual(Uuid128("4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01")));
        var tx = chars.First(c => c.uuid.SequenceEqual(Uuid128("d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c")));
        Check(rx.props == 0x0C, "RX is write + write without response");
        Check(tx.props == 0x12, "TX is read + notify");

        // descriptors of TX
        var fi = Request(0x04, (byte)(tx.value + 1), (byte)((tx.value + 1) >> 8), (byte)setup.end, (byte)(setup.end >> 8));
        Check(fi[0] == 0x05 && fi[1] == 1 && U16(fi, 4) == 0x2902, "TX has a CCCD");
        ushort cccd = U16(fi, 2);

        // the GAP name, as the app reads it
        var name = Request(0x08, 1, 0, 0xFF, 0xFF, 0x00, 0x2A);
        Check(name[0] == 0x09 && Encoding.UTF8.GetString(name, 4, name[1] - 2) == expectedName, $"GAP Device Name is {expectedName}");

        // a long read with offsets
        var rb = Request(0x0C, (byte)tx.value, (byte)(tx.value >> 8), 0, 0);
        Check(rb[0] == 0x0D, "Read Blob answered");

        // errors
        var bad = Request(0x0A, 0xF0, 0x00);
        Check(bad[0] == 0x01 && bad[4] == 0x01, "reading a missing handle gives Invalid Handle");
        var wr = Request(0x12, (byte)tx.value, (byte)(tx.value >> 8), 1);
        Check(wr[0] == 0x01 && wr[4] == 0x03, "writing TX is refused");
        var unk = Request(0x20, 0, 0);
        Check(unk[0] == 0x01 && unk[4] == 0x06, "an unknown request gives Request Not Supported");

        // subscribe
        var sub = Request(0x12, (byte)cccd, (byte)(cccd >> 8), 1, 0);
        Check(sub[0] == 0x13, "notifications on");
        return (rx.value, tx.value, cccd, mtu);
    }
}
