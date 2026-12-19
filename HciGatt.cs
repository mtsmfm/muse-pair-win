// A minimal BLE peripheral host on raw HCI: advertising with the name and UUID the Muse app looks for, one LE
// connection, L2CAP's fixed channels, and an ATT server holding the Muse Link setup service (the same service and
// characteristics as ble_server.py). Bluetooth Core spec v5.x: Vol 4 Part E (HCI), Vol 3 Part A (L2CAP),
// Part F (ATT), Part G (GATT), Part H (SMP), Vol 3 Part C 11 (advertising data).
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;

namespace MusePair;

interface IHciTransport
{
    event Action<byte[]>? Event;
    event Action<byte[]>? Acl;
    void Start();
    void SendCommand(byte[] packet);
    void SendAcl(byte[] packet);
}

interface IBackend : ITransport
{
    Task OpenAsync();
    void StartAdvertising();
    void Stop();
}

sealed class HciException(string message, byte status = 0) : Exception(message)
{
    public byte Status { get; } = status;
}

/// <summary>One attribute of the GATT database.</summary>
sealed class Attr(ushort handle, byte[] type, byte[] value, bool readable = true, bool writable = false)
{
    public ushort Handle = handle;
    public byte[] Type = type;           // UUID, little-endian, 2 or 16 bytes
    public byte[] Value = value;
    public bool Readable = readable, Writable = writable;
    public Action<byte[]>? OnWrite;
    public Func<byte[]>? OnRead;
    public byte[] Read() => OnRead?.Invoke() ?? Value;
}

sealed class HciGattServer : IBackend
{
    static readonly byte[] SetupService = Uuid128("7fdd3d1c-38ea-46cf-8b46-314ecf5f240c");
    static readonly byte[] RxChar = Uuid128("4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01");
    static readonly byte[] TxChar = Uuid128("d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c");
    static readonly byte[] PrimaryService = U16(0x2800), Characteristic = U16(0x2803), Cccd = U16(0x2902);
    const ushort ServerMtu = 517;
    const int ChunkStaggerMs = 50;
    const int AttCid = 0x0004, SignalingCid = 0x0005, SmpCid = 0x0006;

    readonly IHciTransport _hci;
    readonly string _name;
    readonly Action<byte[]> _onWrite;
    readonly Action _onDisconnect;
    readonly List<Attr> _db = new();
    readonly object _lock = new();
    readonly SemaphoreSlim _cmdLock = new(1, 1);
    readonly SemaphoreSlim _sendLock = new(1, 1);
    TaskCompletionSource<byte[]>? _cmdWait;
    ushort _cmdOpcode;
    readonly SemaphoreSlim _aclCredits = new(0, int.MaxValue);
    int _inFlight;                                   // ACL packets the controller hasn't reported done
    readonly BlockingCollection<byte[]> _aclIn = new();
    int _aclLen = 27;
    int _connHandle = -1;
    int _mtu = Framing.DefaultAttMtu;
    bool _notify;
    byte[] _txValue = [];
    readonly Dictionary<ushort, List<byte>> _prepared = new();
    readonly List<byte> _l2capBuf = new();
    int _l2capExpected;
    volatile bool _stopped;
    ushort _txHandle, _txCccdHandle;

    public HciGattServer(IHciTransport hci, string name, Action<byte[]> onWrite, Action onDisconnect)
    {
        _hci = hci; _name = name; _onWrite = onWrite; _onDisconnect = onDisconnect;
        BuildDatabase();
        _hci.Event += OnEvent;
        _hci.Acl += p => _aclIn.Add(p);
    }

    // -- UUIDs and bytes ------------------------------------------------------------

    static byte[] U16(ushort v) => [(byte)v, (byte)(v >> 8)];

    static byte[] Uuid128(string s)
    {
        var be = Convert.FromHexString(s.Replace("-", ""));
        Array.Reverse(be);
        return be;
    }

    static ushort Le16(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadUInt16LittleEndian(b[at..]);

    // -- GATT database ----------------------------------------------------------------

    void BuildDatabase()
    {
        ushort h = 1;
        Attr Add(byte[] type, byte[] value, bool read = true, bool write = false)
        {
            var a = new Attr(h++, type, value, read, write);
            _db.Add(a);
            return a;
        }
        byte[] Decl(byte props, ushort valueHandle, byte[] uuid) => [props, (byte)valueHandle, (byte)(valueHandle >> 8), .. uuid];

        // Generic Access
        Add(PrimaryService, U16(0x1800));
        Add(Characteristic, Decl(0x02, (ushort)(h + 1), U16(0x2A00)));
        Add(U16(0x2A00), Encoding.UTF8.GetBytes(_name));
        Add(Characteristic, Decl(0x02, (ushort)(h + 1), U16(0x2A01)));
        Add(U16(0x2A01), [0, 0]);
        // Generic Attribute, with Service Changed so phones don't trust a cached database
        Add(PrimaryService, U16(0x1801));
        Add(Characteristic, Decl(0x20, (ushort)(h + 1), U16(0x2A05)));
        Add(U16(0x2A05), [0x01, 0x00, 0xFF, 0xFF], read: false);
        Add(Cccd, [0, 0], write: true);
        // Muse Link setup
        Add(PrimaryService, SetupService);
        Add(Characteristic, Decl(0x0C, (ushort)(h + 1), RxChar));              // write, write without response
        var rx = Add(RxChar, [], read: false, write: true);
        rx.OnWrite = v => _onWrite(v);
        Add(Characteristic, Decl(0x12, (ushort)(h + 1), TxChar));              // read, notify
        var tx = Add(TxChar, []);
        tx.OnRead = () => { lock (_lock) return _txValue; };
        _txHandle = tx.Handle;
        var cccd = Add(Cccd, [0, 0], write: true);
        cccd.OnWrite = v =>
        {
            lock (_lock) _notify = v.Length > 0 && (v[0] & 1) != 0;
            Log.Info($"phone {(_notify ? "subscribed to" : "unsubscribed from")} notifications");
        };
        _txCccdHandle = cccd.Handle;
    }

    ushort GroupEnd(int index)
    {
        for (int i = index + 1; i < _db.Count; i++)
            if (_db[i].Type.SequenceEqual(PrimaryService)) return (ushort)(_db[i].Handle - 1);
        return 0xFFFF;
    }

    // -- HCI commands ------------------------------------------------------------------

    byte[] Command(ushort opcode, params byte[] parameters)
    {
        _cmdLock.Wait();
        try
        {
            var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_lock) { _cmdWait = tcs; _cmdOpcode = opcode; }
            try { _hci.SendCommand([(byte)opcode, (byte)(opcode >> 8), (byte)parameters.Length, .. parameters]); }
            catch (IOException e) { throw new HciException(e.Message); }
            if (!tcs.Task.Wait(TimeSpan.FromSeconds(5)))
                throw new HciException($"HCI command {opcode:x4} timed out");
            var ret = tcs.Task.Result;
            if (ret.Length > 0 && ret[0] != 0)
                throw new HciException($"HCI command {opcode:x4} failed: status {ret[0]:x2}", ret[0]);
            return ret;
        }
        finally { lock (_lock) _cmdWait = null; _cmdLock.Release(); }
    }

    public Task OpenAsync() => Task.Run(() =>
    {
        // ACL is handled on its own thread, in order, so the reader threads never block on a reply, and so ACL
        // that the controller delivers before (on the other pipe) the event of its connection can wait for it.
        new Thread(() =>
        {
            foreach (var p in _aclIn.GetConsumingEnumerable())
            {
                try { OnAcl(p); }
                catch (Exception e) { Log.Info($"handling the phone's data failed: {e.Message}"); }
            }
        }) { IsBackground = true, Name = "att" }.Start();
        _hci.Start();
        try { Command(0x0C03); }                                             // Reset
        catch (HciException e) { Log.Info($"HCI Reset failed: {e.Message}"); }
        byte[] ver = [];
        try { ver = Command(0x1001); }                                       // Read Local Version Information
        catch (HciException e) { Log.Info($"reading the radio's version failed: {e.Message}"); }
        if (ver.Length >= 9)
            Log.Info($"radio: HCI version {ver[1]}, manufacturer {Le16(ver, 5):x4}, LMP subversion {Le16(ver, 7):x4}");
        if (ver.Length < 9 || Le16(ver, 5) == 0x0002) ProbeIntel();
        Command(0x0C01, 0xFF, 0xFF, 0xFB, 0xFF, 0x07, 0xF8, 0xBF, 0x3D);    // Set Event Mask (with LE Meta)
        Command(0x2001, 0x45, 0x02, 0, 0, 0, 0, 0, 0);                       // LE Set Event Mask: conn complete, update, data length, enhanced conn
        var buf = Command(0x2002);                                           // LE Read Buffer Size
        int len = Le16(buf, 1), num = buf[3];
        if (len == 0 || num == 0)
        {
            var b = Command(0x1005);                                         // Read Buffer Size (shared with BR/EDR)
            len = Le16(b, 1); num = Le16(b, 4);
        }
        _aclLen = Math.Max(27, len);
        _aclCredits.Release(Math.Max(1, num));
        Log.Debug($"LE ACL: {num} buffers of {len} bytes");
        try { Command(0x2024, 0xFB, 0x00, 0x48, 0x08); } catch (HciException) { } // LE Write Suggested Default Data Length
        // A fresh static random address rather than the radio's own: phones cache a name per address, and may know
        // this one as the PC.
        var rnd = System.Security.Cryptography.RandomNumberGenerator.GetBytes(6);
        rnd[5] |= 0xC0;
        Command(0x2005, rnd);
    });


    public void StartAdvertising()
    {
        byte[] p = [0xA0, 0x00, 0xA0, 0x00, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0x07, 0x00];
        try { Command(0x2006, p); }                                          // LE Set Advertising Parameters
        catch (HciException e) when (e.Status == 0x01)
        {
            throw new HciException("The radio doesn't know LE commands: its firmware isn't loaded (Windows' driver " +
                "loads it). Unplug/replug or restart, let Windows Bluetooth start once, then try again.");
        }
        var adv = new List<byte> { 2, 0x01, 0x06 };                          // Flags: LE General Discoverable, no BR/EDR
        adv.AddRange([17, 0x07, .. SetupService]);                           // Complete list of 128-bit UUIDs
        adv.AddRange([4, 0xFF, 0xFF, 0xFF, 0x00]);                           // Manufacturer data: the paired flag
        var name = Encoding.UTF8.GetBytes(_name);
        if (name.Length > 29) name = name[..29];
        byte[] scan = [(byte)(name.Length + 1), 0x09, .. name];              // Complete Local Name
        Command(0x2008, Pad31(adv.ToArray()));
        Command(0x2009, Pad31(scan));
        Command(0x200A, 1);
        Log.Info($"advertising as {_name}");
    }

    /// <summary>Intel radios start in a bootloader until their driver loads firmware: say which state this one is in.</summary>
    void ProbeIntel()
    {
        try
        {
            var v = Command(0xFC05);                                         // Intel Read Version
            Log.Info($"Intel version: {Convert.ToHexString(v)}");
            if (v.Length >= 10)
                Log.Info($"Intel: hw variant {v[2]:x2}, revision {v[3]:x2}, firmware variant {v[4]:x2} " +
                         (v[4] == 0x06 ? "(bootloader: no firmware loaded)" : v[4] == 0x23 ? "(operational firmware)" : ""));
        }
        catch (HciException e) { Log.Info($"Intel Read Version failed: {e.Message}"); }
        try { Log.Info($"Intel version (TLV): {Convert.ToHexString(Command(0xFC05, 0xFF))}"); }
        catch (HciException e) { Log.Debug($"Intel Read Version TLV failed: {e.Message}"); }
    }

    static byte[] Pad31(byte[] data) { var p = new byte[32]; p[0] = (byte)data.Length; data.CopyTo(p, 1); return p; }

    public void Stop()
    {
        _stopped = true;
        try
        {
            int h;
            lock (_lock) h = _connHandle;
            if (h >= 0) Command(0x0406, (byte)h, (byte)(h >> 8), 0x13);
            Command(0x200A, 0);
        }
        catch (Exception e) { Log.Debug($"stopping: {e.Message}"); }
    }

    // -- HCI events --------------------------------------------------------------------

    void OnEvent(byte[] e)
    {
        byte code = e[0];
        var p = e.AsSpan(2);
        switch (code)
        {
            case 0x0E: // Command Complete: num, opcode, return parameters
                CompleteCommand(Le16(p, 1), p[3..].ToArray());
                break;
            case 0x0F: // Command Status: status, num, opcode
                CompleteCommand(Le16(p, 2), [p[0]]);
                break;
            case 0x05: // Disconnection Complete
                if (p[0] == 0) OnDisconnected(Le16(p, 1), p[3]);
                break;
            case 0x13: // Number Of Completed Packets
                for (int i = 0; i < p[0]; i++)
                {
                    int n = Le16(p, 1 + i * 4 + 2);
                    lock (_lock) { n = Math.Min(n, _inFlight); _inFlight -= n; }
                    if (n > 0) _aclCredits.Release(n);
                }
                break;
            case 0x3E: // LE Meta
                if ((p[0] == 0x01 || p[0] == 0x0A) && p[1] == 0) OnConnected(Le16(p, 2));
                else if (p[0] == 0x01 || p[0] == 0x0A) Log.Info($"LE connection failed: status {p[1]:x2}");
                else if (p[0] == 0x07) Log.Debug($"data length: tx {Le16(p, 3)}, rx {Le16(p, 7)}");
                break;
            default:
                Log.Debug($"HCI event {code:x2} ({e.Length - 2} bytes)");
                break;
        }
    }

    void CompleteCommand(ushort opcode, byte[] ret)
    {
        TaskCompletionSource<byte[]>? w;
        lock (_lock) w = _cmdOpcode == opcode ? _cmdWait : null;
        w?.TrySetResult(ret);
    }

    void OnConnected(ushort handle)
    {
        lock (_lock)
        {
            _connHandle = handle; _mtu = Framing.DefaultAttMtu; _notify = false;
            _l2capBuf.Clear(); _l2capExpected = 0; _prepared.Clear();
            Monitor.PulseAll(_lock);
        }
        Log.Info($"phone connected (handle {handle})");
    }

    void OnDisconnected(ushort handle, byte reason)
    {
        lock (_lock)
        {
            if (handle != _connHandle) return;
            _connHandle = -1; _notify = false;
            // The controller frees a closed connection's buffers without reporting them.
            if (_inFlight > 0) { _aclCredits.Release(_inFlight); _inFlight = 0; }
        }
        Log.Info($"phone disconnected (reason {reason:x2})");
        // Off this thread: it is the one that delivers the command's completion event.
        Task.Run(() =>
        {
            _onDisconnect();
            if (_stopped) return;
            try { Command(0x200A, 1); } catch (Exception e) { Log.Info($"couldn't advertise again: {e.Message}"); }
        });
    }

    // -- ACL and L2CAP -----------------------------------------------------------------

    void OnAcl(byte[] packet)
    {
        int hf = Le16(packet, 0);
        int pb = (hf >> 12) & 3;
        var data = packet.AsSpan(4);
        lock (_lock)
        {
            if ((hf & 0xFFF) != _connHandle && _connHandle < 0)
                Monitor.Wait(_lock, TimeSpan.FromSeconds(2));    // its connection event may still be on its way
            if ((hf & 0xFFF) != _connHandle) return;
            if (pb != 0x01) { _l2capBuf.Clear(); _l2capExpected = data.Length >= 2 ? Le16(data, 0) + 4 : 0; }
            _l2capBuf.AddRange(data.ToArray());
            if (_l2capExpected == 0 || _l2capBuf.Count < _l2capExpected) return;
            data = _l2capBuf.GetRange(0, _l2capExpected).ToArray();
            _l2capBuf.Clear(); _l2capExpected = 0;
        }
        int cid = Le16(data, 2);
        var payload = data[4..].ToArray();
        switch (cid)
        {
            case AttCid: HandleAtt(payload); break;
            case SmpCid:
                if (payload.Length > 0 && payload[0] == 0x01) SendL2cap(SmpCid, [0x05, 0x05]); // Pairing Failed: not supported
                break;
            case SignalingCid:
                if (payload.Length >= 2 && payload[0] is not (0x01 or 0x13 or 0x15)) // reject requests we don't serve
                    SendL2cap(SignalingCid, [0x01, payload[1], 2, 0, 0, 0]);
                break;
        }
    }

    void SendL2cap(int cid, byte[] payload)
    {
        int handle;
        lock (_lock) handle = _connHandle;
        if (handle < 0) return;
        byte[] frame = [(byte)payload.Length, (byte)(payload.Length >> 8), (byte)cid, (byte)(cid >> 8), .. payload];
        _sendLock.Wait();
        try
        {
            for (int off = 0; off < frame.Length; off += _aclLen)
            {
                int n = Math.Min(_aclLen, frame.Length - off);
                int hf = handle | ((off == 0 ? 0 : 1) << 12);
                if (!_aclCredits.Wait(TimeSpan.FromSeconds(5))) { Log.Info("no ACL buffer free; dropping"); return; }
                lock (_lock)
                {
                    if (_connHandle != handle) { _aclCredits.Release(); return; }   // gone while we waited
                    _inFlight++;
                }
                try { _hci.SendAcl([(byte)hf, (byte)(hf >> 8), (byte)n, (byte)(n >> 8), .. frame.AsSpan(off, n)]); }
                catch (IOException e)
                {
                    lock (_lock) if (_inFlight > 0) _inFlight--;
                    _aclCredits.Release();
                    Log.Info($"sending to the phone failed: {e.Message}");
                    return;
                }
            }
        }
        finally { _sendLock.Release(); }
    }

    // -- ATT ---------------------------------------------------------------------------

    void Error(byte req, ushort handle, byte code) => SendL2cap(AttCid, [0x01, req, (byte)handle, (byte)(handle >> 8), code]);

    Attr? Find(ushort handle) => _db.FirstOrDefault(a => a.Handle == handle);

    void HandleAtt(byte[] pdu)
    {
        if (pdu.Length == 0) return;
        byte op = pdu[0];
        var p = pdu.AsSpan(1);
        int mtu;
        lock (_lock) mtu = _mtu;
        try
        {
            switch (op)
            {
                case 0x02: // Exchange MTU
                {
                    int client = Le16(p, 0);
                    lock (_lock) _mtu = Math.Max(Framing.DefaultAttMtu, Math.Min(client, ServerMtu));
                    SendL2cap(AttCid, [0x03, ServerMtu & 0xFF, ServerMtu >> 8]);
                    Log.Debug($"ATT MTU {_mtu}");
                    break;
                }
                case 0x04: FindInformation(Le16(p, 0), Le16(p, 2), mtu); break;
                case 0x06: FindByTypeValue(Le16(p, 0), Le16(p, 2), p[4..6].ToArray(), p[6..].ToArray(), mtu); break;
                case 0x08: ReadByType(Le16(p, 0), Le16(p, 2), p[4..].ToArray(), mtu); break;
                case 0x10: ReadByGroupType(Le16(p, 0), Le16(p, 2), p[4..].ToArray(), mtu); break;
                case 0x0A: ReadValue(op, Le16(p, 0), 0, mtu); break;
                case 0x0C: ReadValue(op, Le16(p, 0), Le16(p, 2), mtu); break;
                case 0x12: case 0x52: Write(op, Le16(p, 0), p[2..].ToArray()); break;
                case 0x16: // Prepare Write
                {
                    var a = Find(Le16(p, 0));
                    if (a is null) { Error(op, Le16(p, 0), 0x01); break; }
                    if (!a.Writable) { Error(op, a.Handle, 0x03); break; }
                    lock (_lock)
                    {
                        if (!_prepared.TryGetValue(a.Handle, out var q)) _prepared[a.Handle] = q = new();
                        q.AddRange(p[4..].ToArray());
                    }
                    SendL2cap(AttCid, [0x17, .. p]);
                    break;
                }
                case 0x18: // Execute Write
                {
                    List<KeyValuePair<ushort, List<byte>>> writes;
                    lock (_lock) { writes = _prepared.ToList(); _prepared.Clear(); }
                    if (p[0] == 1) foreach (var (h, v) in writes) Find(h)?.OnWrite?.Invoke(v.ToArray());
                    SendL2cap(AttCid, [0x19]);
                    break;
                }
                case 0x1E: break; // Handle Value Confirmation
                default:
                    if ((op & 0x40) == 0) Error(op, 0, 0x06); // a request we don't support; commands are ignored
                    break;
            }
        }
        catch (Exception e) when (e is ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            if ((op & 0x40) == 0) Error(op, 0, 0x04); // Invalid PDU
        }
    }

    bool InRange(ushort start, ushort end) => start != 0 && start <= end;

    void FindInformation(ushort start, ushort end, int mtu)
    {
        if (!InRange(start, end)) { Error(0x04, start, 0x01); return; }
        var found = _db.Where(a => a.Handle >= start && a.Handle <= end).ToList();
        if (found.Count == 0) { Error(0x04, start, 0x0A); return; }
        int uuidLen = found[0].Type.Length;
        var resp = new List<byte> { 0x05, (byte)(uuidLen == 2 ? 1 : 2) };
        foreach (var a in found)
        {
            if (a.Type.Length != uuidLen || resp.Count + 2 + uuidLen > mtu) break;
            resp.AddRange([(byte)a.Handle, (byte)(a.Handle >> 8), .. a.Type]);
        }
        SendL2cap(AttCid, resp.ToArray());
    }

    void FindByTypeValue(ushort start, ushort end, byte[] type, byte[] value, int mtu)
    {
        if (!InRange(start, end)) { Error(0x06, start, 0x01); return; }
        var resp = new List<byte> { 0x07 };
        for (int i = 0; i < _db.Count; i++)
        {
            var a = _db[i];
            if (a.Handle < start || a.Handle > end || !a.Type.SequenceEqual(type) || !a.Value.SequenceEqual(value)) continue;
            if (resp.Count + 4 > mtu) break;
            ushort groupEnd = a.Type.SequenceEqual(PrimaryService) ? GroupEnd(i) : a.Handle;
            resp.AddRange([(byte)a.Handle, (byte)(a.Handle >> 8), (byte)groupEnd, (byte)(groupEnd >> 8)]);
        }
        if (resp.Count == 1) Error(0x06, start, 0x0A);
        else SendL2cap(AttCid, resp.ToArray());
    }

    void ReadByType(ushort start, ushort end, byte[] type, int mtu)
    {
        if (!InRange(start, end)) { Error(0x08, start, 0x01); return; }
        var found = _db.Where(a => a.Handle >= start && a.Handle <= end && a.Type.SequenceEqual(type)).ToList();
        if (found.Count == 0) { Error(0x08, start, 0x0A); return; }
        if (!found[0].Readable) { Error(0x08, found[0].Handle, 0x02); return; }
        int max = Math.Min(mtu - 4, 253);
        var first = found[0].Read();
        int len = Math.Min(first.Length, max);
        var resp = new List<byte> { 0x09, (byte)(len + 2) };
        foreach (var a in found)
        {
            if (!a.Readable) break;
            var v = a.Read();
            if (Math.Min(v.Length, max) != len || resp.Count + 2 + len > mtu) break;
            resp.AddRange([(byte)a.Handle, (byte)(a.Handle >> 8), .. v.AsSpan(0, len)]);
        }
        SendL2cap(AttCid, resp.ToArray());
    }

    void ReadByGroupType(ushort start, ushort end, byte[] type, int mtu)
    {
        if (!InRange(start, end)) { Error(0x10, start, 0x01); return; }
        if (!type.SequenceEqual(PrimaryService)) { Error(0x10, start, 0x10); return; } // Unsupported Group Type
        var resp = new List<byte> { 0x11, 0 };
        int len = -1;
        for (int i = 0; i < _db.Count; i++)
        {
            var a = _db[i];
            if (a.Handle < start || a.Handle > end || !a.Type.SequenceEqual(PrimaryService)) continue;
            if (len < 0) len = a.Value.Length;
            if (a.Value.Length != len || resp.Count + 4 + len > mtu) break;
            ushort ge = GroupEnd(i);
            resp.AddRange([(byte)a.Handle, (byte)(a.Handle >> 8), (byte)ge, (byte)(ge >> 8), .. a.Value]);
        }
        if (len < 0) { Error(0x10, start, 0x0A); return; }
        resp[1] = (byte)(len + 4);
        SendL2cap(AttCid, resp.ToArray());
    }

    void ReadValue(byte op, ushort handle, int offset, int mtu)
    {
        var a = Find(handle);
        if (a is null) { Error(op, handle, 0x01); return; }
        if (!a.Readable) { Error(op, handle, 0x02); return; }
        var v = a.Read();
        if (offset > v.Length) { Error(op, handle, 0x07); return; }
        int n = Math.Min(v.Length - offset, mtu - 1);
        SendL2cap(AttCid, [(byte)(op + 1), .. v.AsSpan(offset, n)]);
    }

    void Write(byte op, ushort handle, byte[] value)
    {
        var a = Find(handle);
        bool request = op == 0x12;
        if (a is null) { if (request) Error(op, handle, 0x01); return; }
        if (!a.Writable) { if (request) Error(op, handle, 0x03); return; }
        if (a.OnWrite is null) a.Value = value;
        if (request) SendL2cap(AttCid, [0x13]);
        a.OnWrite?.Invoke(value);
    }

    // -- Transport (for SetupController) -----------------------------------------------

    public int Mtu() { lock (_lock) return _mtu; }

    public void SendPackets(List<byte[]> packets)
    {
        for (int i = 0; i < packets.Count; i++)
        {
            if (i > 0) Thread.Sleep(ChunkStaggerMs);
            bool notify;
            lock (_lock) { _txValue = packets[i]; notify = _notify; }
            if (notify) SendL2cap(AttCid, [0x1B, (byte)_txHandle, (byte)(_txHandle >> 8), .. packets[i]]);
        }
    }

    public void Disconnect(double delayS)
    {
        Task.Delay(TimeSpan.FromSeconds(delayS)).ContinueWith(_ =>
        {
            int h;
            lock (_lock) h = _connHandle;
            if (h < 0) return;
            try { Command(0x0406, (byte)h, (byte)(h >> 8), 0x13); } catch (Exception e) { Log.Debug($"disconnect: {e.Message}"); }
        });
    }
}
