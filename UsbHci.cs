// HCI over USB through WinUSB (Bluetooth Core spec, Vol 4 Part B): commands as class control transfers to
// interface 0, events from its interrupt IN pipe, ACL data on its bulk pipes.
using static MusePair.Native;

namespace MusePair;

sealed class UsbHci : IDisposable
{
    readonly IntPtr _file, _iface;
    readonly byte _evtPipe, _aclIn, _aclOut;
    readonly int _evtMax, _aclInMax;
    readonly List<Thread> _readers = new();
    volatile bool _closed;

    public event Action<byte[]>? Event;   // one whole HCI event: code, length, parameters
    public event Action<byte[]>? Acl;     // one whole ACL packet: handle+flags, length, data

    public UsbHci(string devicePath)
    {
        _file = CreateFileW(devicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, IntPtr.Zero);
        if (_file == INVALID_HANDLE_VALUE) throw new DriverSwapFailed($"couldn't open the radio: {Err()}");
        if (!WinUsb_Initialize(_file, out _iface))
        {
            int code = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            CloseHandle(_file);
            throw new DriverSwapFailed($"WinUSB didn't take the radio (error {code}): it may still be on another driver");
        }
        try
        {
            if (!WinUsb_QueryInterfaceSettings(_iface, 0, out var desc)) throw new DriverSwapFailed($"interface: {Err()}");
            for (byte i = 0; i < desc.bNumEndpoints; i++)
            {
                if (!WinUsb_QueryPipe(_iface, 0, i, out var pipe)) continue;
                bool input = (pipe.PipeId & 0x80) != 0;
                if (pipe.PipeType == USBD_PIPE_TYPE.Interrupt && input) { _evtPipe = pipe.PipeId; _evtMax = pipe.MaximumPacketSize; }
                else if (pipe.PipeType == USBD_PIPE_TYPE.Bulk && input) { _aclIn = pipe.PipeId; _aclInMax = pipe.MaximumPacketSize; }
                else if (pipe.PipeType == USBD_PIPE_TYPE.Bulk) _aclOut = pipe.PipeId;
            }
            if (_evtPipe == 0 || _aclIn == 0 || _aclOut == 0)
                throw new DriverSwapFailed($"the radio's USB interface isn't HCI (pipes {_evtPipe:x2} {_aclIn:x2} {_aclOut:x2})");
        }
        catch
        {
            WinUsb_Free(_iface);   // don't hold the radio open: giving it back needs it closed
            CloseHandle(_file);
            throw;
        }
        uint timeoutMs = 5000;
        WinUsb_SetPipePolicy(_iface, _aclOut, PIPE_TRANSFER_TIMEOUT, 4, ref timeoutMs);
        WinUsb_SetPipePolicy(_iface, 0x00, PIPE_TRANSFER_TIMEOUT, 4, ref timeoutMs);
        Log.Debug($"HCI pipes: events {_evtPipe:x2}, ACL in {_aclIn:x2}, ACL out {_aclOut:x2}");
    }

    public void Start()
    {
        // One USB packet per read, as Linux's btusb does: a read for more ends only on a short packet, and a
        // controller needn't send a zero-length one after an HCI packet that fills its last USB packet exactly.
        _readers.Add(new Thread(() => ReadLoop(_evtPipe, _evtMax, 2, b => b[1], b => Event?.Invoke(b))) { IsBackground = true, Name = "hci-events" });
        _readers.Add(new Thread(() => ReadLoop(_aclIn, _aclInMax, 4, b => b[2] | (b[3] << 8), b => Acl?.Invoke(b))) { IsBackground = true, Name = "hci-acl" });
        foreach (var t in _readers) t.Start();
    }

    /// <summary>Reads a pipe as a stream of packets with a header of headerLen bytes that gives the body's length.</summary>
    void ReadLoop(byte pipe, int packetSize, int headerLen, Func<byte[], int> bodyLen, Action<byte[]> deliver)
    {
        var buf = new byte[Math.Max(16, packetSize)];
        var pending = new List<byte>();
        while (!_closed)
        {
            if (!WinUsb_ReadPipe(_iface, pipe, buf, (uint)buf.Length, out uint n, IntPtr.Zero))
            {
                if (_closed) return;
                Log.Info($"HCI read on pipe {pipe:x2} failed: {Err()}");
                Thread.Sleep(200);
                continue;
            }
            pending.AddRange(buf.AsSpan(0, (int)n).ToArray());
            while (pending.Count >= headerLen)
            {
                var head = pending.GetRange(0, headerLen).ToArray();
                int total = headerLen + bodyLen(head);
                if (pending.Count < total) break;
                var packet = pending.GetRange(0, total).ToArray();
                pending.RemoveRange(0, total);
                try { deliver(packet); }
                catch (Exception e) { Log.Info($"HCI packet handling failed: {e}"); }
            }
        }
    }

    // Sends hold this, and Dispose takes it before freeing WinUSB, so no send runs on a freed handle.
    readonly object _sendGate = new();

    public void SendCommand(byte[] packet)
    {
        var setup = new WINUSB_SETUP_PACKET { RequestType = 0x20, Request = 0, Value = 0, Index = 0, Length = (ushort)packet.Length };
        lock (_sendGate)
        {
            if (_closed) throw new IOException("the radio is closed");
            if (!WinUsb_ControlTransfer(_iface, setup, packet, (uint)packet.Length, out _, IntPtr.Zero))
                throw new IOException($"HCI command failed to send: {Err()}");
        }
    }

    public void SendAcl(byte[] packet)
    {
        lock (_sendGate)
        {
            if (_closed) throw new IOException("the radio is closed");
            if (!WinUsb_WritePipe(_iface, _aclOut, packet, (uint)packet.Length, out _, IntPtr.Zero))
                throw new IOException($"ACL write failed: {Err()}");
        }
    }

    public void Dispose()
    {
        if (_closed) return;
        _closed = true;
        WinUsb_AbortPipe(_iface, _evtPipe);
        WinUsb_AbortPipe(_iface, _aclIn);
        WinUsb_AbortPipe(_iface, _aclOut);           // ends a write in progress, so the send gate frees up
        foreach (var t in _readers)                  // they must be out of WinUSB before its handle goes
            if (t != Thread.CurrentThread && !t.Join(TimeSpan.FromSeconds(3)))
            {
                Log.Info("an HCI reader didn't stop; leaving the radio's handle open");
                return;
            }
        lock (_sendGate)
        {
            WinUsb_Free(_iface);
            CloseHandle(_file);
        }
    }
}

sealed class UsbHciTransport(UsbHci usb) : IHciTransport
{
    public event Action<byte[]>? Event { add => usb.Event += value; remove => usb.Event -= value; }
    public event Action<byte[]>? Acl { add => usb.Acl += value; remove => usb.Acl -= value; }
    public void Start() => usb.Start();
    public void SendCommand(byte[] packet) => usb.SendCommand(packet);
    public void SendAcl(byte[] packet) => usb.SendAcl(packet);
}
