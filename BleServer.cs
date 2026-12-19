// Windows replacement for meta/muse-gadget-sdk linux/src/musegadget/ble_server.py:
// serves the Muse Link setup service as a WinRT GATT server.
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Storage.Streams;

namespace MusePair;

sealed class BluetoothUnavailable(string message) : Exception(message);

sealed class BleServer : ITransport
{
    static readonly Guid ServiceUuid = Guid.Parse("7fdd3d1c-38ea-46cf-8b46-314ecf5f240c");
    static readonly Guid RxUuid = Guid.Parse("4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01");
    static readonly Guid TxUuid = Guid.Parse("d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c");
    const ushort PairedFlagCompanyId = 0xFFFF; // unassigned; the apps read it as the paired flag
    const int AssumedMtu = 185;
    const int ChunkStaggerMs = 50;

    readonly string _localName;
    readonly Action<byte[]> _onWrite;
    readonly Action _onDisconnect;
    readonly object _lock = new();
    readonly SemaphoreSlim _sendLock = new(1, 1);
    GattServiceProvider? _provider;
    GattLocalCharacteristic? _tx;
    BluetoothLEAdvertisementPublisher? _publisher;
    byte[] _lastValue = [];
    int _mtu = AssumedMtu;
    readonly HashSet<GattSession> _sessions = new();

    public BleServer(string localName, Action<byte[]> onWrite, Action onDisconnect)
    {
        _localName = localName; _onWrite = onWrite; _onDisconnect = onDisconnect;
    }

    // -- Transport ------------------------------------------------------------

    public int Mtu() { lock (_lock) return _mtu; }

    public void SendPackets(List<byte[]> packets)
    {
        _sendLock.Wait();
        try
        {
            for (int i = 0; i < packets.Count; i++)
            {
                if (i > 0) Thread.Sleep(ChunkStaggerMs);
                lock (_lock) _lastValue = packets[i];
                var tx = _tx;
                if (tx is null) return;
                var results = tx.NotifyValueAsync(ToBuffer(packets[i])).AsTask().GetAwaiter().GetResult();
                foreach (var r in results)
                    if (r.Status != GattCommunicationStatus.Success)
                        Log.Debug($"notify to a client: {r.Status} {r.ProtocolError}");
            }
        }
        finally { _sendLock.Release(); }
    }

    public void Disconnect(double delayS)
    {
        // A Windows GATT server can't drop a client; the app closes the link itself after an error status.
        Log.Debug($"disconnect requested ({delayS}s); left to the phone");
    }

    // -- Lifecycle --------------------------------------------------------------

    public async Task OpenAsync()
    {
        var adapter = await BluetoothAdapter.GetDefaultAsync()
            ?? throw new BluetoothUnavailable("No Bluetooth adapter found. Turn Bluetooth on in Windows settings.");
        if (!adapter.IsLowEnergySupported)
            throw new BluetoothUnavailable("This Bluetooth adapter doesn't support Bluetooth LE.");
        if (!adapter.IsPeripheralRoleSupported)
            throw new BluetoothUnavailable("This Bluetooth adapter can't act as a peripheral (IsPeripheralRoleSupported is False).");

        var created = await GattServiceProvider.CreateAsync(ServiceUuid);
        if (created.Error != BluetoothError.Success)
            throw new BluetoothUnavailable($"Couldn't create the GATT service: {created.Error}. Is Bluetooth on?");
        _provider = created.ServiceProvider;

        var rxResult = await _provider.Service.CreateCharacteristicAsync(RxUuid, new GattLocalCharacteristicParameters
        {
            CharacteristicProperties = GattCharacteristicProperties.Write | GattCharacteristicProperties.WriteWithoutResponse,
            WriteProtectionLevel = GattProtectionLevel.Plain,
        });
        if (rxResult.Error != BluetoothError.Success)
            throw new BluetoothUnavailable($"Couldn't create the RX characteristic: {rxResult.Error}");
        rxResult.Characteristic.WriteRequested += OnWriteRequested;

        var txResult = await _provider.Service.CreateCharacteristicAsync(TxUuid, new GattLocalCharacteristicParameters
        {
            CharacteristicProperties = GattCharacteristicProperties.Read | GattCharacteristicProperties.Notify,
            ReadProtectionLevel = GattProtectionLevel.Plain,
        });
        if (txResult.Error != BluetoothError.Success)
            throw new BluetoothUnavailable($"Couldn't create the TX characteristic: {txResult.Error}");
        _tx = txResult.Characteristic;
        _tx.ReadRequested += OnReadRequested;
        _tx.SubscribedClientsChanged += OnSubscribedClientsChanged;
    }

    public void StartAdvertising()
    {
        _provider!.AdvertisementStatusChanged += (s, a) =>
            Log.Info($"GATT advertising: {a.Status}{(a.Error != BluetoothError.Success ? $" ({a.Error})" : "")}");
        _provider.StartAdvertising(new GattServiceProviderAdvertisingParameters
        {
            IsConnectable = true,
            IsDiscoverable = true,
        });
        StartExtraAdvertisement();
    }

    /// <summary>
    /// The Linux client advertises its name and the paired flag (manufacturer data) with the service UUID.
    /// Windows' GATT advertisement carries only the UUID, so send those in a second advertisement.
    /// </summary>
    void StartExtraAdvertisement()
    {
        foreach (bool withName in new[] { true, false })
        {
            try
            {
                var adv = new BluetoothLEAdvertisement();
                var w = new DataWriter();
                w.WriteByte(0);
                adv.ManufacturerData.Add(new BluetoothLEManufacturerData(PairedFlagCompanyId, w.DetachBuffer()));
                if (withName) adv.LocalName = _localName;
                var pub = new BluetoothLEAdvertisementPublisher(adv);
                pub.StatusChanged += (s, a) =>
                    Log.Debug($"extra advertisement: {a.Status}{(a.Error != BluetoothError.Success ? $" ({a.Error})" : "")}");
                pub.Start();
                _publisher = pub;
                Log.Info(withName
                    ? $"also advertising the name {_localName} and the paired flag"
                    : "also advertising the paired flag (Windows didn't take the name)");
                return;
            }
            catch (Exception e)
            {
                Log.Debug($"extra advertisement {(withName ? "with" : "without")} name failed: {e.Message}");
            }
        }
        Log.Info("couldn't send the extra advertisement; the app should still find the service by its UUID");
    }

    public void Stop()
    {
        try { _publisher?.Stop(); } catch { }
        try { _provider?.StopAdvertising(); } catch { }
    }

    // -- Events -----------------------------------------------------------------

    async void OnWriteRequested(GattLocalCharacteristic sender, GattWriteRequestedEventArgs args)
    {
        using var deferral = args.GetDeferral();
        try
        {
            TrackSession(args.Session);
            var request = await args.GetRequestAsync();
            if (request is null) return; // the app didn't let us read it
            var bytes = FromBuffer(request.Value);
            if (request.Option == GattWriteOption.WriteWithResponse) request.Respond();
            Log.Debug($"RX {bytes.Length} bytes");
            _onWrite(bytes);
        }
        catch (Exception e) { Log.Info($"write failed: {e.Message}"); }
        finally { deferral.Complete(); }
    }

    async void OnReadRequested(GattLocalCharacteristic sender, GattReadRequestedEventArgs args)
    {
        using var deferral = args.GetDeferral();
        try
        {
            var request = await args.GetRequestAsync();
            if (request is null) return;
            byte[] value;
            lock (_lock) value = _lastValue;
            request.RespondWithValue(ToBuffer(value));
        }
        catch (Exception e) { Log.Info($"read failed: {e.Message}"); }
        finally { deferral.Complete(); }
    }

    void OnSubscribedClientsChanged(GattLocalCharacteristic sender, object args)
    {
        var clients = sender.SubscribedClients;
        Log.Info($"subscribed clients: {clients.Count}");
        foreach (var c in clients)
        {
            TrackSession(c.Session);
            lock (_lock) _mtu = Math.Max(Framing.DefaultAttMtu, (int)c.Session.MaxPduSize);
        }
    }

    void TrackSession(GattSession session)
    {
        lock (_lock)
        {
            if (!_sessions.Add(session)) return;
            _mtu = Math.Max(Framing.DefaultAttMtu, (int)session.MaxPduSize);
        }
        Log.Info($"phone connected ({session.DeviceId.Id}, MTU {session.MaxPduSize})");
        session.MaxPduSizeChanged += (s, a) =>
        {
            lock (_lock) _mtu = Math.Max(Framing.DefaultAttMtu, (int)s.MaxPduSize);
            Log.Debug($"MTU now {s.MaxPduSize}");
        };
        session.SessionStatusChanged += (s, a) =>
        {
            if (a.Status != GattSessionStatus.Closed) return;
            lock (_lock) _sessions.Remove(s);
            _onDisconnect();
        };
    }

    static IBuffer ToBuffer(byte[] data)
    {
        var w = new DataWriter();
        w.WriteBytes(data);
        return w.DetachBuffer();
    }

    static byte[] FromBuffer(IBuffer buffer)
    {
        var bytes = new byte[buffer.Length];
        using var r = DataReader.FromBuffer(buffer);
        r.ReadBytes(bytes);
        return bytes;
    }
}
