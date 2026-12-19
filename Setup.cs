// Port of meta/muse-gadget-sdk linux/src/musegadget/ble_setup.py (Apache-2.0).
using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MusePair;

static class Json
{
    static readonly JsonSerializerOptions Opts = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    public static string Compact(JsonNode node) => node.ToJsonString(Opts);
}

static class Log
{
    public static bool Verbose = true;   // on while this is being tried on real radios; -q turns it off
    static readonly object Lock = new();
    public static void Info(string msg) { lock (Lock) Console.WriteLine($"{DateTime.Now:HH:mm:ss} {msg}"); }
    public static void Debug(string msg) { if (Verbose) Info(msg); }
}

interface ITransport
{
    void SendPackets(List<byte[]> packets);
    int Mtu();
    void Disconnect(double delayS);
}

record Credentials(string AccessToken, string RefreshToken, string Username, string ApiUrl, string ApiUrlV2,
    string NoiseHost, string PreferredVmId);

sealed class ProvisionFailed(string status) : Exception(status)
{
    public string Status { get; } = status;
}

static class ServerHosts
{
    public static readonly string[] ApiUrls = ["https://api.muse.ai", "https://hatch-api.meta.ai"];
    public const string NoiseHost = "hatch.metaaivm.com";
    public static bool ApiAllowed(string v) => v == "" || ApiUrls.Contains(v);
    public static bool NoiseAllowed(string v) => v == "" || v == NoiseHost;
}

interface INetwork
{
    bool IsOnline();
    bool CachedOnline();
}

/// <summary>Whether this PC is online, for setup: Muse API reachable on port 443.</summary>
sealed class SystemNetwork : INetwork
{
    volatile bool _online;
    readonly CancellationTokenSource _stop = new();

    public static bool Probe()
    {
        try
        {
            using var c = new TcpClient();
            return c.ConnectAsync("api.muse.ai", 443).Wait(5000) && c.Connected;
        }
        catch { return false; }
    }

    public void Start(double waitS)
    {
        var answered = new ManualResetEventSlim();
        Task.Run(async () =>
        {
            _online = Probe(); answered.Set();
            while (!_stop.IsCancellationRequested)
            {
                try { await Task.Delay(10_000, _stop.Token); } catch (OperationCanceledException) { return; }
                _online = Probe();
            }
        });
        answered.Wait(TimeSpan.FromSeconds(waitS));
    }

    public void Stop() => _stop.Cancel();
    public bool CachedOnline() => _online;
    public bool IsOnline() { _online = Probe(); return _online; }

    public static JsonObject CurrentConnectionEntry() =>
        new() { ["ssid"] = "Use current connection", ["rssi"] = -40, ["secure"] = false };
}

sealed class SetupController
{
    static readonly HashSet<string> SensitiveActions =
        ["provision", "provision_v2", "wifi_scan", "ota", "device.ota", "unpair", "set_wifi", "set_auth"];
    static readonly HashSet<string> PlaintextStatuses =
        ["error_encryption_required", "error_pairing_invalid_hello", "error_pairing_unavailable", "error_pairing_decrypt"];
    const double DisconnectAfterErrorS = 0.3;

    readonly PairingSession _pairing;
    readonly Identity _identity;
    readonly string _version;
    readonly ITransport _transport;
    readonly INetwork _network;
    readonly Action<Credentials, Func<Func<bool>, bool>> _provision;
    readonly Action _onComplete;
    readonly ChunkAssembler _assembler = new();
    readonly BlockingCollection<byte[]?> _inbox = new();
    readonly object _txLock = new(), _stateLock = new(), _rxLock = new();
    bool _plaintextBlocked, _provisioning;

    public SetupController(PairingSession pairing, Identity identity, string version, ITransport transport,
        INetwork network, Action<Credentials, Func<Func<bool>, bool>> provision, Action onComplete)
    {
        _pairing = pairing; _identity = identity; _version = version; _transport = transport;
        _network = network; _provision = provision; _onComplete = onComplete;
    }

    public void OnWrite(byte[] packet)
    {
        byte[]? message;
        lock (_rxLock) message = _assembler.Feed(packet);
        if (message is not null) _inbox.Add(message);
    }

    public void OnDisconnect()
    {
        Log.Info("BLE client disconnected; clearing pairing session");
        lock (_rxLock) _assembler.Reset();
        lock (_stateLock) _plaintextBlocked = false;
        _pairing.Reset();
    }

    public void Start() => new Thread(Run) { IsBackground = true, Name = "ble-setup" }.Start();
    public void Stop() => _inbox.Add(null);

    void Run()
    {
        foreach (var message in _inbox.GetConsumingEnumerable())
        {
            if (message is null) return;
            try { HandleMessage(message); }
            catch (Exception e) { Log.Info($"setup command failed: {e}"); }
        }
    }

    static string Text(JsonObject c, string key) =>
        c[key] is JsonValue v && v.TryGetValue(out string? s) && s is not null ? s : "";

    public void HandleMessage(byte[] raw, bool decrypted = false)
    {
        JsonObject? command;
        try { command = JsonNode.Parse(new UTF8Encoding(false, true).GetString(raw)) as JsonObject; }
        catch (Exception) { command = null; }
        if (command is null)
        {
            Log.Info($"invalid command JSON ({raw.Length} bytes)");
            SendStatus("error_invalid_command");
            return;
        }
        string action = Text(command, "action");
        Log.Info($"RX action: {(action == "" ? "?" : action)}{(decrypted ? " (encrypted)" : "")}");

        bool blocked;
        lock (_stateLock) blocked = _plaintextBlocked;

        if (!decrypted && action == "pairing_client_hello") HandleHello(command);
        else if (!decrypted && action == "pairing_encrypted") HandleRecord(command);
        else if (action == "get_device_info") SendJson(DeviceInfo());
        else if (!decrypted && blocked) Log.Info($"plaintext command ignored after pairing started: {action}");
        else if (!decrypted && SensitiveActions.Contains(action)) SendStatus("error_encryption_required");
        else if (decrypted && action == "pairing_client_finished") HandleClientFinished(command);
        else if (decrypted && SensitiveActions.Contains(action) && !_pairing.Confirmed) SendStatus("error_pairing_confirm_required");
        else if (decrypted && action == "wifi_scan") HandleWifiScan();
        else if (decrypted && action == "provision_v2") HandleProvision(command);
        else SendStatus("error_unknown_action");
    }

    JsonObject DeviceInfo()
    {
        var info = new JsonObject
        {
            ["type"] = "device_info",
            ["node_id"] = _identity.SetupNodeId,
            ["version"] = _version,
        };
        foreach (var (k, v) in _pairing.DeviceInfo()) info[k] = v?.DeepClone();
        info["build_sha"] = "";
        info["network_ready"] = _network.CachedOnline();
        return info;
    }

    void HandleHello(JsonObject command)
    {
        JsonObject ready;
        try { ready = _pairing.HandleHello(command); }
        catch (PairingException e) { SendStatus(e.Status); return; }
        lock (_stateLock) _plaintextBlocked = true;
        SendJson(ready);
    }

    void HandleRecord(JsonObject envelope)
    {
        string plaintext;
        try { plaintext = _pairing.Decrypt(envelope); }
        catch (PairingException e)
        {
            SendStatus(e.Status);
            _transport.Disconnect(DisconnectAfterErrorS);
            return;
        }
        HandleMessage(Encoding.UTF8.GetBytes(plaintext), decrypted: true);
    }

    void HandleClientFinished(JsonObject command)
    {
        int generation = _pairing.HandleClientFinished(command);
        if (generation == 0)
        {
            SendStatus("error_pairing_decrypt");
            _transport.Disconnect(DisconnectAfterErrorS);
            return;
        }
        Log.Info("pairing confirmed (app consent)");
        SendStatus("pairing_confirmed", generation);
    }

    void HandleWifiScan()
    {
        var networks = new JsonArray();
        if (_network.CachedOnline()) networks.Add(SystemNetwork.CurrentConnectionEntry());
        SendEncryptedJson(new JsonObject { ["type"] = "wifi_scan_result", ["networks"] = networks });
    }

    static string PreferredVm(JsonNode? value)
    {
        if (value is null) return "";
        if (value is JsonValue v && v.TryGetValue(out string? s) && s is not null)
        {
            if (s == "") return "";
            if (s.Length <= 64 && s.All(c => c >= '!' && c <= '~')) return s;
        }
        Log.Info("setup's preferred_vm_id isn't a VM id; ignored");
        return "";
    }

    void HandleProvision(JsonObject command)
    {
        bool isStr(string k) => command[k] is JsonValue v && v.GetValueKind() == JsonValueKind.String;
        if (!isStr("ssid") || !isStr("password") || Text(command, "access_token") == ""
            || Text(command, "refresh_token") == "" || Text(command, "token_type") != "device")
        {
            SendStatus("error_missing_credentials");
            return;
        }
        if (!(ServerHosts.ApiAllowed(Text(command, "api_url")) && ServerHosts.ApiAllowed(Text(command, "api_url_v2"))
              && ServerHosts.NoiseAllowed(Text(command, "noise_host"))))
        {
            Log.Info("setup named a server this client doesn't allow");
            SendStatus("error_invalid_host");
            return;
        }
        int generation = 0;
        string? refusal;
        lock (_stateLock)
        {
            if (_provisioning) refusal = "error_operation_in_progress";
            else
            {
                generation = _pairing.MarkProvisioning();
                refusal = generation != 0 ? null : "error_pairing_confirm_required";
                _provisioning = generation != 0;
            }
        }
        if (refusal is not null) { SendStatus(refusal); return; }
        var credentials = new Credentials(Text(command, "access_token"), Text(command, "refresh_token"),
            Text(command, "username"), Text(command, "api_url"), Text(command, "api_url_v2"),
            Text(command, "noise_host"), PreferredVm(command["preferred_vm_id"]));
        new Thread(() => RunProvision(credentials, generation)) { IsBackground = true, Name = "provision" }.Start();
    }

    void RunProvision(Credentials credentials, int generation)
    {
        try
        {
            SendStatus("wifi_connecting", generation);
            if (!_network.IsOnline())
            {
                _pairing.ExtendProvisioning(generation);
                SendStatus("wifi_failed", generation);
                return;
            }
            SendStatus("wifi_connected", generation);
            bool Commit(Func<bool> save) => _pairing.CommitProvisioning(generation, save);
            try { _provision(credentials, Commit); }
            catch (ProvisionFailed e)
            {
                Log.Info($"provisioning failed: {e.Status}");
                SendStatus(e.Status, generation);
                _transport.Disconnect(0.5);
                return;
            }
            SendStatus("auth_ok", generation);
            Log.Info("setup complete");
            _onComplete();
        }
        finally
        {
            lock (_stateLock) _provisioning = false;
        }
    }

    public void SendStatus(string status, int generation = 0)
    {
        lock (_txLock)
        {
            var envelope = _pairing.EncryptStatus(status, generation);
            if (envelope is not null)
            {
                SendLocked(Json.Compact(envelope));
                Log.Info($"TX status (encrypted #{envelope["counter"]}): {status}");
                return;
            }
            bool blocked;
            lock (_stateLock) blocked = _plaintextBlocked;
            if (generation != 0 || blocked || !PlaintextStatuses.Contains(status))
            {
                Log.Info($"TX status suppressed: {status}");
                return;
            }
            _transport.SendPackets([Encoding.UTF8.GetBytes(status)]);
            Log.Info($"TX status: {status}");
        }
    }

    void SendJson(JsonObject obj)
    {
        lock (_txLock)
        {
            SendLocked(Json.Compact(obj));
            Log.Info($"TX {obj["type"]}");
        }
    }

    void SendEncryptedJson(JsonObject obj, int generation = 0)
    {
        lock (_txLock)
        {
            var envelope = _pairing.EncryptJson(Json.Compact(obj), generation);
            if (envelope is null) { Log.Info($"TX {obj["type"]} suppressed: no session"); return; }
            SendLocked(Json.Compact(envelope));
            Log.Info($"TX {obj["type"]} (encrypted #{envelope["counter"]})");
        }
    }

    void SendLocked(string text)
    {
        var packets = Framing.EncodeChunks(Encoding.UTF8.GetBytes(text), _transport.Mtu());
        Log.Debug($"TX {text.Length} bytes in {packets.Count} packets (mtu {_transport.Mtu()})");
        _transport.SendPackets(packets);
    }
}
