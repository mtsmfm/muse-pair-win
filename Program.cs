// muse-pair: pair this Windows PC with the Muse app as a Muse gadget, once, to get
// the device token pair (and the VM list) without a Raspberry Pi.
// The pairing protocol is ported from meta/muse-gadget-sdk (Apache-2.0).
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePair;

static partial class Program
{
    public const string Version = "0.1.0";
    const int SetupWindowS = 600;
    const double FirstProbeWaitS = 2.0;
    const int ShutdownDelayMs = 1500; // time for the phone to read the last status
    public const string PairingFile = "pairing.json";

    [GeneratedRegex("^mgst_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$")]
    private static partial Regex SdkTokenRe();

    static int Main(string[] args)
    {
        // Whatever goes wrong, the radio must go back to Windows: an exception caught here unwinds through Run's
        // finally, and one on another thread runs the cleanup before the process ends.
        AppDomain.CurrentDomain.UnhandledException += (s, e) => _cleanup?.Invoke();
        try { return Run(args); }
        catch (Exception e) when (e is BluetoothUnavailable or DriverSwapFailed or HciException)
        {
            Console.Error.WriteLine($"Bluetooth: {e.Message}");
            Pause();
            return 2;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"Failed: {e}");
            Pause();
            return 3;
        }
    }

    static Action? _cleanup;

    static int Run(string[] args)
    {
        string? token = null;
        int timeout = SetupWindowS;
        bool force = false, noPause = false, winrt = false, restoreOnly = false, noSwap = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--sdk-token" when i + 1 < args.Length: token = args[++i]; break;
                case "--timeout" when i + 1 < args.Length: timeout = int.Parse(args[++i]); break;
                case "--force": force = true; break;
                case "--no-pause": noPause = true; break;
                case "--winrt": winrt = true; break;
                case "--no-swap": noSwap = true; break;
                case "--restore": restoreOnly = true; break;
                case "--connect":
                    return Connect(args.SkipWhile(a => a != "--connect").Skip(1).FirstOrDefault(a => !a.StartsWith('-')) is string sec && int.TryParse(sec, out int n) ? n : 120);
                case "--wake": return Wake(args.SkipWhile(a => a != "--wake").Skip(1).FirstOrDefault(a => !a.StartsWith('-')));
                case "--state-dir" when i + 1 < args.Length: Environment.SetEnvironmentVariable("MUSE_PAIR_STATE_DIR", Path.GetFullPath(args[++i])); break;
                case "-v" or "--verbose": Log.Verbose = true; break;
                case "-q" or "--quiet": Log.Verbose = false; break;
                case "-h" or "--help":
                    Console.WriteLine("""
                        usage: muse-pair [--sdk-token mgst_...] [--timeout SECONDS] [--force] [-q] [--no-pause]
                                         [--winrt | --no-swap | --restore]

                        Opens Bluetooth setup so the Muse app can pair this PC as a Muse gadget, then saves the
                        device token pair and prints your Muse VMs. The SDK token comes from
                        https://gadgets.muse.ai/settings/sdk-tokens (or $MUSEGADGET_SDK_TOKEN).
                        Saved in %LOCALAPPDATA%\muse-pair (or $MUSE_PAIR_STATE_DIR).

                        The Muse app lists only devices named MuseGadget..., and Windows' Bluetooth advertises the
                        PC's name. So, as administrator, this moves the USB Bluetooth radio to the in-box WinUSB
                        driver while setup is open, runs its own BLE stack on it, and gives the radio back to
                        Windows afterwards. Windows Bluetooth is off meanwhile.

                          --winrt     use Windows' Bluetooth instead (advertises the PC's name)
                          --no-swap   use a radio already on WinUSB (e.g. set with Zadig); leave its driver alone
                          --restore   only give the radio back to Windows (after a crash)
                          --connect [SECONDS]   connect to the Muse VM and register this device (default 120 s)
                          --wake [VM_ID]   wake the paired Muse VM (the default one, or VM_ID) and exit
                          --state-dir DIR   where to keep state (default %LOCALAPPDATA%\muse-pair)
                        """);
                    return 0;
                default: Console.Error.WriteLine($"unknown argument: {args[i]} (see --help)"); return 64;
            }
        }
        _pause = !noPause;
        Console.WriteLine($"muse-pair {Version}");

        bool admin = DriverSwap.IsAdmin();
        if ((restoreOnly || !winrt) && !admin)
        {
            if (!restoreOnly)
            {
                Console.WriteLine("The Muse app only lists devices named \"MuseGadget...\", which Windows' Bluetooth can't advertise.");
                Console.WriteLine("This lends the Bluetooth radio to its own BLE stack while setup is open, which needs administrator rights.");
            }
            Console.Write("Restart as administrator? [Y/n] ");
            var answer = Console.IsInputRedirected ? "n" : Console.ReadLine()?.Trim().ToLowerInvariant();
            if (answer is "" or "y" or "yes" && DriverSwap.RelaunchElevated(args)) return 0;
            if (restoreOnly) return 1;
            Console.WriteLine("Going on with Windows' Bluetooth (it advertises this PC's name; the app may not list it).");
            winrt = true;
        }
        if (restoreOnly)
        {
            if (DriverSwap.Pending() is null) Console.WriteLine("Nothing to give back.");
            DriverSwap.Restore();
            Pause();
            return 0;
        }

        if (State.Load(PairingFile) is not null && !force)
        {
            Console.WriteLine($"Already paired: {Path.Combine(State.Dir, PairingFile)}");
            Console.WriteLine("Run with --force to pair again (the old tokens stop being used by this tool).");
            if (DriverSwap.Pending() is not null) DriverSwap.Restore();
            Pause();
            return 0;
        }

        token ??= Environment.GetEnvironmentVariable("MUSEGADGET_SDK_TOKEN");
        if (string.IsNullOrWhiteSpace(token))
        {
            Console.Write("SDK token from gadgets.muse.ai (mgst_..., empty to pair without one): ");
            token = Console.ReadLine();
        }
        token = string.IsNullOrWhiteSpace(token) ? null : token.Trim();
        if (token is not null && !SdkTokenRe().IsMatch(token))
        {
            Console.Error.WriteLine("The SDK token is not valid; copy it again from https://gadgets.muse.ai/settings/sdk-tokens");
            Pause();
            return 1;
        }

        var ident = Identity.LoadOrCreate();
        var pairing = new PairingSession(ident.SetupNodeId, ident.DeviceId, ident.Mac, Version, token);
        var completed = new ManualResetEventSlim();
        var done = new ManualResetEventSlim();
        SetupController? controller = null;
        var network = new SystemNetwork();
        List<MuseApi.Vm> vms = [];
        string? savedPath = null;
        Action<byte[]> onWrite = p => controller!.OnWrite(p);
        Action onDisconnect = () => controller!.OnDisconnect();

        UsbHci? usb = null;
        bool giveBack = false;
        var cleanupLock = new object();
        bool cleaned = false;
        void Cleanup()
        {
            lock (cleanupLock)
            {
                if (cleaned) return;
                cleaned = true;
                usb?.Dispose();
                if (giveBack) DriverSwap.Restore();
            }
        }
        _cleanup = Cleanup;
        AppDomain.CurrentDomain.ProcessExit += (s, e) => Cleanup();
        // Closing the console window: Windows gives a few seconds, enough to start giving the radio back.
        using var onClose = System.Runtime.InteropServices.PosixSignalRegistration.Create(
            System.Runtime.InteropServices.PosixSignal.SIGHUP, _ => Cleanup());
        Console.CancelKeyPress += (s, e) => { e.Cancel = true; done.Set(); };

        try
        {
            IBackend backend;
            if (winrt)
            {
                if (admin && DriverSwap.Pending() is not null) DriverSwap.Restore();
                backend = new BleServer(ident.BleName, onWrite, onDisconnect);
            }
            else
            {
                string id;
                if (DriverSwap.PendingOnWinUsb() is string pending) { id = pending; giveBack = true; Log.Info("using the radio a previous run left on WinUSB"); }
                else if (DriverSwap.FindOnWinUsb() is string onWinUsb) { id = onWinUsb; Log.Info($"using {DriverSwap.Describe(id)}, already on WinUSB"); }
                else if (noSwap) throw new DriverSwapFailed("--no-swap: no USB Bluetooth radio is on WinUSB");
                else { giveBack = true; id = DriverSwap.MoveToWinUsb(); }
                var path = DriverSwap.WaitForDevicePath(id, TimeSpan.FromSeconds(20));
                usb = new UsbHci(path);
                backend = new HciGattServer(new UsbHciTransport(usb), ident.BleName, onWrite, onDisconnect);
            }

            controller = new SetupController(pairing, ident, Version, backend, network,
                (cred, commit) => (vms, savedPath) = VerifyAndSave(cred, commit, ident.SetupNodeId, token),
                () =>
                {
                    completed.Set();
                    Task.Delay(ShutdownDelayMs).ContinueWith(_ => done.Set());
                });

            backend.OpenAsync().GetAwaiter().GetResult();
            network.Start(FirstProbeWaitS);
            if (!network.CachedOnline())
                Console.WriteLine("Warning: api.muse.ai isn't reachable yet; pairing needs the internet at the end.");
            controller.Start();
            backend.StartAdvertising();

            Console.WriteLine();
            Console.WriteLine($"Bluetooth setup is open for {timeout / 60} minutes.");
            Console.WriteLine("In the Muse app: Settings > Devices (turn on Developer mode > Allow community devices first),");
            Console.WriteLine($"then pick \"{ident.BleName}\"{(winrt ? " (it may show under this PC's Bluetooth name instead)" : "")}.");
            if (token is null)
                Console.WriteLine("No SDK token: the device pairs now, but gadgets without a token will stop pairing.");
            Console.WriteLine("Ctrl+C to cancel.");
            Console.WriteLine();

            done.Wait(TimeSpan.FromSeconds(timeout));
            controller.Stop();
            network.Stop();
            backend.Stop();
        }
        finally { Cleanup(); }

        if (!completed.IsSet)
        {
            Console.WriteLine("Setup closed without pairing.");
            Pause();
            return 1;
        }

        Console.WriteLine();
        Console.WriteLine("Paired.");
        Console.WriteLine($"Saved the device tokens to {savedPath}");
        Console.WriteLine("Keep this file private: it lets anyone act as this gadget on your Muse account.");
        Console.WriteLine();
        Console.WriteLine("Your Muse VMs:");
        foreach (var vm in vms)
            Console.WriteLine($"  vm_id={vm.VmId}  name={vm.VmName}{(vm.IsDefault ? "  (default)" : "")}");
        Pause();
        return 0;
    }

    /// <summary>The saved pairing and its VM list, rotating the device tokens once if the access token is refused.
    /// Null (after saying why) when there's no pairing or the tokens can't be used.</summary>
    static (JsonObject rec, string root, List<MuseApi.Vm> vms, int? status)? PairedVms()
    {
        var rec = State.Load(PairingFile);
        string s(string k) => rec?[k] is JsonValue v && v.TryGetValue(out string? x) ? x ?? "" : "";
        if (rec is null || s("access_token") == "") { Console.Error.WriteLine("Not paired yet: run muse-pair first."); return null; }
        string root = MuseApi.ApiRoot(s("api_url_v2").StartsWith("https://") ? s("api_url_v2") : "");
        var (vms, status) = MuseApi.FetchVms(s("access_token"), root);
        if (status == 401)
        {
            Log.Info("the access token was refused; rotating the device tokens");
            var (tokens, rs) = MuseApi.Refresh(s("refresh_token"), s("device_id"), root);
            if (tokens is null)
            {
                Console.Error.WriteLine(rs == 401 ? "The device tokens were refused: pair again (muse-pair --force)."
                    : $"Rotating the device tokens failed (HTTP {rs?.ToString() ?? "none"}).{(rs == 0 ? " They may have rotated anyway; if the next try is refused, pair again." : "")}");
                return null;
            }
            rec["access_token"] = tokens.Value.access;
            rec["refresh_token"] = tokens.Value.refresh;
            rec["access_token_saved_at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            State.Save(PairingFile, rec);
            Log.Info("saved the new device tokens");
            (vms, status) = MuseApi.FetchVms(tokens.Value.access, root);
        }
        return (rec, root, vms, status);
    }

    static MuseApi.Vm? ChooseVm(JsonObject rec, List<MuseApi.Vm> vms, string? vmArg)
    {
        string preferred = vmArg ?? (rec["preferred_vm_id"] is JsonValue v && v.TryGetValue(out string? x) ? x ?? "" : "");
        return vms.FirstOrDefault(m => preferred != "" && m.VmId == preferred) ?? vms.FirstOrDefault(m => m.IsDefault) ?? vms.FirstOrDefault();
    }

    /// <summary>--wake [VM_ID]: starts the Muse VM with the saved device token (to see what Muse does when woken).</summary>
    static int Wake(string? vmArg)
    {
        Console.WriteLine($"muse-pair {Version}");
        if (PairedVms() is not var (rec, root, vms, status)) { Pause(); return 1; }
        string s(string k) => rec[k] is JsonValue v && v.TryGetValue(out string? x) ? x ?? "" : "";
        string vmId = vmArg ?? ChooseVm(rec, vms, null)?.VmId ?? "";
        if (vmId == "") { Console.Error.WriteLine($"No VM to wake (VM list: HTTP {status?.ToString() ?? "none"})."); Pause(); return 1; }
        foreach (var vm in vms)
            Console.WriteLine($"  vm_id={vm.VmId}  name={vm.VmName}{(vm.IsDefault ? "  (default)" : "")}{(vm.VmId == vmId ? "  <- waking" : "")}");

        var (ws, retryAfter) = MuseApi.Wake(s("access_token"), vmId, root);
        Console.WriteLine($"{DateTime.Now:HH:mm:ss} wake {vmId}: HTTP {ws?.ToString() ?? "no response"}{(retryAfter is null ? "" : $", retry after {retryAfter}")}");
        Console.WriteLine(ws == 200 ? "Woken (200 also means it was already up)." : "Not woken.");
        Pause();
        return ws == 200 ? 0 : 1;
    }

    /// <summary>--connect [SECONDS]: connects to the Muse VM as the SDK's gadgets do and registers this device
    /// (link.register), staying connected for a while (default 120 s, Ctrl+C to end sooner).</summary>
    static int Connect(int seconds)
    {
        Console.WriteLine($"muse-pair {Version}");
        if (PairedVms() is not var (rec, _, vms, status)) { Pause(); return 1; }
        var vm = ChooseVm(rec, vms, null);
        if (vm is null || vm.AuthToken == "") { Console.Error.WriteLine($"No VM to connect to (VM list: HTTP {status?.ToString() ?? "none"})."); Pause(); return 1; }
        string noiseHost = rec["noise_host"] is JsonValue h && h.TryGetValue(out string? nh) && nh == ServerHosts.NoiseHost ? nh : ServerHosts.NoiseHost;
        var url = new Uri($"wss://{noiseHost}/v1/noise?vm_id={Uri.EscapeDataString(vm.VmId)}");
        var ident = Identity.LoadOrCreate();
        string nodeId = rec["node_id"] is JsonValue n && n.TryGetValue(out string? ni) && ni != "" ? ni : ident.SetupNodeId;
        var device = new DeviceDescription(nodeId, Environment.MachineName, Version);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        Console.CancelKeyPress += (s, e) => { e.Cancel = true; cts.Cancel(); };
        using var ws = new System.Net.WebSockets.ClientWebSocket();
        ws.Options.SetRequestHeader("Authorization", "Bearer " + vm.AuthToken);
        ws.Options.SetRequestHeader("User-Agent", MuseApi.UserAgent);
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
        ws.Options.CollectHttpResponseDetails = true;
        Log.Info($"connecting to {vm} at {noiseHost}");
        try
        {
            using var openCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            ws.ConnectAsync(url, openCts.Token).GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is System.Net.WebSockets.WebSocketException or OperationCanceledException or HttpRequestException)
        {
            int code = (int)ws.HttpStatusCode;
            Console.Error.WriteLine(code switch
            {
                502 or 503 or 504 => $"The VM isn't reachable (HTTP {code}): it is probably asleep. Open the Muse app to wake it, then try again.",
                401 or 403 => $"The VM refused this device (HTTP {code}).",
                _ => $"Couldn't connect (HTTP {(code == 0 ? "none" : code)}): {e.Message}",
            });
            Pause();
            return 1;
        }

        async Task Send(byte[] b) => await ws.SendAsync(b, System.Net.WebSockets.WebSocketMessageType.Binary, true, cts.Token);
        async Task<byte[]?> Recv()
        {
            var buf = new byte[128 * 1024];
            using var msg = new MemoryStream();
            while (true)
            {
                System.Net.WebSockets.WebSocketReceiveResult r;
                try { r = await ws.ReceiveAsync(buf, cts.Token); }
                catch (Exception e) when (e is System.Net.WebSockets.WebSocketException or OperationCanceledException) { return null; }
                if (r.MessageType == System.Net.WebSockets.WebSocketMessageType.Close) return null;
                msg.Write(buf, 0, r.Count);
                if (msg.Length > 4 * 1024 * 1024) throw new LinkProtocolError("message from the VM too large");
                if (r.EndOfMessage) return msg.ToArray();
            }
        }

        var session = new LinkSession(Send, Recv, device);
        string end;
        try
        {
            session.HandshakeAsync().WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();
            session.RegisterAsync().GetAwaiter().GetResult();
            end = session.ReadLoopAsync(() =>
            {
                Console.WriteLine();
                Console.WriteLine($"Registered as {nodeId} (\"{device.DisplayName}\"). Look at Settings > Devices in the Muse app now;");
                Console.WriteLine($"staying connected for up to {seconds} s (Ctrl+C to end).");
            }).GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is LinkProtocolError or TimeoutException or System.Net.WebSockets.WebSocketException or OperationCanceledException)
        {
            end = e.Message;
        }
        if (cts.IsCancellationRequested) end = "time is up";
        try
        {
            using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            ws.CloseAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, "", closeCts.Token).GetAwaiter().GetResult();
        }
        catch (Exception) { }
        Console.WriteLine($"Disconnected: {end}. {(session.Registered ? "The device registered." : "The device didn't register.")}");
        Pause();
        return session.Registered ? 0 : 1;
    }

    static (List<MuseApi.Vm>, string?) VerifyAndSave(Credentials credentials, Func<Func<bool>, bool> commit,
        string nodeId, string? sdkToken)
    {
        string apiUrl = credentials.ApiUrl.StartsWith("https://") ? credentials.ApiUrl : "";
        string apiUrlV2 = credentials.ApiUrlV2.StartsWith("https://") ? credentials.ApiUrlV2 : "";
        var (vms, status) = MuseApi.FetchVms(credentials.AccessToken, MuseApi.ApiRoot(apiUrlV2));
        if (vms.Count == 0)
        {
            Log.Info($"device token check failed (HTTP {status?.ToString() ?? "none"}, 0 VMs)");
            throw new ProvisionFailed("auth_failed");
        }
        var record = new JsonObject
        {
            ["access_token"] = credentials.AccessToken,
            ["refresh_token"] = credentials.RefreshToken,
            ["token_type"] = "device",
            ["username"] = credentials.Username,
            ["api_url"] = apiUrl,
            ["api_url_v2"] = apiUrlV2,
            ["noise_host"] = credentials.NoiseHost,
            ["access_token_saved_at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["sdk_token_hint"] = sdkToken is null ? "none" : sdkToken[..12],
            ["node_id"] = nodeId,
            ["device_id"] = "hatch-link:" + Identity.LoadOrCreate().Mac,
            ["vms"] = new JsonArray(vms.Select(v => (JsonNode)new JsonObject
            {
                ["vm_id"] = v.VmId, ["vm_name"] = v.VmName, ["default"] = v.IsDefault,
            }).ToArray()),
        };
        if (credentials.PreferredVmId != "") record["preferred_vm_id"] = credentials.PreferredVmId;
        string? path = null;
        if (!commit(() => { path = State.Save(PairingFile, record); return true; }))
            throw new ProvisionFailed("error_storage");
        return (vms, path);
    }

    static bool _pause = true;

    static void Pause()
    {
        if (!_pause || Console.IsInputRedirected) return;
        Console.WriteLine();
        Console.Write("Press Enter to close.");
        Console.ReadLine();
    }
}
