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
        try { return Run(args); }
        catch (BluetoothUnavailable e) { Console.Error.WriteLine($"Bluetooth: {e.Message}"); Pause(); return 2; }
    }

    static int Run(string[] args)
    {
        string? token = null;
        int timeout = SetupWindowS;
        bool force = false, noPause = false, noRename = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--sdk-token" when i + 1 < args.Length: token = args[++i]; break;
                case "--timeout" when i + 1 < args.Length: timeout = int.Parse(args[++i]); break;
                case "--force": force = true; break;
                case "--no-pause": noPause = true; break;
                case "--no-rename": noRename = true; break;
                case "-v" or "--verbose": Log.Verbose = true; break;
                case "-h" or "--help":
                    Console.WriteLine("""
                        usage: muse-pair [--sdk-token mgst_...] [--timeout SECONDS] [--force] [--no-rename] [-v] [--no-pause]

                        Opens Bluetooth setup so the Muse app can pair this PC as a Muse gadget, then saves the
                        device token pair and prints your Muse VMs. The SDK token comes from
                        https://gadgets.muse.ai/settings/sdk-tokens (or $MUSEGADGET_SDK_TOKEN).
                        Saved in %LOCALAPPDATA%\muse-pair (or $MUSE_PAIR_STATE_DIR).

                        The Muse app lists only devices named MuseGadget..., and Windows advertises the PC's
                        Bluetooth name, so while setup is open this renames the Bluetooth radio (administrator
                        rights; it offers to restart elevated) and puts the name back afterwards. Bluetooth devices
                        drop for a moment each time. --no-rename leaves the name alone.
                        """);
                    return 0;
                default: Console.Error.WriteLine($"unknown argument: {args[i]} (see --help)"); return 64;
            }
        }
        _pause = !noPause;

        Console.WriteLine($"muse-pair {Version}");
        if (State.Load(PairingFile) is not null && !force)
        {
            Console.WriteLine($"Already paired: {Path.Combine(State.Dir, PairingFile)}");
            Console.WriteLine("Run with --force to pair again (the old tokens stop being used by this tool).");
            Pause();
            return 0;
        }

        bool admin = RadioName.IsAdmin();
        if (admin) RadioName.RestoreIfPending(); // a crashed run's rename
        if (!noRename && !admin)
        {
            Console.WriteLine("The Muse app only lists devices whose Bluetooth name starts with \"MuseGadget\".");
            Console.WriteLine("To rename Bluetooth while setup is open (and put it back after), this needs administrator rights.");
            Console.Write("Restart as administrator? [Y/n] ");
            var answer = Console.IsInputRedirected ? "n" : Console.ReadLine()?.Trim().ToLowerInvariant();
            if (answer is "" or "y" or "yes")
            {
                if (RadioName.RelaunchElevated(args)) return 0;
                Console.WriteLine("Not elevated; going on without renaming Bluetooth.");
            }
            noRename = true;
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
        var server = new BleServer(ident.BleName, p => controller!.OnWrite(p), () => controller!.OnDisconnect());
        var network = new SystemNetwork();
        List<MuseApi.Vm> vms = [];
        string? savedPath = null;

        controller = new SetupController(pairing, ident, Version, server, network,
            (cred, commit) => (vms, savedPath) = VerifyAndSave(cred, commit, ident.SetupNodeId, token),
            () =>
            {
                completed.Set();
                Task.Delay(ShutdownDelayMs).ContinueWith(_ => done.Set());
            });

        Console.CancelKeyPress += (s, e) => { e.Cancel = true; done.Set(); };

        bool renamed = !noRename && RadioName.Set(ident.BleName);
        var restoreOnce = new object();
        bool restored = false;
        void Restore()
        {
            lock (restoreOnce)
            {
                if (!renamed || restored) return;
                restored = true;
                RadioName.RestoreIfPending();
            }
        }
        AppDomain.CurrentDomain.ProcessExit += (s, e) => Restore();
        try
        {
            return Serve(server, network, controller, ident, token, timeout, completed, done, () => (vms, savedPath));
        }
        finally { Restore(); }
    }

    static int Serve(BleServer server, SystemNetwork network, SetupController controller, Identity ident, string? token,
        int timeout, ManualResetEventSlim completed, ManualResetEventSlim done,
        Func<(List<MuseApi.Vm> vms, string? savedPath)> result)
    {
        server.OpenAsync().GetAwaiter().GetResult();
        network.Start(FirstProbeWaitS);
        if (!network.CachedOnline())
            Console.WriteLine("Warning: api.muse.ai isn't reachable yet; pairing needs the internet at the end.");
        controller.Start();
        server.StartAdvertising();

        Console.WriteLine();
        Console.WriteLine($"Bluetooth setup is open for {timeout / 60} minutes.");
        Console.WriteLine("In the Muse app: Settings > Devices (turn on Developer mode > Allow community devices first),");
        Console.WriteLine($"then pick \"{ident.BleName}\" (it may show under this PC's Bluetooth name instead).");
        if (token is null)
            Console.WriteLine("No SDK token: the device pairs now, but gadgets without a token will stop pairing.");
        Console.WriteLine("Ctrl+C to cancel.");
        Console.WriteLine();

        done.Wait(TimeSpan.FromSeconds(timeout));
        controller.Stop();
        network.Stop();
        server.Stop();

        if (!completed.IsSet)
        {
            Console.WriteLine("Setup closed without pairing.");
            Pause();
            return 1;
        }

        Console.WriteLine();
        var (vms, savedPath) = result();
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
