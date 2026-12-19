// Moves the USB Bluetooth radio from Windows' Bluetooth driver to the in-box WinUSB driver while setup runs, so
// this program can speak HCI to it directly (what usbipd + BlueZ do), and gives it back afterwards by removing the
// device and rescanning, which lets Windows pick its own driver again. The radio's instance id is kept in the state
// dir from just before the swap until it is given back, so a crashed run is undone by --restore or the next run.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using static MusePair.Native;

namespace MusePair;

sealed class DriverSwapFailed(string message) : Exception(message);

static class DriverSwap
{
    const string StateFile = "driver-swap.json";
    const string BtCompatibleId = @"USB\Class_E0&SubClass_01&Prot_01";
    static readonly Guid UsbDeviceClass = new("88bae032-5a81-49f0-bc3d-a4ff138216d6"); // winusb.inf's class
    // The interface WinUSB publishes for the radio. winusb.inf alone publishes none for a device without Microsoft
    // OS descriptors, so this goes in the device's DeviceInterfaceGUIDs before the switch (as Zadig's INFs do).
    static readonly Guid MusePairInterface = new("4f1c9d52-7b3e-4a86-9c21-6d0e5b8a3f17");

    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Starts this exe again as administrator with the same arguments; false if the user said no.</summary>
    /// <remarks>The elevated copy doesn't see this console's environment and may run as another account (another
    /// %LOCALAPPDATA%), so the state dir and an SDK token from the environment go along as arguments.</remarks>
    public static bool RelaunchElevated(string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--state-dir") { i++; continue; }   // replaced by the absolute path below
                psi.ArgumentList.Add(args[i]);
            }
            // An elevated process starts in System32, so the state dir has to be absolute.
            psi.ArgumentList.Add("--state-dir");
            psi.ArgumentList.Add(State.Dir);
            if (!args.Contains("--sdk-token") && Environment.GetEnvironmentVariable("MUSEGADGET_SDK_TOKEN") is string t && t.Trim() != "")
            {
                psi.ArgumentList.Add("--sdk-token");
                psi.ArgumentList.Add(t.Trim());
            }
            Process.Start(psi);
            return true;
        }
        catch (System.ComponentModel.Win32Exception) { return false; }
    }

    /// <summary>The radio a previous run moved to WinUSB, if it is still there; forgets one Windows took back.</summary>
    public static string? PendingOnWinUsb()
    {
        var id = Pending();
        if (id is null) return null;
        if (string.Equals(ServiceOf(id), "WinUSB", StringComparison.OrdinalIgnoreCase)) return id;
        Log.Info("Windows has already taken back the radio a previous run lent out");
        File.Delete(Path.Combine(State.Dir, StateFile));
        return null;
    }

    /// <summary>The radio a previous run moved to WinUSB and hasn't given back, if any.</summary>
    public static string? Pending() => State.Load(StateFile)?["instance_id"]?.GetValue<string>();

    static List<string> ServiceDevices(string service)
    {
        var ids = new List<string>();
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{service}\Enum");
        if (key is null) return ids;
        int count = key.GetValue("Count") is int c ? c : 0;
        for (int i = 0; i < count; i++)
            if (key.GetValue(i.ToString()) is string id && id.Length > 0) ids.Add(id);
        return ids;
    }

    static string[] MultiSz(string instanceId, string value)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{instanceId}");
        return key?.GetValue(value) as string[] ?? [];
    }

    public static string Describe(string instanceId)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{instanceId}");
        var name = key?.GetValue("FriendlyName") as string ?? key?.GetValue("DeviceDesc") as string ?? "";
        if (name.Contains(';')) name = name[(name.LastIndexOf(';') + 1)..]; // "@oemNN.inf,%id%;Name"
        return name == "" ? instanceId : $"{name} ({instanceId})";
    }

    /// <summary>A USB Bluetooth radio on WinUSB (moved by this tool, or by hand with Zadig), if any.</summary>
    public static string? FindOnWinUsb() =>
        ServiceDevices("WinUSB").FirstOrDefault(id =>
            MultiSz(id, "CompatibleIDs").Any(c => c.Equals(BtCompatibleId, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Moves the first USB Bluetooth radio Windows' driver has to WinUSB; returns its instance id.</summary>
    public static string MoveToWinUsb()
    {
        var radios = ServiceDevices("BTHUSB");
        if (radios.Count == 0)
            throw new DriverSwapFailed("No USB Bluetooth radio is on Windows' Bluetooth driver (BTHUSB). " +
                "If yours is built in over another bus, this can't use it.");
        if (radios.Count > 1) Log.Info($"{radios.Count} Bluetooth radios; using the first");
        string id = radios[0];
        Log.Info($"moving {Describe(id)} to WinUSB (Windows Bluetooth stops until it is given back)");
        State.Save(StateFile, new JsonObject { ["instance_id"] = id });   // before touching it

        IntPtr set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
        try
        {
            // Stop the radio first, so the new driver can start on it right away: switching a running device
            // can leave Windows' driver loaded until a restart. Windows refuses if something holds the radio.
            int rc = Pnputil("/disable-device", id);
            if (rc != 0)
            {
                Pnputil("/enable-device", id);
                throw new DriverSwapFailed($"Windows couldn't stop the Bluetooth radio (pnputil exit {rc}); something is " +
                    "using it. Disconnect Bluetooth devices (headphones, mouse, phone), close apps like Phone Link, and try again.");
            }

            var dev = SP_DEVINFO_DATA.New();
            if (!SetupDiOpenDeviceInfoW(set, id, IntPtr.Zero, 0, ref dev))
                throw new DriverSwapFailed($"couldn't open the radio: {Err()}");

            // Ask for the drivers in winusb.inf only, even those that don't match the device's IDs (as Device
            // Manager's "Let me pick" does), and in winusb.inf's class.
            var p = new SP_DEVINSTALL_PARAMS { cbSize = (uint)Marshal.SizeOf<SP_DEVINSTALL_PARAMS>(), DriverPath = "" };
            if (!SetupDiGetDeviceInstallParamsW(set, ref dev, ref p)) throw new DriverSwapFailed($"install params: {Err()}");
            p.Flags |= DI_ENUMSINGLEINF;
            p.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS;
            p.DriverPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", "winusb.inf");
            if (!SetupDiSetDeviceInstallParamsW(set, ref dev, ref p)) throw new DriverSwapFailed($"install params: {Err()}");
            var cls = System.Text.Encoding.Unicode.GetBytes(UsbDeviceClass.ToString("B") + "\0");
            if (!SetupDiSetDeviceRegistryPropertyW(set, ref dev, SPDRP_CLASSGUID, cls, (uint)cls.Length))
                Log.Debug($"setting the class: {Err()}");
            dev.ClassGuid = UsbDeviceClass;

            IntPtr hkey = SetupDiCreateDevRegKeyW(set, ref dev, DICS_FLAG_GLOBAL, 0, DIREG_DEV, IntPtr.Zero, IntPtr.Zero);
            if (hkey == INVALID_HANDLE_VALUE) throw new DriverSwapFailed($"couldn't open the radio's settings: {Err()}");
            using (var key = RegistryKey.FromHandle(new Microsoft.Win32.SafeHandles.SafeRegistryHandle(hkey, true)))
                key.SetValue("DeviceInterfaceGUIDs", new[] { MusePairInterface.ToString("B") }, RegistryValueKind.MultiString);

            var winusb = FindDriver(set, ref dev, SPDIT_CLASSDRIVER) ?? FindDriver(set, ref dev, SPDIT_COMPATDRIVER)
                ?? throw new DriverSwapFailed("Windows didn't offer the WinUSB driver for the radio");
            if (!SetupDiSetSelectedDriverW(set, ref dev, ref winusb))
                throw new DriverSwapFailed($"couldn't select WinUSB: {Err()}");
            if (!DiInstallDevice(IntPtr.Zero, set, ref dev, ref winusb, 0, out bool reboot))
                throw new DriverSwapFailed($"couldn't install WinUSB on the radio: {Err()}");
            if (reboot) Log.Debug("Windows says a restart is needed for the driver change");
            rc = Pnputil("/enable-device", id);
            var until = DateTime.UtcNow.AddSeconds(15);
            while (!ServiceDevices("WinUSB").Any(x => x.Equals(id, StringComparison.OrdinalIgnoreCase)))
            {
                if (DateTime.UtcNow > until)
                    throw new DriverSwapFailed($"the radio didn't start on WinUSB (enable: pnputil exit {rc}" +
                        $"{(reboot ? ", Windows wants a restart" : "")}); run with -v for details");
                Thread.Sleep(500);
            }
        }
        catch
        {
            Restore(); // whatever happened, put Windows' driver back
            throw;
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
        Log.Info("the radio is on WinUSB");
        return id;
    }

    static SP_DRVINFO_DATA? FindDriver(IntPtr set, ref SP_DEVINFO_DATA dev, uint type)
    {
        if (!SetupDiBuildDriverInfoList(set, ref dev, type)) { Log.Debug($"driver list ({type}): {Err()}"); return null; }
        for (uint i = 0; ; i++)
        {
            var info = SP_DRVINFO_DATA.New();
            if (!SetupDiEnumDriverInfoW(set, ref dev, type, i, ref info)) return null;
            Log.Debug($"driver offered: {info.Description} ({info.MfgName}, {info.ProviderName})");
            if (info.Description.Contains("WinUsb", StringComparison.OrdinalIgnoreCase)) return info;
        }
    }

    /// <summary>Gives the radio back to Windows: remove the device, rescan, and let Windows choose its driver.</summary>
    public static void Restore()
    {
        var id = Pending();
        if (id is null) return;
        var current = ServiceOf(id);
        if (current is null)
        {
            // Mid-removal (Windows wants a restart to finish it): a restart gives the radio back by itself.
            Log.Info("Windows is still removing the radio; restart Windows to get Bluetooth back.");
            return;
        }
        if (!current.Equals("WinUSB", StringComparison.OrdinalIgnoreCase))
        {
            // The switch never happened: removing the device would only disturb Windows' Bluetooth.
            Log.Debug($"the radio is still on {current}; nothing to give back");
            File.Delete(Path.Combine(State.Dir, StateFile));
            return;
        }
        Log.Info("giving the Bluetooth radio back to Windows");
        if (Pnputil("/remove-device", id) == 3010)
            Log.Info("Windows needs a restart to finish removing the radio; restart Windows if Bluetooth stays off.");
        Pnputil("/scan-devices");
        var until = DateTime.UtcNow.AddSeconds(30);
        string? service = null;
        while (DateTime.UtcNow < until)
        {
            service = ServiceOf(id);
            if (service is not null && !service.Equals("WinUSB", StringComparison.OrdinalIgnoreCase)) break;
            Thread.Sleep(1000);
        }
        if (service is not null && !service.Equals("WinUSB", StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(Path.Combine(State.Dir, StateFile));
            Log.Info($"Windows Bluetooth is back (driver: {service})");
        }
        else
        {
            Log.Info("Windows hasn't taken the radio back yet. If Bluetooth stays off: Device Manager > Action > " +
                     "Scan for hardware changes, or run this again with --restore.");
        }
    }

    static string? ServiceOf(string instanceId)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{instanceId}");
        return key?.GetValue("Service") as string;
    }

    static int Pnputil(params string[] args)
    {
        var psi = new ProcessStartInfo("pnputil.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        Log.Debug($"pnputil {string.Join(' ', args)}: exit {p.ExitCode} {output.Trim()}");
        return p.ExitCode;
    }

    /// <summary>The device path to open with CreateFile, once WinUSB has published the device's interface.</summary>
    public static string WaitForDevicePath(string instanceId, TimeSpan timeout)
    {
        var until = DateTime.UtcNow + timeout;
        while (true)
        {
            var guids = MultiSz(instanceId + @"\Device Parameters", "DeviceInterfaceGUIDs").Select(g => Guid.TryParse(g, out var x) ? x : Guid.Empty)
                .Where(g => g != Guid.Empty).Append(MusePairInterface).Append(GUID_DEVINTERFACE_WINUSB)
                .Append(GUID_DEVINTERFACE_USB_DEVICE).Distinct();   // the last: every USB device has it (libusb opens it)
            foreach (var g in guids)
                if (InterfacePath(g, instanceId) is string path) return path;
            if (DateTime.UtcNow > until) throw new DriverSwapFailed("the radio's WinUSB interface didn't appear");
            Thread.Sleep(500);
        }
    }

    static string? InterfacePath(Guid guid, string instanceId)
    {
        IntPtr set = SetupDiGetClassDevsW(ref guid, IntPtr.Zero, IntPtr.Zero, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set == INVALID_HANDLE_VALUE) return null;
        try
        {
            for (uint i = 0; ; i++)
            {
                var ifd = SP_DEVICE_INTERFACE_DATA.New();
                if (!SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref guid, i, ref ifd)) return null;
                var dev = SP_DEVINFO_DATA.New();
                SetupDiGetDeviceInterfaceDetailW(set, ref ifd, IntPtr.Zero, 0, out uint size, ref dev);
                IntPtr buf = Marshal.AllocHGlobal((int)size);
                try
                {
                    Marshal.WriteInt32(buf, IntPtr.Size == 8 ? 8 : 6); // cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W
                    if (!SetupDiGetDeviceInterfaceDetailW(set, ref ifd, buf, size, out _, ref dev)) continue;
                    string path = Marshal.PtrToStringUni(buf + 4)!;
                    var idBuf = new char[512];
                    if (SetupDiGetDeviceInstanceIdW(set, ref dev, idBuf, (uint)idBuf.Length, out _)
                        && new string(idBuf).TrimEnd('\0').Equals(instanceId, StringComparison.OrdinalIgnoreCase))
                        return path;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
    }
}
