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
            var dev = SP_DEVINFO_DATA.New();
            if (!SetupDiOpenDeviceInfoW(set, id, IntPtr.Zero, 0, ref dev))
                throw new DriverSwapFailed($"couldn't open the radio: {Err()}");
            var (hub, port) = HubPort(set, ref dev);

            // As usbipd does: ask Windows to let go of the radio. If something refuses, say who, and go on anyway:
            // cycling the port below is an unplug, which nothing can refuse.
            bool removed = QueryAndRemove(dev.DevInst);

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
            if (reboot) Log.Info("Windows wants a restart for the switch; unplugging the radio instead (cycling its USB port)");
            if (reboot || !removed) CyclePort(hub, port);
            CM_Setup_DevNode(dev.DevInst, CM_SETUP_DEVNODE_READY);
            WaitForService(id, "WinUSB", TimeSpan.FromSeconds(20), true);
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

    /// <summary>Asks Windows to stop the device's drivers; logs who refused if something did.</summary>
    static bool QueryAndRemove(uint devInst)
    {
        var name = new char[260];
        uint cr = CM_Query_And_Remove_SubTreeW(devInst, out int veto, name, (uint)name.Length, CM_REMOVE_NO_RESTART | CM_REMOVE_UI_NOT_OK);
        if (cr == CR_SUCCESS) { Log.Info("Windows let go of the radio"); return true; }
        if (cr == CR_REMOVE_VETOED)
        {
            string who = new string(name).TrimEnd('\0');
            string kind = veto >= 0 && veto < VetoTypes.Length ? VetoTypes[veto] : veto.ToString();
            Log.Info($"Windows won't let go of the radio: refused by {kind}{(who == "" ? "" : $" ({who})")}");
        }
        else Log.Info($"asking Windows to let go of the radio failed: CONFIGRET {cr:x}");
        return false;
    }

    /// <summary>The USB hub the device is plugged into (its interface path) and the port number on it.</summary>
    static (string hub, uint port) HubPort(IntPtr set, ref SP_DEVINFO_DATA dev)
    {
        var buf = new byte[4];
        if (!SetupDiGetDeviceRegistryPropertyW(set, ref dev, SPDRP_ADDRESS, out _, buf, 4, out _))
            throw new DriverSwapFailed($"couldn't find the radio's USB port: {Err()}");
        uint port = BitConverter.ToUInt32(buf);
        if (CM_Get_Parent(out uint parent, dev.DevInst, 0) != CR_SUCCESS) throw new DriverSwapFailed("couldn't find the radio's USB hub");
        var idBuf = new char[512];
        CM_Get_Device_IDW(parent, idBuf, (uint)idBuf.Length, 0);
        string hubId = new string(idBuf).TrimEnd('\0');
        var path = InterfacePath(GUID_DEVINTERFACE_USB_HUB, hubId)
            ?? throw new DriverSwapFailed($"couldn't open the radio's USB hub ({hubId})");
        Log.Debug($"radio is on port {port} of {hubId}");
        return (path, port);
    }

    /// <summary>Power-cycles a hub port: to Windows, the device was unplugged and plugged back in.</summary>
    static void CyclePort(string hubPath, uint port)
    {
        IntPtr h = CreateFileW(hubPath, GENERIC_WRITE, FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == INVALID_HANDLE_VALUE) throw new DriverSwapFailed($"couldn't open the USB hub: {Err()}");
        try
        {
            var p = new byte[8];
            BitConverter.GetBytes(port).CopyTo(p, 0);
            if (!DeviceIoControl(h, IOCTL_USB_HUB_CYCLE_PORT, p, 8, p, 8, out _, IntPtr.Zero))
                throw new DriverSwapFailed($"couldn't cycle the USB port: {Err()}");
            Log.Info($"cycled USB port {port}");
        }
        finally { CloseHandle(h); }
    }

    /// <summary>Waits until the device runs on the given service (or, with on false, on any other).</summary>
    static string WaitForService(string id, string service, TimeSpan timeout, bool on)
    {
        var until = DateTime.UtcNow + timeout;
        while (true)
        {
            var current = ServiceOf(id);
            bool match = current is not null && current.Equals(service, StringComparison.OrdinalIgnoreCase) == on;
            if (match && ServiceDevices(current!).Any(x => x.Equals(id, StringComparison.OrdinalIgnoreCase))) return current!;
            if (DateTime.UtcNow > until)
                throw new DriverSwapFailed(on ? $"the radio didn't start on {service} (its driver: {current ?? "none"})"
                                              : $"the radio didn't leave {service}");
            Thread.Sleep(500);
        }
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
        try
        {
            // The switch in reverse: let Windows pick its best driver for the radio again, then unplug and replug it
            // (cycling the port), so the driver starts on a freshly reset radio and loads its firmware.
            IntPtr set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
            try
            {
                var dev = SP_DEVINFO_DATA.New();
                if (!SetupDiOpenDeviceInfoW(set, id, IntPtr.Zero, 0, ref dev)) throw new DriverSwapFailed($"couldn't open the radio: {Err()}");
                var (hub, port) = HubPort(set, ref dev);
                if (!DiInstallDeviceBest(IntPtr.Zero, set, ref dev, IntPtr.Zero, 0, out bool reboot))
                    throw new DriverSwapFailed($"couldn't reinstall Windows' driver: {Err()}");
                Log.Debug($"Windows' driver reinstalled{(reboot ? " (it wants a restart)" : "")}");
                CyclePort(hub, port);
                CM_Setup_DevNode(dev.DevInst, CM_SETUP_DEVNODE_READY);
            }
            finally { SetupDiDestroyDeviceInfoList(set); }
            var service = WaitForService(id, "WinUSB", TimeSpan.FromSeconds(30), false);
            File.Delete(Path.Combine(State.Dir, StateFile));
            Log.Info($"Windows Bluetooth is back (driver: {service})");
            return;
        }
        catch (DriverSwapFailed e) { Log.Info($"{e.Message}; removing the radio and scanning for it instead"); }

        if (Pnputil("/remove-device", id) == 3010)
            Log.Info("Windows needs a restart to finish removing the radio; restart Windows if Bluetooth stays off.");
        Pnputil("/scan-devices");
        var until = DateTime.UtcNow.AddSeconds(30);
        string? back = null;
        while (DateTime.UtcNow < until)
        {
            back = ServiceOf(id);
            if (back is not null && !back.Equals("WinUSB", StringComparison.OrdinalIgnoreCase)) break;
            Thread.Sleep(1000);
        }
        if (back is not null && !back.Equals("WinUSB", StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(Path.Combine(State.Dir, StateFile));
            Log.Info($"Windows Bluetooth is back (driver: {back})");
        }
        else
        {
            Log.Info("Windows hasn't taken the radio back yet. If Bluetooth stays off: Device Manager > Action > " +
                     "Scan for hardware changes, or run this again with --restore. A restart also brings it back.");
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
