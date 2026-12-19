// Gives the Bluetooth radio a name of its own while setup is open. Windows advertises the radio's name, which is
// the PC's name unless the adapter's "Local Name" (Device Parameters, REG_BINARY) is set, and the Muse app lists
// only devices whose name starts with "MuseGadget". Needs administrator rights; the adapter restarts on each
// change, so Bluetooth devices drop for a moment. The name it replaced is kept in the state dir until restored,
// so a crash is undone on the next run.
using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using Windows.Devices.Bluetooth;

namespace MusePair;

static class RadioName
{
    const string ValueName = "Local Name";
    const string BackupFile = "radio-name-backup.json";

    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Starts this exe again as administrator with the same arguments; false if the user said no.</summary>
    public static bool RelaunchElevated(string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
            foreach (var a in args) psi.ArgumentList.Add(a);
            Process.Start(psi);
            return true;
        }
        catch (System.ComponentModel.Win32Exception) { return false; } // the UAC prompt was declined
    }

    /// <summary>The PnP instance ids of the USB Bluetooth radios (BTHUSB's bound devices).</summary>
    static List<string> Adapters()
    {
        var ids = new List<string>();
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\BTHUSB\Enum");
        if (key is null) return ids;
        int count = key.GetValue("Count") is int c ? c : 0;
        for (int i = 0; i < count; i++)
            if (key.GetValue(i.ToString()) is string id && id.Length > 0) ids.Add(id);
        return ids;
    }

    static string ParamsPath(string instanceId) => $@"SYSTEM\CurrentControlSet\Enum\{instanceId}\Device Parameters";

    /// <summary>Sets the name on every radio and restarts them. Returns false (changing nothing) if it can't.</summary>
    public static bool Set(string name)
    {
        RestoreIfPending();
        var adapters = Adapters();
        if (adapters.Count == 0)
        {
            Log.Info("no USB Bluetooth radio found in the registry; can't rename Bluetooth");
            return false;
        }
        var backup = new JsonObject();
        foreach (var id in adapters)
        {
            using var key = Registry.LocalMachine.OpenSubKey(ParamsPath(id), writable: false);
            if (key is null) continue;
            backup[id] = key.GetValue(ValueName) is byte[] old ? Convert.ToBase64String(old) : null;
        }
        if (backup.Count == 0) { Log.Info("no Bluetooth radio settings found; can't rename Bluetooth"); return false; }
        State.Save(BackupFile, backup); // before changing anything, so a crash can be undone
        foreach (var (id, _) in backup)
        {
            using var key = Registry.LocalMachine.OpenSubKey(ParamsPath(id), writable: true)!;
            key.SetValue(ValueName, Encoding.ASCII.GetBytes(name), RegistryValueKind.Binary);
            Restart(id);
        }
        Log.Info($"Bluetooth is named {name} while setup is open");
        return true;
    }

    /// <summary>Puts back the names a Set() (this run or a crashed one) replaced.</summary>
    public static void RestoreIfPending()
    {
        var backup = State.Load(BackupFile);
        if (backup is null) return;
        foreach (var (id, old) in backup)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(ParamsPath(id), writable: true);
                if (key is null) continue;
                if (old is JsonValue v && v.TryGetValue(out string? b64) && b64 is not null)
                    key.SetValue(ValueName, Convert.FromBase64String(b64), RegistryValueKind.Binary);
                else
                    key.DeleteValue(ValueName, throwOnMissingValue: false);
                Restart(id);
            }
            catch (Exception e) { Log.Info($"couldn't restore the Bluetooth name of {id}: {e.Message}"); return; }
        }
        File.Delete(Path.Combine(State.Dir, BackupFile));
        Log.Info("Bluetooth name restored");
    }

    static void Restart(string instanceId)
    {
        Log.Info("restarting the Bluetooth radio (Bluetooth devices drop for a moment)");
        if (Pnputil("/restart-device", instanceId) != 0)
        {
            Pnputil("/disable-device", instanceId);
            Thread.Sleep(1000);
            Pnputil("/enable-device", instanceId);
        }
        WaitForRadio();
    }

    static int Pnputil(string verb, string instanceId)
    {
        var psi = new ProcessStartInfo("pnputil.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        psi.ArgumentList.Add(verb);
        psi.ArgumentList.Add(instanceId);
        using var p = Process.Start(psi)!;
        string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        Log.Debug($"pnputil {verb}: exit {p.ExitCode} {output.Trim()}");
        return p.ExitCode;
    }

    static void WaitForRadio()
    {
        var until = DateTime.UtcNow.AddSeconds(20);
        Thread.Sleep(1500);
        while (DateTime.UtcNow < until)
        {
            try
            {
                var a = BluetoothAdapter.GetDefaultAsync().AsTask().GetAwaiter().GetResult();
                if (a is not null && a.IsLowEnergySupported) { Thread.Sleep(1000); return; }
            }
            catch { }
            Thread.Sleep(500);
        }
        Log.Info("the Bluetooth radio didn't come back within 20 s");
    }
}
