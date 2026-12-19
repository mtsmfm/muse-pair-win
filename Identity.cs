// Port of meta/muse-gadget-sdk linux/src/musegadget/identity.py and the parts of
// muse_api.py that pairing needs (Apache-2.0).
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePair;

static class State
{
    public static string Dir
    {
        get
        {
            var env = Environment.GetEnvironmentVariable("MUSE_PAIR_STATE_DIR");
            var dir = string.IsNullOrEmpty(env)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "muse-pair")
                : Path.GetFullPath(env);
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static JsonObject? Load(string name)
    {
        try { return JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, name))) as JsonObject; }
        catch (Exception e) when (e is IOException or System.Text.Json.JsonException) { return null; }
    }

    public static string Save(string name, JsonObject obj)
    {
        var path = Path.Combine(Dir, name);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, obj.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, path, overwrite: true);
        return path;
    }
}

sealed partial class Identity
{
    const string NodeIdPrefix = "gadget-";
    const string BleNamePrefix = "MuseGadget";
    public const string File = "identity.json";

    public string Mac { get; }
    Identity(string mac) => Mac = mac;

    [GeneratedRegex("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")]
    private static partial Regex MacRe();

    string Suffix => Mac.Replace(":", "")[^6..];
    public string SetupNodeId => NodeIdPrefix + Suffix;
    public string DeviceId => "hatch-link:" + Mac;
    public string BleName => BleNamePrefix + Suffix.ToUpperInvariant();

    /// <summary>The saved identity, or a new one with a random locally administered MAC.</summary>
    public static Identity LoadOrCreate()
    {
        var saved = State.Load(File)?["mac"]?.GetValue<string>();
        if (saved is not null && MacRe().IsMatch(saved)) return new Identity(saved);
        var octets = RandomNumberGenerator.GetBytes(6);
        octets[0] = (byte)((octets[0] & 0xFC) | 0x02); // unicast, locally administered
        var id = new Identity(string.Join(":", octets.Select(b => b.ToString("x2"))));
        State.Save(File, new JsonObject { ["mac"] = id.Mac });
        return id;
    }
}

static class MuseApi
{
    public const string ApiBase = "https://api.muse.ai";
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };

    public static string UserAgent =>
        $"musegadget/{Program.Version} (Windows {System.Runtime.InteropServices.RuntimeInformation.OSArchitecture}) muse-pair-win/{Program.Version}";

    public static string ApiRoot(string apiUrlV2) => string.IsNullOrEmpty(apiUrlV2) ? ApiBase : apiUrlV2.TrimEnd('/');

    public record Vm(string VmId, string VmName, bool IsDefault, string Url = "", string AuthToken = "")
    {
        public override string ToString() => $"VM {VmId} ({VmName})";   // never the token
    }

    /// <summary>A VM's id: its vm_id, else the first host label of its vm_url (as the SDK's vm_session_id).</summary>
    static string VmSessionId(string vmId, string vmUrl)
    {
        if (vmId != "" || !vmUrl.Contains("://")) return vmId;
        var host = vmUrl.Split("://", 2)[1].Split('/', ':')[0];
        var label = host.Split('.')[0];
        return System.Text.RegularExpressions.Regex.IsMatch(label, "^[A-Za-z0-9-]+$") ? label : "";
    }

    static HttpRequestMessage Post(string url, string authorization, object body)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new ByteArrayContent(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(body)),
        };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");   // as the SDK sends it, no charset
        req.Headers.TryAddWithoutValidation("Authorization", authorization);
        req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        return req;
    }

    /// <summary>Asks the API to start a suspended VM (200 also for one already up). Status null: no response.</summary>
    public static (int? status, string? retryAfter) Wake(string accessToken, string vmId, string root)
    {
        try
        {
            using var req = Post(root + "/vm/wake", "Bearer " + accessToken, new { vm_id = vmId });
            req.Headers.Add("X-API-Version", "1.0.0");
            using var resp = Http.Send(req);
            if (!resp.IsSuccessStatusCode)
            {
                using var reader = new StreamReader(resp.Content.ReadAsStream());
                var text = reader.ReadToEnd();
                var headers = string.Join(", ", resp.Headers.Concat(resp.Content.Headers)
                    .Where(h => h.Key.StartsWith("www-authenticate", StringComparison.OrdinalIgnoreCase)
                             || h.Key.StartsWith("x-", StringComparison.OrdinalIgnoreCase) || h.Key == "Content-Type")
                    .Select(h => $"{h.Key}: {string.Join(" ", h.Value)}"));
                Log.Info($"wake answer: HTTP {(int)resp.StatusCode}; {headers}; body: {(text.Length > 500 ? text[..500] + "..." : text)}");
            }
            return ((int)resp.StatusCode, resp.Headers.RetryAfter?.ToString());
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException)
        {
            Log.Info($"VM wake failed: {e.Message}");
            return (null, null);
        }
    }

    /// <summary>Rotates the device token pair; one attempt only, as each one the server takes rotates the pair.
    /// Returns the new (access, refresh) tokens, or null with the HTTP status (null: the request never went).</summary>
    public static ((string access, string refresh)? tokens, int? status) Refresh(string refreshToken, string deviceId, string root)
    {
        var raw = refreshToken[(refreshToken.LastIndexOf(':') + 1)..];   // apps may hand it over prefixed already
        try
        {
            using var req = Post(root + "/device_token/refresh", "Bearer hatch_refresh:" + raw, new { device_id = deviceId });
            using var resp = Http.Send(req);
            int status = (int)resp.StatusCode;
            if (!resp.IsSuccessStatusCode) return (null, status);
            using var reader = new StreamReader(resp.Content.ReadAsStream());
            var data = JsonNode.Parse(reader.ReadToEnd()) as JsonObject;
            if (data?["payload"] is JsonObject p) data = p;
            string? a = data?["access_token"]?.GetValue<string>(), r = data?["refresh_token"]?.GetValue<string>();
            return string.IsNullOrEmpty(a) || string.IsNullOrEmpty(r) ? (null, 0) : ((a, r), status);
        }
        catch (HttpRequestException e) when (e.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError
                                                 or HttpRequestError.SecureConnectionError or HttpRequestError.ProxyTunnelError)
        {
            Log.Info($"token refresh failed: {e.Message}");
            return (null, null);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException or System.Text.Json.JsonException or InvalidOperationException)
        {
            Log.Info($"token refresh got no answer it could use: {e.GetType().Name}");  // may have rotated the pair
            return (null, 0);
        }
    }

    /// <summary>Leased VMs for the device token, plus the HTTP status (null: no response).</summary>
    public static (List<Vm> vms, int? status) FetchVms(string accessToken, string root)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, root + "/fetch_vms");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            req.Headers.Add("X-API-Version", "1.0.0");
            req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            using var resp = Http.Send(req);
            int status = (int)resp.StatusCode;
            if (!resp.IsSuccessStatusCode) { Log.Info($"VM fetch failed: HTTP {status}"); return ([], status); }
            using var reader = new StreamReader(resp.Content.ReadAsStream());
            var data = JsonNode.Parse(reader.ReadToEnd()) as JsonObject;
            if (data?["vm_list"] is not JsonArray list) { Log.Info("VM fetch: missing vm_list"); return ([], status); }
            var vms = new List<Vm>();
            foreach (var e in list.OfType<JsonObject>())
            {
                string s(string k) => e[k] is JsonValue v && v.TryGetValue(out string? x) ? x ?? "" : "";
                var url = s("vm_ws_url") != "" ? s("vm_ws_url") : s("vm_url");
                if (url == "" || s("vm_auth_token") == "") continue;
                bool isDefault = e["default"] is JsonValue d && d.TryGetValue(out bool b) && b;
                vms.Add(new Vm(VmSessionId(s("vm_id"), s("vm_url")), s("vm_name"), isDefault, url, s("vm_auth_token")));
            }
            Log.Info($"VM fetch: {vms.Count} VMs");
            return (vms, status);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException or System.Text.Json.JsonException)
        {
            Log.Info($"VM fetch failed: {e.Message}");
            return ([], null);
        }
    }
}
