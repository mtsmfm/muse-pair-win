// Port of meta/muse-gadget-sdk linux/src/musegadget/pairing.py (Apache-2.0).
// Device side of Muse Gadget BLE pairing, protocol version 5, community mode
// (pairing_auth "none", policy "confirm_app").
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePair;

sealed class PairingException(string status) : Exception(status)
{
    public string Status { get; } = status;
}

enum PairingState { Idle, WaitClientFinished, Ready, Provisioning }

static partial class B64Url
{
    public const int MaxChars = 4096;
    public const int MaxCiphertextChars = 16384;

    [GeneratedRegex("^[A-Za-z0-9_-]+$")]
    private static partial Regex Re();

    public static string Encode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(JsonNode? node, int maxChars = MaxChars)
    {
        if (node is not JsonValue v || !v.TryGetValue(out string? text) || text is null
            || text.Length == 0 || text.Length > maxChars)
            throw new FormatException("invalid base64url length");
        if (text.Length % 4 == 1 || !Re().IsMatch(text))
            throw new FormatException("invalid base64url");
        string s = text.Replace('-', '+').Replace('_', '/');
        s += new string('=', (4 - s.Length % 4) % 4);
        return Convert.FromBase64String(s);
    }
}

sealed partial class PairingSession
{
    public const int Version = 5;
    public const string Model = "hatch_link";
    public const string Suite = "p256-hkdf-sha256-aes-gcm-v1";
    public const string PolicyButton = "confirm_press";
    public const string PolicyApp = "confirm_app";
    public const string AuthCommunity = "none";
    const string RecordLabel = "hatch-link ble setup v1";
    static readonly byte[] SessionIdLabel = Encoding.ASCII.GetBytes("hatch-link session id v1");

    const double ClientFinishedTimeoutS = 60, ConfirmedTimeoutS = 120, ProvisioningTimeoutS = 120;
    public const string ErrorInvalidHello = "error_pairing_invalid_hello";
    public const string ErrorDecrypt = "error_pairing_decrypt";
    const int P256PointBytes = 65, NonceBytes = 16, SessionIdBytes = 16, TagBytes = 16;
    const byte ToDevice = 0, FromDevice = 1;

    readonly string _nodeId, _deviceId, _mac, _firmwareVersion;
    readonly string? _sdkToken;
    readonly object _lock = new();
    readonly Stopwatch _clock = Stopwatch.StartNew();
    int _generation;
    PairingState _state;
    double _deadline;
    AesGcm? _rx, _tx;
    string _sessionIdB64 = "";
    ulong _rxCounter, _txCounter;

    public PairingSession(string nodeId, string deviceId, string mac, string firmwareVersion, string? sdkToken)
    {
        _nodeId = nodeId; _deviceId = deviceId; _mac = mac;
        _firmwareVersion = string.IsNullOrEmpty(firmwareVersion) ? "unknown" : firmwareVersion;
        _sdkToken = sdkToken;
        ResetLocked();
    }

    double Now => _clock.Elapsed.TotalSeconds;

    public JsonObject DeviceInfo() => new()
    {
        ["device_id"] = _deviceId,
        ["mac"] = _mac,
        ["model"] = Model,
        ["pairing_protocol"] = Version,
        ["pairing_auth"] = AuthCommunity,
        ["pairing_auth_epoch"] = 0,
        ["pairing_policy"] = PolicyApp,
    };

    public PairingState State { get { lock (_lock) { ExpireLocked(); return _state; } } }
    public bool Confirmed => State is PairingState.Ready or PairingState.Provisioning;

    public void Reset() { lock (_lock) ResetLocked(); }

    static string BuildTranscript(string deviceId, string nodeId, string mac, string firmwareVersion,
        string mobilePub, string devicePub, string mobileNonce, string deviceNonce) =>
        string.Join("\n",
            $"hatch-link-pairing-v{Version}",
            $"version={Version}",
            "initiator_role=mobile",
            "responder_role=link",
            $"device_id={deviceId}",
            $"node_id={nodeId}",
            $"mac={mac}",
            $"model={Model}",
            $"firmware_version={firmwareVersion}",
            $"selected_cipher_suite={Suite}",
            $"pairing_auth={AuthCommunity}",
            "pairing_auth_epoch=0",
            $"pairing_policy={PolicyApp}",
            "confirm_timeout_seconds=0",
            $"mobile_pub={mobilePub}",
            $"device_pub={devicePub}",
            $"mobile_nonce={mobileNonce}",
            $"device_nonce={deviceNonce}");

    /// <summary>Returns (mobileTxKey, mobileRxKey, sessionId).</summary>
    static (byte[], byte[], byte[]) DeriveSessionKeys(byte[] ecdh, byte[] mobileNonce, byte[] deviceNonce, byte[] transcriptHash)
    {
        byte[] salt = SHA256.HashData([.. mobileNonce, .. deviceNonce, .. transcriptHash]);
        byte[] sessionSecret = HKDF.DeriveKey(HashAlgorithmName.SHA256, ecdh, 32, salt, Encoding.ASCII.GetBytes(RecordLabel));
        byte[] mobileTx = HKDF.Expand(HashAlgorithmName.SHA256, sessionSecret, 32, Encoding.ASCII.GetBytes("mobile->device"));
        byte[] mobileRx = HKDF.Expand(HashAlgorithmName.SHA256, sessionSecret, 32, Encoding.ASCII.GetBytes("device->mobile"));
        byte[] sessionId = SHA256.HashData([.. SessionIdLabel, .. transcriptHash, .. ecdh])[..SessionIdBytes];
        return (mobileTx, mobileRx, sessionId);
    }

    static byte[] RecordNonce(byte direction, ulong counter)
    {
        var n = new byte[12];
        n[0] = direction;
        for (int i = 0; i < 8; i++) n[4 + i] = (byte)(counter >> (8 * (7 - i)));
        return n;
    }

    static byte[] RecordAad(string sessionIdB64, byte direction, ulong counter) =>
        Encoding.UTF8.GetBytes($"{RecordLabel}|{sessionIdB64}|{(direction == ToDevice ? "m2d" : "d2m")}|{counter}");

    /// <summary>Start a session from pairing_client_hello; returns pairing_ready.</summary>
    public JsonObject HandleHello(JsonObject message)
    {
        if (message["version"] is not JsonValue ver || ver.GetValueKind() != System.Text.Json.JsonValueKind.Number
            || ver.GetValue<double>() != Version
            || Str(message["pairing_auth"]) != AuthCommunity
            || Str(message["pairing_policy"]) != PolicyApp)
            throw new PairingException(ErrorInvalidHello);

        lock (_lock)
        {
            ResetLocked();
            byte[] mobilePub, mobileNonce;
            ECDiffieHellmanPublicKey peer;
            try
            {
                mobilePub = B64Url.Decode(message["mobile_pub"]);
                mobileNonce = B64Url.Decode(message["mobile_nonce"]);
                if (mobilePub.Length != P256PointBytes || mobilePub[0] != 0x04 || mobileNonce.Length != NonceBytes)
                    throw new FormatException("invalid hello key material");
                using var tmp = ECDiffieHellman.Create(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = mobilePub[1..33], Y = mobilePub[33..65] },
                });
                peer = tmp.PublicKey;
            }
            catch (Exception e) when (e is FormatException or CryptographicException)
            {
                ResetLocked();
                throw new PairingException(ErrorInvalidHello);
            }

            using var deviceKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            var q = deviceKey.ExportParameters(false).Q;
            byte[] devicePub = [0x04, .. Pad32(q.X!), .. Pad32(q.Y!)];
            byte[] deviceNonce = RandomNumberGenerator.GetBytes(NonceBytes);
            string transcript = BuildTranscript(_deviceId, _nodeId, _mac, _firmwareVersion,
                B64Url.Encode(mobilePub), B64Url.Encode(devicePub), B64Url.Encode(mobileNonce), B64Url.Encode(deviceNonce));
            byte[] transcriptHash = SHA256.HashData(Encoding.UTF8.GetBytes(transcript));
            byte[] ecdh = deviceKey.DeriveRawSecretAgreement(peer);
            var (rxKey, txKey, sessionId) = DeriveSessionKeys(ecdh, mobileNonce, deviceNonce, transcriptHash);

            _rx = new AesGcm(rxKey, TagBytes);
            _tx = new AesGcm(txKey, TagBytes);
            _sessionIdB64 = B64Url.Encode(sessionId);
            _rxCounter = 0; _txCounter = 0;
            _state = PairingState.WaitClientFinished;
            _deadline = Now + ClientFinishedTimeoutS;
            return new JsonObject
            {
                ["type"] = "pairing_ready",
                ["version"] = Version,
                ["device_id"] = _deviceId,
                ["node_id"] = _nodeId,
                ["mac"] = _mac,
                ["model"] = Model,
                ["firmware_version"] = _firmwareVersion,
                ["pairing_auth"] = AuthCommunity,
                ["pairing_auth_epoch"] = 0,
                ["pairing_policy"] = PolicyApp,
                ["device_pub"] = B64Url.Encode(devicePub),
                ["device_nonce"] = B64Url.Encode(deviceNonce),
                ["transcript_hash"] = B64Url.Encode(transcriptHash),
                ["session_id"] = _sessionIdB64,
            };
        }
    }

    static byte[] Pad32(byte[] b) => b.Length >= 32 ? b : [.. new byte[32 - b.Length], .. b];

    static string? Str(JsonNode? n) => n is JsonValue v && v.TryGetValue(out string? s) ? s : null;

    [GeneratedRegex("^[0-9]+$")]
    private static partial Regex Decimal();

    static ulong ParseCounter(JsonNode? n)
    {
        string? s = Str(n);
        if (s is null || !Decimal().IsMatch(s)) throw new FormatException("invalid counter");
        if (!ulong.TryParse(s, out ulong v)) throw new FormatException("counter overflow");
        return v;
    }

    /// <summary>Open one mobile-to-device pairing_encrypted record.</summary>
    public string Decrypt(JsonObject envelope)
    {
        lock (_lock)
        {
            if (ExpireLocked() || _state == PairingState.Idle)
            {
                ResetLocked();
                throw new PairingException(ErrorDecrypt);
            }
            string plaintext;
            try
            {
                if (Str(envelope["session_id"]) != _sessionIdB64) throw new FormatException("wrong session");
                ulong counter = ParseCounter(envelope["counter"]);
                if (counter != _rxCounter) throw new FormatException("unexpected counter");
                byte[] ciphertext = B64Url.Decode(envelope["ciphertext"], B64Url.MaxCiphertextChars);
                byte[] tag = B64Url.Decode(envelope["tag"]);
                if (tag.Length != TagBytes) throw new FormatException("invalid tag length");
                var plain = new byte[ciphertext.Length];
                _rx!.Decrypt(RecordNonce(ToDevice, counter), ciphertext, tag, plain, RecordAad(_sessionIdB64, ToDevice, counter));
                plaintext = new UTF8Encoding(false, true).GetString(plain);
            }
            catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException)
            {
                ResetLocked();
                throw new PairingException(ErrorDecrypt);
            }
            _rxCounter++;
            return plaintext;
        }
    }

    /// <summary>Confirm the session after the first decrypted record. Returns the generation, or 0.</summary>
    public int HandleClientFinished(JsonObject command)
    {
        lock (_lock)
        {
            bool ok = command.Count == 1 && Str(command["action"]) == "pairing_client_finished"
                && !ExpireLocked() && _state == PairingState.WaitClientFinished && _rxCounter == 1;
            if (!ok) { ResetLocked(); return 0; }
            _generation++;
            _state = PairingState.Ready;
            _deadline = Now + ConfirmedTimeoutS;
            return _generation;
        }
    }

    public int MarkProvisioning()
    {
        lock (_lock)
        {
            if (!ExpireLocked() && _state == PairingState.Ready)
            {
                _generation++;
                _state = PairingState.Provisioning;
                _deadline = Now + ProvisioningTimeoutS;
            }
            return _state == PairingState.Provisioning ? _generation : 0;
        }
    }

    public bool ExtendProvisioning(int generation)
    {
        lock (_lock)
        {
            bool valid = ProvisioningLocked(generation);
            if (valid) _deadline = Now + ProvisioningTimeoutS;
            return valid;
        }
    }

    public bool CommitProvisioning(int generation, Func<bool> commit)
    {
        lock (_lock) return ProvisioningLocked(generation) && commit();
    }

    public JsonObject? EncryptJson(string plaintext, int generation = 0)
    {
        lock (_lock)
        {
            if ((generation != 0 && generation != _generation) || ExpireLocked() || _state == PairingState.Idle)
                return null;
            ulong counter = _txCounter;
            byte[] plain = Encoding.UTF8.GetBytes(plaintext);
            var ct = new byte[plain.Length];
            var tag = new byte[TagBytes];
            _tx!.Encrypt(RecordNonce(FromDevice, counter), plain, ct, tag, RecordAad(_sessionIdB64, FromDevice, counter));
            _txCounter++;
            return new JsonObject
            {
                ["type"] = "pairing_encrypted",
                ["session_id"] = _sessionIdB64,
                ["counter"] = counter.ToString(),
                ["ciphertext"] = B64Url.Encode(ct),
                ["tag"] = B64Url.Encode(tag),
            };
        }
    }

    public JsonObject? EncryptStatus(string status, int generation = 0)
    {
        var message = new JsonObject { ["type"] = "status", ["status"] = status };
        if (!string.IsNullOrEmpty(_sdkToken) && status == "pairing_confirmed")
            message["sdk_token"] = _sdkToken;
        return EncryptJson(Json.Compact(message), generation);
    }

    bool ProvisioningLocked(int generation) =>
        generation != 0 && generation == _generation && !ExpireLocked() && _state == PairingState.Provisioning;

    void ResetLocked() { _generation++; ClearLocked(); }

    void ClearLocked()
    {
        _state = PairingState.Idle;
        _deadline = 0;
        _rx?.Dispose(); _tx?.Dispose();
        _rx = null; _tx = null;
        _sessionIdB64 = "";
        _rxCounter = 0; _txCounter = 0;
    }

    bool ExpireLocked()
    {
        if (_state == PairingState.Idle || Now <= _deadline) return false;
        ClearLocked();
        return true;
    }
}
