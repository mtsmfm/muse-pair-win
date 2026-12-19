// A gadget's link to its Muse VM, ported from the Muse Gadget SDK (linux/src/musegadget: noise/noise_xx.py,
// noise/framing.py, noise/envelope.py, noise/transport.py, link_client.py): a Noise_XX_25519_AESGCM_SHA256
// handshake over a WebSocket, protobuf envelopes, and the device control stream carrying link.register.
using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace MusePair;

sealed class LinkProtocolError(string message) : Exception(message);

/// <summary>X25519 (RFC 7748), which .NET doesn't offer on every platform.</summary>
static class X25519
{
    static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    const int A24 = 121665;

    static BigInteger Mod(BigInteger a) { var r = a % P; return r.Sign < 0 ? r + P : r; }

    public static byte[] ScalarMult(byte[] scalar, byte[] point)
    {
        var k = (byte[])scalar.Clone();
        k[0] &= 248; k[31] &= 127; k[31] |= 64;
        var u = (byte[])point.Clone();
        u[31] &= 127;
        BigInteger x1 = new(u, isUnsigned: true, isBigEndian: false), x2 = 1, z2 = 0, x3 = x1, z3 = 1;
        BigInteger kk = new(k, isUnsigned: true, isBigEndian: false);
        int swap = 0;
        for (int t = 254; t >= 0; t--)
        {
            int kt = (int)((kk >> t) & 1);
            swap ^= kt;
            if (swap == 1) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
            swap = kt;
            var a = Mod(x2 + z2); var aa = Mod(a * a);
            var b = Mod(x2 - z2); var bb = Mod(b * b);
            var e = Mod(aa - bb);
            var c = Mod(x3 + z3); var d = Mod(x3 - z3);
            var da = Mod(d * a); var cb = Mod(c * b);
            x3 = Mod((da + cb) * (da + cb));
            z3 = Mod(x1 * Mod((da - cb) * (da - cb)));
            x2 = Mod(aa * bb);
            z2 = Mod(e * Mod(aa + A24 * e));
        }
        if (swap == 1) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
        var r = Mod(x2 * BigInteger.ModPow(z2, P - 2, P));
        var outBytes = new byte[32];
        r.TryWriteBytes(outBytes, out _, isUnsigned: true, isBigEndian: false);
        return outBytes;
    }

    static readonly byte[] Base = [9, .. new byte[31]];
    public static (byte[] priv, byte[] pub) KeyPair() { var p = RandomNumberGenerator.GetBytes(32); return (p, ScalarMult(p, Base)); }

    public static byte[] Dh(byte[] priv, byte[] pub)
    {
        if (pub.Length != 32) throw new LinkProtocolError("x25519: invalid public key length");
        var shared = ScalarMult(priv, pub);
        if (shared.All(b => b == 0)) throw new LinkProtocolError("x25519: DH produced all-zeros output"); // low-order key
        return shared;
    }
}

sealed class NoiseCipher
{
    readonly AesGcm? _aes;
    ulong _nonce;
    public NoiseCipher(byte[]? key) { if (key is not null) _aes = new AesGcm(key, 16); }

    byte[] Iv() { var iv = new byte[12]; BinaryPrimitives.WriteUInt64BigEndian(iv.AsSpan(4), _nonce++); return iv; }

    public byte[] Encrypt(byte[] ad, byte[] plain)
    {
        if (_aes is null) return plain;
        var outBuf = new byte[plain.Length + 16];
        _aes.Encrypt(Iv(), plain, outBuf.AsSpan(0, plain.Length), outBuf.AsSpan(plain.Length), ad);
        return outBuf;
    }

    public byte[] Decrypt(byte[] ad, byte[] cipher)
    {
        if (_aes is null) return cipher;
        if (cipher.Length < 16) throw new LinkProtocolError("noise: ciphertext too short");
        var plain = new byte[cipher.Length - 16];
        try { _aes.Decrypt(Iv(), cipher.AsSpan(0, plain.Length), cipher.AsSpan(plain.Length), plain, ad); }
        catch (AuthenticationTagMismatchException) { throw new LinkProtocolError("noise: decrypt failed"); }
        return plain;
    }
}

/// <summary>The initiator of Noise_XX_25519_AESGCM_SHA256, as noise_xx.py's NoiseXXInitiator.</summary>
sealed class NoiseXX
{
    byte[] _h = new byte[32], _ck;
    NoiseCipher _c = new(null);
    (byte[] priv, byte[] pub) _e;
    byte[]? _re;

    public NoiseXX()
    {
        Encoding.ASCII.GetBytes("Noise_XX_25519_AESGCM_SHA256").CopyTo(_h, 0);
        _ck = _h;
        MixHash([]);
    }

    void MixHash(byte[] data) => _h = SHA256.HashData([.. _h, .. data]);

    static (byte[], byte[]) Hkdf(byte[] ck, byte[] ikm)
    {
        var temp = HMACSHA256.HashData(ck, ikm);
        var o1 = HMACSHA256.HashData(temp, new byte[] { 1 });
        var o2 = HMACSHA256.HashData(temp, (byte[])[.. o1, 2]);
        return (o1, o2);
    }

    void MixKey(byte[] ikm) { var (ck, k) = Hkdf(_ck, ikm); _ck = ck; _c = new NoiseCipher(k); }
    byte[] EncryptAndHash(byte[] p) { var c = _c.Encrypt(_h, p); MixHash(c); return c; }
    byte[] DecryptAndHash(byte[] c) { var p = _c.Decrypt(_h, c); MixHash(c); return p; }

    public byte[] WriteMessage1()
    {
        _e = X25519.KeyPair();
        MixHash(_e.pub);
        EncryptAndHash([]);
        return _e.pub;
    }

    public byte[] ReadMessage2(byte[] msg)
    {
        if (msg.Length < 32 + 48 + 16) throw new LinkProtocolError($"noise: message 2 too short ({msg.Length})");
        _re = msg[..32];
        MixHash(_re);
        MixKey(X25519.Dh(_e.priv, _re));
        var rs = DecryptAndHash(msg[32..80]);
        MixKey(X25519.Dh(_e.priv, rs));
        return DecryptAndHash(msg[80..]);
    }

    /// <summary>Message 3 with a fresh static key: the bearer already authenticated us at the upgrade.</summary>
    public byte[] WriteMessage3()
    {
        var s = X25519.KeyPair();
        var encS = EncryptAndHash(s.pub);
        MixKey(X25519.Dh(s.priv, _re!));
        return [.. encS, .. EncryptAndHash([])];
    }

    public (NoiseCipher send, NoiseCipher recv) Split()
    {
        var (k1, k2) = Hkdf(_ck, []);
        return (new NoiseCipher(k1), new NoiseCipher(k2));
    }
}

/// <summary>The few protobuf messages of envelope.py and framing.py.</summary>
static class Proto
{
    static void Varint(List<byte> o, ulong v) { while (v >= 0x80) { o.Add((byte)(v | 0x80)); v >>= 7; } o.Add((byte)v); }
    static void Key(List<byte> o, int field, int wire) => Varint(o, (ulong)(field << 3 | wire));
    public static void VarintField(List<byte> o, int f, long v) { Key(o, f, 0); Varint(o, unchecked((ulong)v)); }
    public static void BytesField(List<byte> o, int f, byte[] v) { Key(o, f, 2); Varint(o, (ulong)v.Length); o.AddRange(v); }
    public static void StringField(List<byte> o, int f, string v) => BytesField(o, f, Encoding.UTF8.GetBytes(v));

    /// <summary>The fields of one message: number → list of (wire type, varint or bytes).</summary>
    public static Dictionary<int, List<(ulong v, byte[]? b)>> Parse(byte[] data)
    {
        var fields = new Dictionary<int, List<(ulong, byte[]?)>>();
        int i = 0;
        ulong Read()
        {
            ulong v = 0; int shift = 0;
            while (true)
            {
                if (i >= data.Length || shift > 63) throw new LinkProtocolError("proto: bad varint");
                byte b = data[i++];
                v |= (ulong)(b & 0x7F) << shift;
                if ((b & 0x80) == 0) return v;
                shift += 7;
            }
        }
        while (i < data.Length)
        {
            ulong key = Read();
            int f = (int)(key >> 3), wire = (int)(key & 7);
            (ulong, byte[]?) val = wire switch
            {
                0 => (Read(), null),
                2 => ((ulong)0, Take((int)Read())),
                1 => ((ulong)0, Take(8)),
                5 => ((ulong)0, Take(4)),
                _ => throw new LinkProtocolError($"proto: unsupported wire type {wire}"),
            };
            if (!fields.TryGetValue(f, out var list)) fields[f] = list = new();
            list.Add(val);
        }
        return fields;

        byte[] Take(int n)
        {
            if (n < 0 || i + n > data.Length) throw new LinkProtocolError("proto: truncated field");
            var r = data[i..(i + n)]; i += n; return r;
        }
    }

    public static ulong U(Dictionary<int, List<(ulong v, byte[]? b)>> m, int f, ulong dflt = 0) => m.TryGetValue(f, out var l) ? l[^1].v : dflt;
    public static byte[]? B(Dictionary<int, List<(ulong v, byte[]? b)>> m, int f) => m.TryGetValue(f, out var l) ? l[^1].b : null;
}

/// <summary>A frame from the VM, as transport.py's DecryptedFrame.</summary>
sealed record LinkFrame(string Kind, long StreamId, int Status, byte[] Body, bool EndBody, string Reason);

/// <summary>The encrypted transport (transport.py's NoiseTransport): service envelopes in Noise frames.</summary>
sealed class NoiseTransport(NoiseCipher send, NoiseCipher recv)
{
    public const int ServiceGadget = 6;
    const int MaxChunk = 65489;
    long _nextStream = 1;
    readonly Dictionary<long, (int total, Dictionary<int, byte[]> parts)> _pending = new();

    public (long stream, List<byte[]> frames) StartStreamRequest(string verb, string path, int service)
    {
        long id = _nextStream++;
        var req = new List<byte>();
        Proto.StringField(req, 1, verb);
        Proto.StringField(req, 2, path);
        var frame = new List<byte>();
        Proto.VarintField(frame, 1, id);
        Proto.BytesField(frame, 2, req.ToArray());
        return (id, Encrypt(service, frame.ToArray()));
    }

    public List<byte[]> BodyChunk(long stream, byte[] data, int service, bool end = false)
    {
        var chunk = new List<byte>();
        if (data.Length > 0) Proto.BytesField(chunk, 1, data);
        if (end) Proto.VarintField(chunk, 2, 1);
        var frame = new List<byte>();
        Proto.VarintField(frame, 1, stream);
        Proto.BytesField(frame, 4, chunk.ToArray());
        return Encrypt(service, frame.ToArray());
    }

    List<byte[]> Encrypt(int service, byte[] frame)
    {
        var request = new List<byte>();
        if (service != 0) Proto.VarintField(request, 1, service);
        Proto.BytesField(request, 2, frame);
        var payload = request.ToArray();
        long chunkId = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(8));
        int total = Math.Max(1, (payload.Length + MaxChunk - 1) / MaxChunk);
        var outFrames = new List<byte[]>();
        for (int i = 0; i < total; i++)
        {
            var part = payload.AsSpan(i * MaxChunk, Math.Min(MaxChunk, payload.Length - i * MaxChunk)).ToArray();
            var nf = new List<byte>();
            if (chunkId != 0) Proto.VarintField(nf, 1, chunkId);
            if (i != 0) Proto.VarintField(nf, 2, i);
            Proto.VarintField(nf, 3, total);
            if (part.Length > 0) Proto.BytesField(nf, 4, part);
            outFrames.Add(send.Encrypt([], nf.ToArray()));
        }
        return outFrames;
    }

    /// <summary>One frame from the VM, or null while a chunked one is still incomplete.</summary>
    public LinkFrame? Decrypt(byte[] ciphertext)
    {
        var nf = Proto.Parse(recv.Decrypt([], ciphertext));
        long chunkId = unchecked((long)Proto.U(nf, 1));
        int index = (int)Proto.U(nf, 2), total = (int)Proto.U(nf, 3, 1);
        var part = Proto.B(nf, 4) ?? [];
        if (total < 1 || total > 256 || index < 0 || index >= total) throw new LinkProtocolError("noise: bad chunk numbering");
        byte[] whole;
        if (total == 1) whole = part;
        else
        {
            if (!_pending.TryGetValue(chunkId, out var a)) _pending[chunkId] = a = (total, new());
            a.parts[index] = part;
            if (a.parts.Count < a.total) return null;
            _pending.Remove(chunkId);
            whole = Enumerable.Range(0, a.total).SelectMany(k => a.parts[k]).ToArray();
        }
        var resp = Proto.B(Proto.Parse(whole), 1) ?? throw new LinkProtocolError("empty ServiceResponse payload");
        var f = Proto.Parse(resp);
        long stream = unchecked((long)Proto.U(f, 1));
        if (Proto.B(f, 3) is byte[] r)
        {
            var m = Proto.Parse(r);
            return new LinkFrame("response", stream, (int)Proto.U(m, 1), Proto.B(m, 3) ?? [], Proto.U(m, 4) != 0, "");
        }
        if (Proto.B(f, 4) is byte[] c)
        {
            var m = Proto.Parse(c);
            return new LinkFrame("body_chunk", stream, 0, Proto.B(m, 1) ?? [], Proto.U(m, 2) != 0, "");
        }
        if (Proto.B(f, 5) is byte[] x)
        {
            var m = Proto.Parse(x);
            return new LinkFrame("reset", stream, (int)Proto.U(m, 1), [], true, Encoding.UTF8.GetString(Proto.B(m, 2) ?? []));
        }
        if (Proto.B(f, 2) is not null) throw new LinkProtocolError("noise: unexpected request frame from the VM");
        return null;
    }
}

/// <summary>Length-prefixed (u32 little-endian) JSON messages on the control stream (link_client.py).</summary>
sealed class MessageDecoder
{
    readonly List<byte> _buf = new();

    public static byte[] Encode(JsonNode message)
    {
        var data = Encoding.UTF8.GetBytes(message.ToJsonString());
        var outBuf = new byte[4 + data.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(outBuf, (uint)data.Length);
        data.CopyTo(outBuf, 4);
        return outBuf;
    }

    public List<JsonObject> Feed(byte[] data)
    {
        _buf.AddRange(data);
        var messages = new List<JsonObject>();
        while (_buf.Count >= 4)
        {
            uint len = BinaryPrimitives.ReadUInt32LittleEndian(_buf.GetRange(0, 4).ToArray());
            if (len > 4 * 1024 * 1024) throw new LinkProtocolError($"inbound message too large: {len}");
            if (_buf.Count < 4 + len) break;
            var raw = _buf.GetRange(4, (int)len).ToArray();
            _buf.RemoveRange(0, 4 + (int)len);
            try { if (JsonNode.Parse(raw) is JsonObject o) messages.Add(o); }
            catch (System.Text.Json.JsonException) { Log.Info($"dropping malformed control message ({len} bytes)"); }
        }
        return messages;
    }
}

/// <summary>What the device tells the VM about itself in link.register (link_client.py's DeviceDescription).</summary>
sealed record DeviceDescription(string NodeId, string DisplayName, string Version)
{
    public const string ModelId = "muse-pair-win";
    public const string ModelName = "Windows PC";
    public const string PingCommand = "device.ping";

    public JsonObject RegisterMessage(string requestId) => new()
    {
        ["type"] = "req",
        ["id"] = requestId,
        ["method"] = "link.register",
        ["params"] = new JsonObject
        {
            ["node_id"] = NodeId,
            ["display_name"] = DisplayName,
            ["platform"] = "linux",                 // the SDK's value; this speaks its Linux client's protocol
            ["version"] = Version,
            ["device_family"] = "gadget",
            ["model_id"] = ModelId,
            ["metadata"] = new JsonObject { ["model_name"] = ModelName },
            ["is_wakeup_supported"] = false,
            ["commands_v2"] = new JsonObject
            {
                [PingCommand] = new JsonObject
                {
                    ["description"] = "Check that this device is connected. Returns the device's local time.",
                    ["required"] = new JsonObject(),
                    ["optional"] = new JsonObject(),
                },
            },
        },
    };
}

/// <summary>One session on a byte-message channel (a WebSocket): handshake, control stream, registration.</summary>
sealed class LinkSession(Func<byte[], Task> send, Func<Task<byte[]?>> recv, DeviceDescription device)
{
    public const string ControlPath = "/api/gadget/control";
    NoiseTransport? _t;
    long _stream;
    string _registerId = "";
    readonly MessageDecoder _decoder = new();
    readonly SemaphoreSlim _sendLock = new(1, 1);

    public bool Registered { get; private set; }

    public async Task HandshakeAsync()
    {
        var noise = new NoiseXX();
        await send(noise.WriteMessage1());
        var msg2 = await recv() ?? throw new LinkProtocolError("connection closed during the handshake");
        noise.ReadMessage2(msg2);
        await send(noise.WriteMessage3());
        var (s, r) = noise.Split();
        _t = new NoiseTransport(s, r);
        Log.Info("Noise session established");
    }

    async Task SendFrames(List<byte[]> frames)
    {
        await _sendLock.WaitAsync();   // frames must go in nonce order
        try { foreach (var f in frames) await send(f); }
        finally { _sendLock.Release(); }
    }

    public async Task SendAsync(JsonNode message) =>
        await SendFrames(_t!.BodyChunk(_stream, MessageDecoder.Encode(message), NoiseTransport.ServiceGadget));

    public async Task RegisterAsync()
    {
        var (stream, frames) = _t!.StartStreamRequest("POST", ControlPath, NoiseTransport.ServiceGadget);
        _stream = stream;
        await SendFrames(frames);
        _registerId = Guid.NewGuid().ToString();
        await SendAsync(device.RegisterMessage(_registerId));
        Log.Info($"sent link.register as {device.NodeId}");
    }

    /// <summary>Reads until the connection or the control stream ends; returns why.</summary>
    public async Task<string> ReadLoopAsync(Action onRegistered)
    {
        while (true)
        {
            var raw = await recv();
            if (raw is null) return "closed";
            var frame = _t!.Decrypt(raw);
            if (frame is null || frame.StreamId != _stream) continue;
            if (frame.Kind == "reset") return $"control stream reset: {frame.Reason}";
            if (frame.Kind == "response" && frame.Status is < 200 or >= 300) return $"{ControlPath} refused: HTTP {frame.Status}";
            foreach (var m in _decoder.Feed(frame.Body))
            {
                if (await HandleAsync(m, onRegistered) is string end) return end;
            }
            if (frame.EndBody) return "control stream ended by the VM";
        }
    }

    async Task<string?> HandleAsync(JsonObject m, Action onRegistered)
    {
        string? Str(string k) => m[k] is JsonValue v && v.TryGetValue(out string? s) ? s : null;
        if (Str("id") == _registerId && m["method"] is null)
        {
            bool refused = m["error"] is not null || (m["ok"] is JsonValue ok && ok.TryGetValue(out bool b) && !b);
            if (refused) return $"link.register refused: {m["error"]?.ToJsonString() ?? "ok false"}";
            Registered = true;
            Log.Info("registered with the Muse");
            onRegistered();
            return null;
        }
        if (Str("event") is "link.unpaired" or "node.unpaired") return "the Muse removed this device";
        if (Str("method") == "link.invoke" && Str("id") is string id)
        {
            string command = Str("command") ?? "";
            Log.Info($"the Muse invoked {command}");
            JsonObject result = command == DeviceDescription.PingCommand
                ? new() { ["method"] = "link.result", ["id"] = id, ["ok"] = true,
                          ["payload"] = new JsonObject { ["time"] = DateTimeOffset.Now.ToString("o") } }
                : new() { ["method"] = "link.result", ["id"] = id, ["ok"] = false, ["error"] = "unknown command" };
            await SendAsync(result);
            return null;
        }
        Log.Debug($"control message: {m.ToJsonString()[..Math.Min(200, m.ToJsonString().Length)]}");
        return null;
    }
}
