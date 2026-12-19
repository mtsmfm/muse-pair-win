// Port of meta/muse-gadget-sdk linux/src/musegadget/ble_framing.py (Apache-2.0).
namespace MusePair;

static class Framing
{
    public const byte ChunkMagic = 0xFE;
    public const int HeaderBytes = 3;
    public const int MaxPacketBytes = 160;
    public const int MaxChunks = 255;
    public const int MaxMessageBytes = 8192;
    public const int DefaultAttMtu = 23;

    /// <summary>Split data into framed packets that fit one notification at mtu.</summary>
    public static List<byte[]> EncodeChunks(byte[] data, int mtu)
    {
        int notifyMax = Math.Min(mtu > 3 ? mtu - 3 : 20, MaxPacketBytes);
        int usable = notifyMax - HeaderBytes;
        var fragments = new List<byte[]>();
        for (int i = 0; i < data.Length; i += usable)
            fragments.Add(data[i..Math.Min(i + usable, data.Length)]);
        if (fragments.Count == 0) fragments.Add([]);
        if (fragments.Count > MaxChunks)
            throw new InvalidOperationException($"message needs {fragments.Count} chunks (max {MaxChunks})");
        var packets = new List<byte[]>(fragments.Count);
        for (int i = 0; i < fragments.Count; i++)
        {
            var p = new byte[HeaderBytes + fragments[i].Length];
            p[0] = ChunkMagic; p[1] = (byte)i; p[2] = (byte)fragments.Count;
            fragments[i].CopyTo(p, HeaderBytes);
            packets.Add(p);
        }
        return packets;
    }
}

/// <summary>Reassemble chunked writes, strictly in order.</summary>
sealed class ChunkAssembler
{
    readonly List<byte> _buf = new();
    int _total, _next;

    public void Reset() { _buf.Clear(); _total = 0; _next = 0; }

    public byte[]? Feed(byte[] packet)
    {
        if (packet.Length < Framing.HeaderBytes || packet[0] != Framing.ChunkMagic)
            return packet;
        int index = packet[1], total = packet[2];
        if (total == 0) { Reset(); return null; }
        if (index == 0 || total != _total) { Reset(); _total = total; }
        if (index != _next || index >= _total) { Reset(); return null; }
        int fragLen = packet.Length - Framing.HeaderBytes;
        if (_buf.Count + fragLen > Framing.MaxMessageBytes) { Reset(); return null; }
        _buf.AddRange(packet.AsSpan(Framing.HeaderBytes).ToArray());
        _next = index + 1;
        if (_next < _total) return null;
        var message = _buf.ToArray();
        Reset();
        return message;
    }
}
