// Drives the C# device side over stdin/stdout so a reference phone (Python, using the SDK's own
// pairing.py) can talk to it. Lines in: base64 of one message the phone writes (framed here at a small
// MTU). Lines out: "MSG <base64>" for each message the device notifies, reassembled from its packets.
using System.Text;
using MusePair;

static class Program { public const string Version = "0.1.0"; }

sealed class FakeTransport : ITransport
{
    readonly ChunkAssembler _asm = new();
    public int Mtu() => 23;
    public void Disconnect(double delayS) => Console.WriteLine("DISCONNECT");
    public void SendPackets(List<byte[]> packets)
    {
        foreach (var p in packets)
        {
            var m = _asm.Feed(p);
            if (m is not null) Console.WriteLine("MSG " + Convert.ToBase64String(m));
        }
    }
}

sealed class FakeNetwork : INetwork
{
    public bool IsOnline() => true;
    public bool CachedOnline() => true;
}

static class Main_
{
    static void Main(string[] args)
    {
        if (args.Contains("--hci")) { MainHci(); return; }
        if (args.Contains("--link")) { MainLink().GetAwaiter().GetResult(); return; }
        Console.Out.Flush();
        var ident = Identity.LoadOrCreate();
        var token = "mgst_" + new string('a', 42) + "A";
        var pairing = new PairingSession(ident.SetupNodeId, ident.DeviceId, ident.Mac, "0.1.0", token);
        var transport = new FakeTransport();
        var done = new ManualResetEventSlim();
        Credentials? got = null;
        var controller = new SetupController(pairing, ident, "0.1.0", transport, new FakeNetwork(),
            (cred, commit) => { got = cred; if (!commit(() => true)) throw new ProvisionFailed("error_storage"); },
            () => done.Set());
        controller.Start();
        string? line;
        while ((line = Console.ReadLine()) is not null)
        {
            if (line == "WAIT") { done.Wait(5000); Console.WriteLine(done.IsSet ? $"DONE {got?.AccessToken} {got?.PreferredVmId}" : "NOTDONE"); continue; }
            var msg = Convert.FromBase64String(line);
            foreach (var p in Framing.EncodeChunks(msg, 23)) controller.OnWrite(p);
            Thread.Sleep(300); // let the worker answer
            Console.WriteLine("END");
        }
    }

    static void MainHci()
    {
        var ident = Identity.LoadOrCreate();
        var token = "mgst_" + new string('a', 42) + "A";
        var pairing = new PairingSession(ident.SetupNodeId, ident.DeviceId, ident.Mac, "0.1.0", token);
        var hci = new FakeHci();
        var asm = new ChunkAssembler();
        var done = new ManualResetEventSlim();
        Credentials? got = null;
        SetupController? controller = null;
        var server = new HciGattServer(hci, ident.BleName, p => controller!.OnWrite(p), () => controller!.OnDisconnect());
        ushort txHandle = 0;
        hci.OnNotification = pdu =>
        {
            FakeHci.Check(BitConverter.ToUInt16(pdu, 1) == txHandle, "notification is on TX");
            var m = asm.Feed(pdu[3..]);
            if (m is not null) Console.WriteLine("MSG " + Convert.ToBase64String(m));
        };
        hci.OnDisconnectCommand = () => Console.WriteLine("DISCONNECT");
        controller = new SetupController(pairing, ident, "0.1.0", server, new FakeNetwork(),
            (cred, commit) => { got = cred; if (!commit(() => true)) throw new ProvisionFailed("error_storage"); },
            () => done.Set());
        server.OpenAsync().GetAwaiter().GetResult();
        controller.Start();
        server.StartAdvertising();

        byte[] adv, scan;
        lock (hci.Commands) { adv = hci.Commands[0x2008]; scan = hci.Commands[0x2009]; }
        var advData = adv[1..(1 + adv[0])];
        var scanData = scan[1..(1 + scan[0])];
        FakeHci.Check(adv.Length == 32 && scan.Length == 32, "advertising data commands are 32 bytes");
        FakeHci.Check(advData.Length <= 31 && Convert.ToHexString(advData).Contains("0C245FCF4E31468BCF46EA381C3DDD7F"), "advertisement carries the setup UUID");
        FakeHci.Check(Encoding.UTF8.GetString(scanData).Contains(ident.BleName) && scanData[1] == 0x09, $"scan response names {ident.BleName}");

        var (rx, tx, _, mtu) = hci.Discover(ident.BleName);
        txHandle = tx;
        FakeHci.Check(server.Mtu() == mtu, $"server uses MTU {mtu}");

        string? line;
        while ((line = Console.ReadLine()) is not null)
        {
            if (line == "WAIT") { done.Wait(5000); Console.WriteLine(done.IsSet ? $"DONE {got?.AccessToken} {got?.PreferredVmId}" : "NOTDONE"); continue; }
            var msg = Convert.FromBase64String(line);
            foreach (var p in Framing.EncodeChunks(msg, mtu)) hci.PhoneSend([0x52, (byte)rx, (byte)(rx >> 8), .. p]);
            Thread.Sleep(800);
            Console.WriteLine("END");
        }
    }

    /// <summary>The device side of a link session over stdin/stdout: "B base64" lines are WebSocket messages.</summary>
    static async Task MainLink()
    {
        // RFC 7748 section 5.2, first X25519 vector
        var k = Convert.FromHexString("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        var u = Convert.FromHexString("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        if (Convert.ToHexString(X25519.ScalarMult(k, u)).ToLowerInvariant() != "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        { Console.WriteLine("END x25519 vector failed"); return; }
        Console.WriteLine("X25519OK");

        Task Send(byte[] b) { lock (Console.Out) Console.WriteLine("B " + Convert.ToBase64String(b)); return Task.CompletedTask; }
        async Task<byte[]?> Recv()
        {
            var line = await Task.Run(Console.ReadLine);
            return line is null || !line.StartsWith("B ") ? null : Convert.FromBase64String(line[2..]);
        }
        var session = new LinkSession(Send, Recv, new DeviceDescription("gadget-abc123", "test-pc", "0.1.0"));
        await session.HandshakeAsync();
        await session.RegisterAsync();
        var end = await session.ReadLoopAsync(() => { lock (Console.Out) Console.WriteLine("REGISTERED"); });
        Console.WriteLine("END " + end);
    }
}
