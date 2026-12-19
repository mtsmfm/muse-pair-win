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

        hci.Connect();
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
}
