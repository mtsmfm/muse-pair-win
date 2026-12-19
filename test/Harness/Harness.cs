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
    static void Main()
    {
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
}
