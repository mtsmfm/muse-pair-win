"""Fake Muse VM for the link test: answers the C# device's Noise session with the Muse Gadget SDK's own
noise package (responder, envelopes, framing), and checks link.register, an invoke and the unpair event."""
import base64, json, os, struct, subprocess, sys
sys.path.insert(0, os.path.dirname(__file__))
from sdk_noise.noise_xx import NoiseXXResponder
from sdk_noise.framing import NoiseFrameDecoder, encode_noise_frames
from sdk_noise.envelope import (ApplicationResponse, BodyChunk, ServiceFrame, ServiceType,
                                decode_service_frame, decode_service_request)
from sdk_noise.transport import encode_response_envelope

proc = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        proc.kill(); sys.exit(1)

def line():
    while True:
        l = proc.stdout.readline()
        if not l: return None
        l = l.strip()
        if l.startswith("B ") or l in ("REGISTERED", "X25519OK") or l.startswith("END"):
            return l

def recv_bin():
    l = line(); check(l is not None and l.startswith("B "), f"device sent a frame ({l})")
    return base64.b64decode(l[2:])

def send_bin(b):
    proc.stdin.write("B " + base64.b64encode(b).decode() + "\n"); proc.stdin.flush()

check(line() == "X25519OK", "X25519 matches RFC 7748")
r = NoiseXXResponder(); r.initialize()
send_bin(r.read_message1_and_write_message2(recv_bin()))
r.read_message3(recv_bin())
tx, rx = r.split()
check(True, "Noise XX handshake with the SDK's responder")
dec = NoiseFrameDecoder()

def recv_frame():
    while True:
        whole = dec.decode(rx.decrypt_with_ad(b"", recv_bin()))
        if whole is not None:
            req = decode_service_request(whole)
            return req.service, decode_service_frame(req.payload)

def send_frame(frame):
    for f in encode_noise_frames(encode_response_envelope(frame)):
        send_bin(tx.encrypt_with_ad(b"", f))

def msg(obj):
    d = json.dumps(obj).encode(); return struct.pack("<I", len(d)) + d

service, f = recv_frame()
check(service == ServiceType.SERVICE_GADGET and f.kind == "request" and f.value.verb == "POST"
      and f.value.path == "/api/gadget/control" and not f.value.end_body, "control stream opened on the gadget service")
stream = f.stream_id
service, f = recv_frame()
check(f.kind == "body_chunk" and f.stream_id == stream, "register comes on the control stream")
n = struct.unpack("<I", f.value.data[:4])[0]
reg = json.loads(f.value.data[4:4 + n])
p = reg["params"]
check(reg["method"] == "link.register" and reg["type"] == "req" and p["node_id"] == "gadget-abc123"
      and p["device_family"] == "gadget" and "device.ping" in p["commands_v2"], "link.register carries the device")

# the ack in the HTTP response, split over two messages' worth of bytes to test reassembly
ack = msg({"type": "res", "id": reg["id"], "ok": True})
send_frame(ServiceFrame.response(stream, ApplicationResponse(status=200, body=ack[:3])))
send_frame(ServiceFrame.body_chunk(stream, BodyChunk(data=ack[3:])))
check(line() == "REGISTERED", "device saw the registration ack")

# a message bigger than one Noise frame (chunked), then an invoke
send_frame(ServiceFrame.body_chunk(stream, BodyChunk(data=msg({"event": "noise", "pad": "x" * 100000}))))
send_frame(ServiceFrame.body_chunk(stream, BodyChunk(data=msg({"type": "req", "id": "inv-1", "method": "link.invoke",
                                                               "command": "device.ping", "params": {}}))))
service, f = recv_frame()
n = struct.unpack("<I", f.value.data[:4])[0]
res = json.loads(f.value.data[4:4 + n])
check(res["method"] == "link.result" and res["id"] == "inv-1" and res["ok"] and "time" in res["payload"], "invoke answered")
send_frame(ServiceFrame.body_chunk(stream, BodyChunk(data=msg({"type": "req", "id": "inv-2", "method": "link.invoke",
                                                               "command": "system.run", "params": {}}))))
service, f = recv_frame()
res = json.loads(f.value.data[4:])
check(res["id"] == "inv-2" and res["ok"] is False, "unknown command refused")

send_frame(ServiceFrame.body_chunk(stream, BodyChunk(data=msg({"event": "link.unpaired"}))))
l = line()
check(l == "END the Muse removed this device", f"unpair ends the session ({l})")
print("all passed")
