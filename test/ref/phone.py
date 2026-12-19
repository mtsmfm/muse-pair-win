"""Reference phone: drives the C# device harness through a full community pairing, using the
Muse Gadget SDK's own pairing.py (transcript, key schedule, record format) for the phone side."""
import base64, hashlib, json, os, subprocess, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sys.path.insert(0, os.path.dirname(__file__))
import sdk_pairing as P

harness = sys.argv[1]
proc = subprocess.Popen([harness], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

def send(obj):
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    proc.stdin.write(base64.b64encode(raw).decode() + "\n"); proc.stdin.flush()
    out = []
    while (line := proc.stdout.readline().strip()) != "END":
        if line.startswith("MSG "):
            out.append(base64.b64decode(line[4:]))
        elif line == "DISCONNECT":
            out.append(line)
    return out

def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond: sys.exit(1)

# 1. plaintext device info
info = json.loads(send({"action": "get_device_info"})[0])
check(info["type"] == "device_info" and info["pairing_protocol"] == 5 and info["pairing_policy"] == "confirm_app", "get_device_info")
check(info["device_id"] == "hatch-link:" + info["mac"] and info["node_id"].startswith("gadget-"), "device identity fields")

# 2. sensitive action before pairing is refused in plaintext
check(send({"action": "provision_v2"}) == [b"error_encryption_required"], "plaintext provision refused")

# 3. hello
key = ec.generate_private_key(ec.SECP256R1())
mobile_pub = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
mobile_nonce = os.urandom(16)
ready = json.loads(send({"action": "pairing_client_hello", "version": 5, "pairing_auth": "none",
    "pairing_policy": "confirm_app", "mobile_pub": P.b64url_encode(mobile_pub),
    "mobile_nonce": P.b64url_encode(mobile_nonce)})[0])
check(ready["type"] == "pairing_ready", "pairing_ready")
device_pub = P.b64url_decode(ready["device_pub"]); device_nonce = P.b64url_decode(ready["device_nonce"])
transcript = P.build_transcript(community=True, auth_epoch=0, policy="confirm_app", device_id=ready["device_id"],
    node_id=ready["node_id"], mac=ready["mac"], firmware_version=ready["firmware_version"],
    mobile_pub=P.b64url_encode(mobile_pub), device_pub=ready["device_pub"],
    mobile_nonce=P.b64url_encode(mobile_nonce), device_nonce=ready["device_nonce"])
th = hashlib.sha256(transcript.encode()).digest()
check(P.b64url_encode(th) == ready["transcript_hash"], "transcript hash matches the SDK's")
peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), device_pub)
secret = key.exchange(ec.ECDH(), peer)
mobile_tx, mobile_rx, session_id = P.derive_session_keys(secret, mobile_nonce, device_nonce, th)
check(P.b64url_encode(session_id) == ready["session_id"], "session id matches the SDK's")
sid = ready["session_id"]; tx = AESGCM(mobile_tx); rx = AESGCM(mobile_rx); txc = 0; rxc = 0

def seal(obj):
    global txc
    ct = tx.encrypt(P.record_nonce(0, txc), json.dumps(obj).encode(), P.record_aad(sid, 0, txc))
    env = {"action": "pairing_encrypted", "session_id": sid, "counter": str(txc),
           "ciphertext": P.b64url_encode(ct[:-16]), "tag": P.b64url_encode(ct[-16:])}
    txc += 1
    return env

def opened(raw):
    global rxc
    env = json.loads(raw)
    assert env["type"] == "pairing_encrypted" and env["session_id"] == sid and env["counter"] == str(rxc), env
    pt = rx.decrypt(P.record_nonce(1, rxc), P.b64url_decode(env["ciphertext"], 16384) + P.b64url_decode(env["tag"]),
                    P.record_aad(sid, 1, rxc))
    rxc += 1
    return json.loads(pt)

# 4. client finished -> pairing_confirmed carrying the SDK token
st = opened(send(seal({"action": "pairing_client_finished"}))[0])
check(st == {"type": "status", "status": "pairing_confirmed", "sdk_token": "mgst_" + "a" * 42 + "A"}, "pairing_confirmed with sdk_token")

# 5. wifi scan
scan = opened(send(seal({"action": "wifi_scan"}))[0])
check(scan["type"] == "wifi_scan_result" and scan["networks"][0]["ssid"] == "Use current connection", "wifi_scan_result")

# 6. provision
out = send(seal({"action": "provision_v2", "ssid": "Use current connection", "password": "",
    "access_token": "AT-123", "refresh_token": "RT-456", "token_type": "device", "username": "u",
    "api_url": "https://hatch-api.meta.ai", "api_url_v2": "https://api.muse.ai", "noise_host": "hatch.metaaivm.com",
    "preferred_vm_id": "vm-abc"}))
proc.stdin.write("WAIT\n"); proc.stdin.flush()
while not (done := proc.stdout.readline().strip()).startswith(("DONE", "NOTDONE")):
    pass
statuses = [opened(m)["status"] for m in out if isinstance(m, bytes)]
check(statuses[:1] == ["wifi_connecting"], f"provision statuses start: {statuses}")
check(done == "DONE AT-123 vm-abc", f"device got the tokens and VM hint: {done}")

# 7. a tampered record is refused
bad = seal({"action": "wifi_scan"}); bad["tag"] = P.b64url_encode(b"\0" * 16)
res = send(bad)
check(b"error_pairing_decrypt" in res or any(isinstance(r, bytes) and b"pairing_encrypted" in r for r in res) or "DISCONNECT" in res, f"tampered record refused: {res}")
print("all passed")
proc.stdin.close(); proc.wait()
