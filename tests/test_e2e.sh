#!/usr/bin/env bash
set -euo pipefail

BIN="${KREAMLINK_BIN:-./kreamlink}"
unset KREAMLINK_CHANNEL
KREAMLINK_HUB_PASSWORD=$(openssl rand -hex 32)
export KREAMLINK_HUB_PASSWORD
TMPDIR="$(mktemp -d)"

cleanup() {
    local status=$?
    local running
    running=$(jobs -pr)
    for p in $running; do kill "$p" 2>/dev/null || true; done
    for p in $running; do wait "$p" 2>/dev/null || true; done
    if ((status != 0)); then
        for log in "$TMPDIR"/*.log; do
            if [[ -f "$log" ]]; then tail -n 12 "$log" >&2; fi
        done
    fi
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

umask 077
printf '%s\n' "$KREAMLINK_HUB_PASSWORD" > "$TMPDIR/password"
printf '%s\n' 'super-secret-chan' > "$TMPDIR/channel"
printf 'hub_password_file: "%s/password"\nchannel_file: "%s/channel"\n' "$TMPDIR" "$TMPDIR" > "$TMPDIR/agent.yaml"

wait_log() {
    local pid=$1 log=$2 match=$3 i
    for ((i=0; i<150; i++)); do
        kill -0 "$pid" 2>/dev/null || return 1
        if [[ -f "$log" ]] && grep -Fq -- "$match" "$log"; then return 0; fi
        sleep 0.1
    done
    echo "Timed out waiting for '$match' in $log" >&2
    return 1
}

wait_tunnel() {
    python3 - "$1" <<'PYREADY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
            s.sendall(b"ready")
            s.shutdown(socket.SHUT_WR)
            with s.makefile("rb") as reader:
                if reader.read() == b"ECHO:ready":
                    break
    except OSError:
        pass
    time.sleep(0.1)
else:
    raise SystemExit("Tunnel did not become ready")
PYREADY
}

echo "[1/7] Starting target TCP echo service on 127.0.0.1:19222..."
python3 -u -c '
import socket, threading, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 19222))
s.listen(64)
print("target ready")
def handle(c):
    try:
        chunks = []
        total = 0
        while True:
            d = c.recv(4096)
            if not d: break
            chunks.append(d)
            total += len(d)
            if total <= 16:
                command = b"".join(chunks)
                if command == b"probe-stream":
                    c.sendall(b"OK")
                    while True:
                        probe = c.recv(128)
                        if not probe: return
                        c.sendall(probe)
                if command == b"duplex-echo":
                    c.sendall(b"OK")
                    while True:
                        chunk = c.recv(65536)
                        if not chunk: return
                        c.sendall(chunk)
                if command in (b"slow-source", b"large-source"):
                    c.sendall(b"OK")
                    if c.recv(1) != b"G": return
                    if command == b"large-source":
                        for i in range(16640):  # 1040 MiB
                            c.sendall(i.to_bytes(4, "big") * 16384)
                    else:
                        for i in range(192):
                            c.sendall(bytes([(i * 31 + 7) & 0xFF]) * 65536)
                    return
                if command == b"blocked-sink":
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
                    c.sendall(b"OK")
                    time.sleep(40)
                    return
                if command == b"slow-sink":
                    import hashlib
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
                    c.sendall(b"OK")
                    time.sleep(1.8)
                    h = hashlib.sha256()
                    got = 0
                    while True:
                        chunk = c.recv(65536)
                        if not chunk: break
                        h.update(chunk)
                        got += len(chunk)
                        if got % (1024 * 1024) == 0:
                            time.sleep(0.02)
                    c.sendall(h.hexdigest().encode())
                    return
                if command == b"endless-dl":
                    c.sendall(b"OK")
                    block = b"D" * 65536
                    while True:
                        c.sendall(block)
                        time.sleep(0.005)
                if command == b"hash-upload":
                    import hashlib
                    c.sendall(b"OK")
                    h = hashlib.sha256()
                    while True:
                        chunk = c.recv(65536)
                        if not chunk: break
                        h.update(chunk)
                    c.sendall(h.hexdigest().encode())
                    return
            if total == len(b"keep-open") and b"".join(chunks) == b"keep-open":
                c.sendall(b"OK")
        c.sendall(b"ECHO:" + b"".join(chunks))
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
' >"$TMPDIR/target.log" 2>&1 &
wait_log "$!" "$TMPDIR/target.log" "target ready"

echo "[2/7] Starting kreamlink Hub on 127.0.0.1:19080..."
"$BIN" hub -l 127.0.0.1:19080 --subprotocol kream.v2 --cookie legacy-test >"$TMPDIR/hub.log" 2>&1 &
HUB_PID=$!
wait_log "$HUB_PID" "$TMPDIR/hub.log" "Hub listening"

echo "[3/7] Testing Layer-1 anti-probing decoy response..."
python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 19080), timeout=3)
s.sendall(b"GET /api/v2/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
resp = s.makefile("rb").read().decode()
s.close()
assert "200 OK" in resp and "\"status\":\"ok\"" in resp, f"Unexpected probe resp: {resp}"
print("  -> Anti-probe decoy OK")
'

# The same upgrade works with or without proxy metadata and protocol offers.
python3 - <<'PYUPGRADE'
import base64
import os
import socket

cases = [
    ([], None),
    (["Forwarded: proto=https", "X-Forwarded-Proto: http", "Cookie: a=b",
      "Sec-WebSocket-Protocol: other"], None),
    (["Sec-WebSocket-Protocol: other", "Sec-WebSocket-Protocol: kream.v2"], "kream.v2"),
]
for extra, expected in cases:
    fields = [
        "GET /api/v2/stream HTTP/1.1", "Host: localhost", "Upgrade: websocket",
        "Connection: keep-alive", "cOnNeCtIoN: Upgrade", "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode(), *extra,
    ]
    with socket.create_connection(("127.0.0.1", 19080), timeout=3) as sock:
        sock.sendall(("\r\n".join(fields) + "\r\n\r\n").encode())
        with sock.makefile("rb") as response:
            assert response.readline().startswith(b"HTTP/1.1 101 ")
            headers = []
            for line in response:
                if line == b"\r\n":
                    break
                name, value = line.decode().split(":", 1)
                if name.lower() == "sec-websocket-protocol":
                    headers.append(value.strip())
            assert headers == ([expected] if expected else [])
print("  -> Standard upgrade and optional subprotocol negotiation passed")
PYUPGRADE

echo "[4/7] Starting Receiver (permanent port holder on 127.0.0.1:19122) BEFORE Sender is online..."
KREAMLINK_CHANNEL=super-secret-chan "$BIN" recv --insecure -u ws://127.0.0.1:19080/api/v2/stream -l 127.0.0.1:19122 --wait-peer 500 >"$TMPDIR/recv.log" 2>&1 &
RECV_PID=$!
wait_log "$RECV_PID" "$TMPDIR/recv.log" "Receiver holding local port"

# Verify port 19122 is already held by Receiver even though Sender is NOT online yet
python3 -c '
import errno, socket
s = socket.socket()
try:
    s.bind(("127.0.0.1", 19122))
    raise AssertionError("Port 19122 should already be occupied by Receiver!")
except OSError as e:
    assert e.errno == errno.EADDRINUSE, e
    print("  -> Confirmed: Receiver holds port 19122 permanently while Sender is offline")
finally:
    s.close()
'

echo "[5/7] Starting Sender, testing concurrent E2EE streams + Sender disconnect/reconnect recovery..."
env -u KREAMLINK_HUB_PASSWORD "$BIN" send -c "$TMPDIR/agent.yaml" --insecure -u ws://127.0.0.1:19080/api/v2/stream -t 127.0.0.1:19222 --subprotocol kream.v2 >"$TMPDIR/send.log" 2>&1 &
SEND_PID=$!
wait_log "$SEND_PID" "$TMPDIR/send.log" "Connected to Hub"
version=$("$BIN" --version)
for role in hub recv send; do
    grep -Fq -- "$version" "$TMPDIR/$role.log"
done
wait_tunnel 19122

python3 -c '
import socket, concurrent.futures

def roundtrip(i):
    payload = f"hello-kreamlink-{i}-" + ("X" * (i * 512))
    s = socket.create_connection(("127.0.0.1", 19122), timeout=5)
    s.sendall(payload.encode())
    s.shutdown(socket.SHUT_WR)
    chunks = []
    while True:
        d = s.recv(4096)
        if not d: break
        chunks.append(d)
    s.close()
    got = b"".join(chunks).decode()
    assert got == "ECHO:" + payload, f"Mismatch on stream {i}: len={len(got)}"

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    futs = [ex.submit(roundtrip, i) for i in range(1, 9)]
    for f in futs:
        f.result()
print("  -> 8 concurrent E2EE multiplexed streams passed!")
'

python3 tests/test_slow_stream.py 19122 "$TMPDIR/recv.log" "$TMPDIR/send.log"

echo "  -> Testing 12 MiB simultaneous bidirectional saturation (zero full-duplex deadlock)..."
python3 -c '
import concurrent.futures, hashlib, os, socket

SIZE = 12 * 1024 * 1024

def upload_12m():
    data = os.urandom(SIZE)
    want = hashlib.sha256(data).hexdigest()
    with socket.create_connection(("127.0.0.1", 19122), timeout=30) as s:
        s.sendall(b"hash-upload")
        assert s.recv(2) == b"OK"
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        got = b""
        while len(got) < 64:
            c = s.recv(64 - len(got))
            assert c, "Upload connection truncated"
            got += c
        assert got.decode() == want

def download_12m():
    h = hashlib.sha256()
    for i in range(192):
        h.update(bytes([(i * 31 + 7) & 0xFF]) * 65536)
    want = h.hexdigest()
    with socket.create_connection(("127.0.0.1", 19122), timeout=30) as s:
        s.sendall(b"slow-source")
        assert s.recv(2) == b"OK"
        s.sendall(b"G")
        got_h = hashlib.sha256()
        total = 0
        while True:
            c = s.recv(65536)
            if not c: break
            got_h.update(c)
            total += len(c)
        assert total == SIZE and got_h.hexdigest() == want

with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    f1 = pool.submit(upload_12m)
    f2 = pool.submit(download_12m)
    f1.result()
    f2.result()
print("  -> 12 MiB simultaneous bidirectional transfer passed with zero deadlock!")
'

echo "  -> Simulating Sender disconnect mid-download (must RST, never silent EOF) & reconnect..."
python3 - "$SEND_PID" <<'PYKILL_SEND'
import os, signal, socket, sys
with socket.create_connection(("127.0.0.1", 19122), timeout=5) as s:
    s.settimeout(5)
    s.sendall(b"endless-dl")
    assert s.recv(2) == b"OK"
    got = 0
    while got < 65536:
        chunk = s.recv(65536)
        assert chunk
        got += len(chunk)
    os.kill(int(sys.argv[1]), signal.SIGTERM)
    saw_rst = False
    try:
        while s.recv(65536):
            pass
    except ConnectionResetError:
        saw_rst = True
    assert saw_rst, "Sender disconnect ended download with silent EOF instead of TCP RST!"
print("  -> Confirmed: mid-download Sender disconnect delivered TCP RST (no silent truncation)")
PYKILL_SEND
wait "$SEND_PID"

# Port 19122 must STILL be held by Receiver!
python3 -c '
import errno, socket
s = socket.socket()
try:
    s.bind(("127.0.0.1", 19122))
    raise AssertionError("Port 19122 was released when Sender disconnected!")
except OSError as e:
    assert e.errno == errno.EADDRINUSE, e
    print("  -> Confirmed: Receiver kept port 19122 occupied during Sender outage")
finally:
    s.close()
'

# Bring Sender back online
env -u KREAMLINK_HUB_PASSWORD "$BIN" send -c "$TMPDIR/agent.yaml" --insecure -u ws://127.0.0.1:19080/api/v2/stream -t 127.0.0.1:19222 --subprotocol kream.v2 >"$TMPDIR/send2.log" 2>&1 &
SEND2_PID=$!
wait_log "$SEND2_PID" "$TMPDIR/send2.log" "Connected to Hub"
wait_tunnel 19122

python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 19122), timeout=5)
s.sendall(b"recovered-after-sender-reconnect")
s.shutdown(socket.SHUT_WR)
got = s.makefile("rb").read()
s.close()
assert got == b"ECHO:recovered-after-sender-reconnect", f"Got: {got}"
print("  -> Tunnel auto-recovered immediately after Sender reconnected!")
'

echo "  -> Testing WSS (TLS 1.2/1.3) direct mode with self-signed certificate..."
openssl req -x509 -newkey rsa:2048 -keyout "$TMPDIR/key.pem" -out "$TMPDIR/cert.pem" \
    -days 1 -nodes -config tests/test_cert.cnf 2>/dev/null

"$BIN" hub -l 127.0.0.1:19443 --path /wss/stream --tls-cert "$TMPDIR/cert.pem" --tls-key "$TMPDIR/key.pem" >"$TMPDIR/hub_tls.log" 2>&1 &
TLS_HUB_PID=$!
wait_log "$TLS_HUB_PID" "$TMPDIR/hub_tls.log" "Hub listening"

KREAMLINK_CHANNEL=tls-secret SSL_CERT_FILE="$TMPDIR/cert.pem" "$BIN" recv -u wss://127.0.0.1:19443/wss/stream -l 127.0.0.1:19422 -v --full-stall 2 >"$TMPDIR/recv_tls.log" 2>&1 &
TLS_RECV_PID=$!
KREAMLINK_CHANNEL=tls-secret SSL_CERT_FILE="$TMPDIR/cert.pem" "$BIN" send -u wss://127.0.0.1:19443/wss/stream -t 127.0.0.1:19222 -v --full-stall 2 >"$TMPDIR/send_tls.log" 2>&1 &
TLS_SEND_PID=$!
wait_log "$TLS_SEND_PID" "$TMPDIR/send_tls.log" "Connected to Hub"
wait_tunnel 19422
python3 tests/test_capacity.py 19422 "$TMPDIR/recv_tls.log" "$TMPDIR/send_tls.log"

python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 19422), timeout=5)
s.sendall(b"wss-tls-e2ee-works")
s.shutdown(socket.SHUT_WR)
got = s.makefile("rb").read()
s.close()
assert got == b"ECHO:wss-tls-e2ee-works", f"Got: {got}"
print("  -> WSS (TLS) + E2EE tunnel passed!")
'

# Both directions share one TCP stream. EOF must follow all echoed bytes.
python3 - <<'PYDUPLEX'
from concurrent.futures import ThreadPoolExecutor
import hashlib, os, socket

payload = os.urandom(12 * 1024 * 1024)
def upload(sock):
    sock.sendall(payload)
    sock.shutdown(socket.SHUT_WR)

with socket.create_connection(("127.0.0.1", 19422), timeout=30) as s:
    s.sendall(b"duplex-echo")
    with s.makefile("rb") as reader, ThreadPoolExecutor(max_workers=1) as pool:
        assert reader.read(2) == b"OK"
        writer = pool.submit(upload, s)
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = reader.read(65536)
            if not chunk: break
            digest.update(chunk)
            total += len(chunk)
        writer.result()
        assert total == len(payload) and digest.digest() == hashlib.sha256(payload).digest()
print("  -> Single-stream WSS duplex echo passed (12 MiB each way, SHA-256 and EOF)")
PYDUPLEX

# Stop the receiver with a proven live, bidirectional stream and require TCP RST + clean exit.
python3 - "$TLS_RECV_PID" <<'PYSTOP'
import os, signal, socket, sys
with socket.create_connection(("127.0.0.1", 19422), timeout=5) as s:
    s.settimeout(5)
    s.sendall(b"keep-open")
    assert s.recv(2) == b"OK"
    os.kill(int(sys.argv[1]), signal.SIGTERM)
    saw_rst = False
    try:
        while s.recv(65536):
            pass
    except ConnectionResetError:
        saw_rst = True
    assert saw_rst, "Mid-stream shutdown ended with silent EOF instead of TCP RST"
PYSTOP
wait "$TLS_RECV_PID"
# Replace only the Receiver. Retain the same Hub and Sender across both tests.
KREAMLINK_CHANNEL=tls-secret SSL_CERT_FILE="$TMPDIR/cert.pem" \
    python3 tests/test_relay.py "$BIN" "$TLS_SEND_PID" "$TMPDIR/relay.log"
kill "$TLS_SEND_PID" "$TLS_HUB_PID"
wait "$TLS_SEND_PID"
wait "$TLS_HUB_PID"

echo "[6/7] Testing Hub outage mid-download (must RST) + restart auto-recovery & 4MB integrity..."
python3 - "$HUB_PID" <<'PYKILL_HUB'
import os, signal, socket, sys
with socket.create_connection(("127.0.0.1", 19122), timeout=5) as s:
    s.settimeout(5)
    s.sendall(b"endless-dl")
    assert s.recv(2) == b"OK"
    got = 0
    while got < 65536:
        chunk = s.recv(65536)
        assert chunk
        got += len(chunk)
    os.kill(int(sys.argv[1]), signal.SIGTERM)
    saw_rst = False
    try:
        while s.recv(65536):
            pass
    except ConnectionResetError:
        saw_rst = True
    assert saw_rst, "Hub outage ended download with silent EOF instead of TCP RST!"
print("  -> Confirmed: mid-download Hub outage delivered TCP RST (no silent truncation)")
PYKILL_HUB
wait "$HUB_PID"

# Port 19122 must STILL be held by Receiver while Hub is completely down!
python3 -c '
import errno, socket
s = socket.socket()
try:
    s.bind(("127.0.0.1", 19122))
    raise AssertionError("Port 19122 was released when Hub went down!")
except OSError as e:
    assert e.errno == errno.EADDRINUSE, e
    print("  -> Confirmed: Receiver kept port 19122 occupied during complete Hub outage")
finally:
    s.close()
'

# Restart Hub on the same address
"$BIN" hub -l 127.0.0.1:19080 --path /api/v2/stream --subprotocol kream.v2 --cookie legacy-test >"$TMPDIR/hub2.log" 2>&1 &
HUB2_PID=$!
wait_log "$HUB2_PID" "$TMPDIR/hub2.log" "Hub listening"
wait_tunnel 19122

# Verify 4MB binary stream integrity over recovered tunnel (tests backpressure + zero dropped frames)
python3 -c '
import hashlib, os, socket
data = os.urandom(4 * 1024 * 1024)
expected = hashlib.sha256(b"ECHO:" + data).hexdigest()
s = socket.create_connection(("127.0.0.1", 19122), timeout=20)
s.sendall(data)
s.shutdown(socket.SHUT_WR)
h = hashlib.sha256()
total = 0
while True:
    chunk = s.recv(65536)
    if not chunk: break
    h.update(chunk)
    total += len(chunk)
s.close()
assert total == len(data) + 5, f"Expected {len(data)+5} bytes, got {total}"
assert h.hexdigest() == expected, "SHA256 mismatch on 4MB stream!"
print("  -> Hub restart auto-recovery + 4MB E2EE backpressure stream integrity PASSED!")
'

echo "[7/7] Testing silent blackhole / half-open TCP watchdog detection..."
python3 -u -c '
import base64, hashlib, json, socket, time

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 19099))
s.listen(4)
s.settimeout(12)
print("fixture ready")

def reply_to_registration(conn, reply):
    conn.settimeout(5)
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = conn.recv(4096)
        if not chunk: raise EOFError("Incomplete HTTP request")
        req += chunk
    key = ""
    for line in req.decode().split("\r\n"):
        if line.lower().startswith("sec-websocket-key:"):
            key = line.split(":", 1)[1].strip()
    acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
    def exact(n):
        data = conn.recv(n, socket.MSG_WAITALL)
        while len(data) < n:
            more = conn.recv(n - len(data))
            if not more: raise EOFError("Incomplete registration")
            data += more
        return data
    op, length = exact(2)
    assert op == 0x81 and length & 0x80
    length &= 0x7f
    if length == 126: length = int.from_bytes(exact(2), "big")
    assert 0 < length <= 1024
    mask = exact(4)
    registration = json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(exact(length))))
    assert registration["action"] == "register" and registration["version"] == 2
    conn.sendall(bytes([0x81, len(reply)]) + reply)

# No fallback on a legacy authenticated success, wrong version, or absent auth.
for reply in [
    b"{\"status\":\"ok\",\"authenticated\":true,\"peer_online\":true}",
    b"{\"status\":\"ok\",\"version\":1,\"authenticated\":true,\"peer_online\":true}",
    b"{\"status\":\"ok\",\"version\":2,\"peer_online\":false}",
]:
    old, _ = s.accept()
    with old:
        reply_to_registration(old, reply)
        assert old.recv(1) == b"", "Agent accepted an incompatible Hub"
c1, _ = s.accept()
reply_to_registration(c1, b"{\"status\":\"ok\",\"version\":2,\"authenticated\":true,\"peer_online\":false}")
# The authenticated connection stays silent until the watchdog reconnects.
c2, _ = s.accept()
c2.close()
c1.close()
s.close()
print("  -> Confirmed: Agent detected silent blackhole via monotonic watchdog and reconnected!")
' >"$TMPDIR/fixture.log" 2>&1 &
BH_PID=$!
wait_log "$BH_PID" "$TMPDIR/fixture.log" "fixture ready"

KREAMLINK_CHANNEL=bh-test "$BIN" recv --insecure -u ws://127.0.0.1:19099/api/v2/stream -l 127.0.0.1:19199 --heartbeat 1 >"$TMPDIR/bh_recv.log" 2>&1 &
BH_RECV_PID=$!

wait "$BH_PID"
[[ $(grep -Fc "Hub rejected registration" "$TMPDIR/bh_recv.log") -eq 3 ]]
[[ $(grep -Fc "Connected to Hub" "$TMPDIR/bh_recv.log") -eq 1 ]]
grep -Fq "Hub link silent" "$TMPDIR/bh_recv.log"
kill "$BH_RECV_PID"
wait "$BH_RECV_PID"

kill "$RECV_PID" "$SEND2_PID" "$HUB2_PID"
wait "$RECV_PID"
wait "$SEND2_PID"
wait "$HUB2_PID"
echo "ALL TESTS PASSED!"
