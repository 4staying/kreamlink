"""Check recovery at 128 streams with a two-second full-pool timeout."""
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import sys
import time


addr = ("127.0.0.1", int(sys.argv[1]))
log = Path(sys.argv[2])
send_log = Path(sys.argv[3])


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        assert block, "Early EOF"
        data.extend(block)
    return data


def connect(stack, command, small=False):
    # Slot release is asynchronous on both agents. Retry only the idempotent
    # fixture handshake. Never replace a stream after it has acknowledged OK.
    deadline = time.monotonic() + 15
    while True:
        sock = stack.enter_context(socket.socket())
        sock.settimeout(15)
        if small:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        try:
            sock.connect(addr)
            sock.sendall(command)
            assert read_exact(sock, 2) == b"OK"
            return sock
        except ConnectionResetError:
            sock.close()
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def echo(sock, data):
    sock.sendall(data)
    assert read_exact(sock, len(data)) == data


def wait_stalled(path, previous):
    # Wait for actual stable backpressure. A TCP queue can keep draining
    # for a while after the application stops reading.
    deadline = time.monotonic() + 12
    while path.read_text().count("stall threshold reached") <= previous:
        assert time.monotonic() < deadline, f"No confirmed stall in {path.name}"
        time.sleep(0.05)
    return path.read_text().count("stall threshold reached")


def wait_reclaim(path, confirmed, refused):
    # A TCP window update during the grace period cancels the nomination.
    # Only a newly confirmed stall justifies another burst after expiry.
    for attempt in range(2):
        while marker not in path.read_text() and time.monotonic() - refused < 10.5:
            time.sleep(0.05)
        if marker in path.read_text():
            return
        if attempt or path.read_text().count("stall threshold reached") <= confirmed:
            break
        overflow()
        refused = time.monotonic()
    raise AssertionError(f"No recovery under sustained pressure in {path.name}")


def overflow():
    # A burst of failed opens must not knock out multiple established streams.
    for _ in range(8):
        try:
            with socket.create_connection(addr, timeout=3) as rejected:
                rejected.recv(1)
        except ConnectionResetError:
            continue
        raise AssertionError("Overflow connection did not get a reset")


def upload(sock):
    try:
        for _ in range(512):
            sock.sendall(b"U" * 65536)
        sock.recv(1)
    except (ConnectionResetError, BrokenPipeError):
        return
    raise AssertionError("Interrupted upload reported success")


def verify_download(sock, slow=False):
    with sock.makefile("rb") as reader:
        for i in range(192):
            assert reader.read(65536) == bytes([(i * 31 + 7) & 255]) * 65536
            if slow:
                time.sleep(0.03)
        assert reader.read(1) == b""


marker = "reclaiming stalled local writer"
for path in (log, send_log):
    assert "stream_offsets=on" in path.read_text() and "slot_pressure=on" in path.read_text()
with ExitStack() as stack:
    probe = connect(stack, b"probe-stream")
    echo(probe, b"before")
    idle = [connect(stack, b"probe-stream") for _ in range(124)]
    active = connect(stack, b"slow-source")

    # With 127 occupied slots an application can pause beyond the limit.
    with ExitStack() as paused:
        resumable = connect(paused, b"slow-source", small=True)
        resumable.sendall(b"G")
        time.sleep(4)
        # Even 128 streams alone must not trigger eviction without a refusal.
        last = connect(paused, b"probe-stream")
        time.sleep(5)
        echo(last, b"full")
        assert marker not in log.read_text()
        verify_download(resumable)
    blocked = connect(stack, b"slow-source", small=True)
    extra = connect(stack, b"probe-stream")
    previous = log.read_text().count("stall threshold reached")
    blocked.sendall(b"G")
    # Let the client read a verified prefix before it stops reading.
    for i in range(16):
        assert read_exact(blocked, 65536) == bytes([(i * 31 + 7) & 255]) * 65536
    confirmed = wait_stalled(log, previous)
    overflow()
    refused = time.monotonic()
    active.sendall(b"G")
    echo(probe, b"during")
    # This transfer lasts longer than the timeout while making progress.
    verify_download(active, slow=True)
    wait_reclaim(log, confirmed, refused)
    assert log.read_text().count(marker) == 1
    try:
        while blocked.recv(65536):
            pass
    except ConnectionResetError:
        pass
    else:
        raise AssertionError("An interrupted transfer returned a clean EOF")

    echo(probe, b"after")
    for held in idle + [extra]:
        echo(held, b"still here")
    # Reuse the reclaimed slot for an upload. The completed download stays
    # half-open throughout, so only the Sender can observe the new blockage.
    sink = connect(stack, b"blocked-sink")
    sink.settimeout(35)
    previous = send_log.read_text().count("stall threshold reached")
    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(upload, sink)
        confirmed = wait_stalled(send_log, previous)
        assert marker not in send_log.read_text()
        overflow()
        wait_reclaim(send_log, confirmed, time.monotonic())
        task.result(timeout=5)
    echo(probe, b"after upload")
    fresh = connect(stack, b"probe-stream")
    echo(fresh, b"new stream")
    for path in (log, send_log):
        assert path.read_text().count(marker) == 1
        assert path.read_text().count("Connected to Hub") == 1
print("  -> Verified full-pool pause, downloads and one stalled writer reset per direction")
