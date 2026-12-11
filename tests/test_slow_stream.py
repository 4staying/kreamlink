"""Verify per-stream flow control isolates stalled/slow streams without truncation.

Keep the same healthy probe socket throughout before, during, and after the slow
stream stalls and resumes, proving both stream isolation and zero data loss.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import socket
import sys
import time
from pathlib import Path

PORT = int(sys.argv[1])
TOTAL_BYTES = 12 * 1024 * 1024  # 12 MiB (> 2 MiB stream window and > 8 MiB Hub queue)
CHUNK_SIZE = 65536


def make_pattern_chunk(index):
    b = (index * 31 + 7) & 0xFF
    return bytes([b]) * CHUNK_SIZE


def expected_sha256():
    h = hashlib.sha256()
    for i in range(TOTAL_BYTES // CHUNK_SIZE):
        h.update(make_pattern_chunk(i))
    return h.hexdigest()


def recv_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise AssertionError(f"Established stream closed early after {len(result)}/{size} bytes")
        result.extend(chunk)
    return bytes(result)


def send_pattern(sock):
    for i in range(TOTAL_BYTES // CHUNK_SIZE):
        sock.sendall(make_pattern_chunk(i))
    sock.shutdown(socket.SHUT_WR)


def check(direction, log):
    want_hash = expected_sha256()
    with socket.create_connection(("127.0.0.1", PORT), timeout=5) as healthy:
        healthy.sendall(b"probe-stream")
        assert recv_exact(healthy, 2) == b"OK"
        before_overflow = log.read_bytes().count(b"local write buffer unavailable or full")

        with socket.socket() as slow, ThreadPoolExecutor(max_workers=1) as pool:
            slow.settimeout(30)
            slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            slow.connect(("127.0.0.1", PORT))
            slow.sendall(b"slow-source" if direction == "Receiver" else b"slow-sink")
            assert recv_exact(slow, 2) == b"OK"

            writer = None
            if direction == "Receiver":
                slow.sendall(b"G")
            else:
                writer = pool.submit(send_pattern, slow)

            # Hold the slow consumer completely paused for 1.5s while healthy probes run.
            pause_until = time.monotonic() + 1.5
            probes = 0
            worst = 0.0
            while time.monotonic() < pause_until:
                payload = str(probes).encode()
                start = time.monotonic()
                healthy.sendall(payload)
                assert recv_exact(healthy, len(payload)) == payload
                worst = max(worst, time.monotonic() - start)
                probes += 1
                time.sleep(0.025)

            # Now resume slowly and verify 100% of the 12 MiB arrives intact with zero resets.
            if direction == "Receiver":
                h = hashlib.sha256()
                got = 0
                while got < TOTAL_BYTES:
                    chunk = slow.recv(CHUNK_SIZE)
                    assert chunk, f"Truncated slow download at {got}/{TOTAL_BYTES} bytes!"
                    h.update(chunk)
                    got += len(chunk)
                    if got % (1024 * 1024) == 0:
                        time.sleep(0.02)
                        # Interleave a healthy probe mid-download too.
                        healthy.sendall(b"mid")
                        assert recv_exact(healthy, 3) == b"mid"
                assert slow.recv(1) == b"", "Expected clean EOF after all 12 MiB"
                assert h.hexdigest() == want_hash, "SHA-256 mismatch on resumed slow download"
            else:
                writer.result(timeout=30)
                digest = recv_exact(slow, 64).decode()
                assert digest == want_hash, f"SHA-256 mismatch on slow-sink upload: {digest}"

            # One final probe on the original healthy socket proves the session never reset.
            healthy.sendall(b"after")
            assert recv_exact(healthy, 5) == b"after"

        after_overflow = log.read_bytes().count(b"local write buffer unavailable or full")
        assert after_overflow == before_overflow, f"{direction} unexpectedly overflowed stream buffer"
        print(f"  -> {direction} flow-controlled 12 MiB slow stream with zero truncation; "
              f"{probes} pause probes, max RTT {worst * 1000:.1f} ms")


if __name__ == "__main__":
    check("Receiver", Path(sys.argv[2]))
    check("Sender", Path(sys.argv[3]))
