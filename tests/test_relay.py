"""Exercise the WSS pair behind a slow TCP relay, then stall only the Sender."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import errno
import os
from pathlib import Path
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time

HUB = ("127.0.0.1", 19443)
LOCAL = ("127.0.0.1", 19422)
limited = threading.Event()
busy = threading.Event()
trickle = threading.Event()


def copy(src, dest, downstream=False):
    total = 0
    try:
        while True:
            block = src.recv(16384)
            if not block:
                break
            if downstream and trickle.is_set() and len(block) >= 8192:
                trickle.clear()
                for i in range(0, 8192, 512):
                    dest.sendall(block[i:i+512])
                    time.sleep(0.30)
                block = block[8192:]
            if downstream and limited.is_set():
                time.sleep(len(block) / 900000)
                total += len(block)
                if total >= 1024 * 1024:
                    busy.set()
            dest.sendall(block)
    except OSError:
        pass
    finally:
        try:
            dest.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(HUB) as upstream:
            threading.Thread(target=copy, args=(self.request, upstream), daemon=True).start()
            copy(upstream, self.request, True)


def new_stream():
    with socket.create_connection(LOCAL, timeout=10) as sock, sock.makefile("rb") as reader:
        sock.sendall(b"fresh")
        sock.shutdown(socket.SHUT_WR)
        assert reader.read() == b"ECHO:fresh"


def wait_ready(proc):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and proc.poll() is None:
        try:
            new_stream()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("Receiver failed to pair")


def download(sock, reader, large):
    sock.sendall(b"G")
    sock.shutdown(socket.SHUT_WR)
    for i in range(16640 if large else 192):
        expected = (i.to_bytes(4, "big") * 16384 if large
                    else bytes([(i * 31 + 7) & 255]) * 65536)
        assert reader.read(65536) == expected, f"Download mismatch at block {i}"
    assert reader.read(1) == b""


def check_trickle():
    with socket.create_connection(LOCAL, timeout=15) as sock, sock.makefile("rb") as reader:
        sock.sendall(b"slow-source")
        assert reader.read(2) == b"OK"
        trickle.set()
        download(sock, reader, False)
        assert not trickle.is_set()
    print("  -> Slow TLS record survived the short heartbeat deadline")


def check_bulk():
    with ExitStack() as stack:
        def connect(command):
            sock = stack.enter_context(socket.create_connection(LOCAL, timeout=20))
            reader = stack.enter_context(sock.makefile("rb"))
            sock.sendall(command)
            assert reader.read(2) == b"OK"
            return sock, reader

        probe, reader = connect(b"probe-stream")
        downloads = [connect(b"large-source" if i == 0 else b"slow-source") for i in range(10)]
        limited.set()
        with ThreadPoolExecutor(max_workers=len(downloads)) as pool:
            tasks = [pool.submit(download, sock, stream, i == 0)
                     for i, (sock, stream) in enumerate(downloads)]
            try:
                assert busy.wait(10), "Downloads did not start"
                # Both OPEN_OK and the echo must make progress under sustained load.
                new_stream()
                probe.sendall(b"during")
                assert reader.read(6) == b"during"
            finally:
                limited.clear()
            for task in tasks:
                task.result()
        probe.sendall(b"after")
        assert reader.read(5) == b"after"
        new_stream()
    print("  -> 1040 MiB + 9 concurrent downloads verified with live and new streams")


def check_stall(proc, sender, log):
    with socket.create_connection(LOCAL, timeout=10) as sock, sock.makefile("rb") as reader:
        sock.sendall(b"endless-dl")
        sock.shutdown(socket.SHUT_WR)
        assert reader.read(2) == b"OK"
        assert reader.read(65536) == b"D" * 65536
        # The Hub still answers the Receiver's heartbeats. Only the paired
        # agent stops processing frames. It must be safe to resume the same PID.
        os.kill(sender, signal.SIGSTOP)
        try:
            try:
                while reader.read(65536):
                    pass
            except ConnectionResetError:
                pass
            else:
                raise AssertionError("Stalled peer did not reset the old stream")
            assert "No peer probe ACK" in log.read_text()
            with socket.socket() as check:
                try:
                    check.bind(LOCAL)
                except OSError as exc:
                    assert exc.errno == errno.EADDRINUSE
                else:
                    raise AssertionError("Receiver lost its listener")
        finally:
            os.kill(sender, signal.SIGCONT)
    wait_ready(proc)
    print("  -> Hub pongs did not mask a stalled peer. Same three processes recovered")


def check_crash(proc):
    # SIGKILL bypasses all user-space cleanup. The upstream stays open.
    with socket.create_connection(LOCAL, timeout=8) as sock, sock.makefile("rb") as reader:
        sock.sendall(b"endless-dl")
        sock.shutdown(socket.SHUT_WR)
        assert reader.read(2) == b"OK"
        assert reader.read(65536) == b"D" * 65536
        proc.kill()
        proc.wait(timeout=5)
        try:
            while reader.read(65536):
                pass
        except ConnectionResetError:
            print("  -> Receiver crash after a verified prefix returned TCP reset")
            return
        raise AssertionError("Receiver crash returned a silent EOF")


if __name__ == "__main__":
    binary, sender_pid, log_path = sys.argv[1:]
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as server, open(log_path, "w") as log:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"wss://127.0.0.1:{server.server_address[1]}/wss/stream"
        receiver = subprocess.Popen([binary, "recv", "-u", url, "-l", "127.0.0.1:19422",
                                     "--heartbeat", "1"], stderr=log)
        try:
            wait_ready(receiver)
            assert "relay_probe=on" in Path(log_path).read_text()
            check_trickle()
            check_bulk()
            check_stall(receiver, int(sender_pid), Path(log_path))
            check_crash(receiver)
        finally:
            if receiver.poll() is None:
                receiver.terminate()
            receiver.wait(timeout=10)
            server.shutdown()
