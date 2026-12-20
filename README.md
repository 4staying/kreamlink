# kreamlink

kreamlink gives a local application a fixed TCP address for reaching a remote service. For example, a writer can open a documentation preview at the same address in their browser while a build machine serves the latest draft. kreamlink runs on Linux and macOS.

The same binary runs all three roles.

| Mode | What it does |
| --- | --- |
| Receiver (`recv`) | Listens on the application's machine and keeps the local port bound while the Receiver is running, including during Hub or Sender outages. |
| Hub (`hub`) | Pairs the two agents by channel and relays their encrypted traffic. Both agents connect out to the Hub. |
| Sender (`send`) | Connects to the target service when a local application opens a connection through the Receiver. |

Multiple TCP connections share the tunnel. Each supports TCP half-close, so a client can finish sending a request and still read the reply. Update all three roles together. After pairing, check both agents' logs for `relay_probe=on`, `stream_offsets=on` and `slot_pressure=on`. These features limit the backlog, detect unresponsive peers, check byte positions through the final byte and coordinate recovery when all slots are occupied. Older v2 installations can still pair with fewer checks.

## Stalls and interrupted transfers

Each agent can handle 128 streams. A slow application normally pauses only its own stream. Filling all slots alone does not interrupt a download. When the Receiver rejects a new connection at capacity, the agents can select one stream that has already exceeded the stall threshold. The application needs to retry the rejected connection. A refusal expires after ten seconds and cannot trigger recovery later on.

By default, the selected stream must have data waiting for a local socket and at least 120 seconds without any local read, write or change in the kernel send queue. The agent checks again after a short grace period. It cancels recovery if the stream makes progress or another slot frees up. Idle streams with nothing to write stay open, even when all 128 slots are occupied.

A deliberate pause can look like a stalled reader. To allow indefinite pauses even during repeated connection attempts, set `--full-stall 0` and leave `--local-stall 0` on both agents. A positive `--local-stall` overrides this policy and sets a local write timeout at any load, even if the other direction is active.

If the Hub or peer goes away, the agents reconnect automatically. New connections can use the original Receiver port once the pair is ready. The agents request a TCP reset on interrupted transfers and never replay their data. An application may already have read part of the response. The tunnel cannot tell whether the source supplied a complete file. For downloads, save to a temporary file, check the transfer result and expected size or trusted checksum, then rename it into place. Retry or resume interrupted transfers only when the application supports it.

## Build

Install a C11 compiler, Make, and the OpenSSL development libraries (`libssl-dev` or `openssl-devel` on Linux, `openssl@3` with Homebrew on macOS). Build from the repository root with Make.

```sh
make
```

To build with CMake instead, run `cmake -S . -B build && cmake --build build`.

## Try it locally with a documentation preview

Start a preview server on port 8000 with Python 3. It serves a single page from a temporary directory.

```sh
preview_dir=$(mktemp -d)
printf '%s\n' '<h1>Documentation preview</h1>' > "$preview_dir/index.html"
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$preview_dir"
```

For this single-user loopback demo, choose a disposable Hub password and set `KREAMLINK_HUB_PASSWORD` to it in all three terminals. In the two agent terminals, also set `KREAMLINK_CHANNEL` to a second shared secret. Use the [hidden-input Bash commands](docs/credentials.md#environment-variables) to keep both values out of shell history and process arguments. From the repository root, run one command per terminal.

```sh
./kreamlink hub -l 127.0.0.1:8080
./kreamlink recv --insecure -u ws://127.0.0.1:8080/api/v2/stream -l 127.0.0.1:18080
./kreamlink send --insecure -u ws://127.0.0.1:8080/api/v2/stream -t 127.0.0.1:8000
```

Open `http://127.0.0.1:18080/` in your browser. The Receiver forwards the request through the tunnel to the preview server, and the page displays **Documentation preview**.

## Run across machines

Use your service manager's secret injection to set the environment variables. For file-based deployments, place each secret in a separate tenant-owned file with mode `0600` or `0400` and put its path in YAML. See [credentials on shared hosts](docs/credentials.md) for rootless setup and permissions. Either agent can register first. The Hub checks the password before creating a channel, joining it, or replacing a peer. Anyone with the Hub password can register on channels permitted by its allowlist.

Set both agents to the same reachable `wss://` Hub URL and the same high-entropy channel secret. Set the Receiver's listen address on the application machine and the Sender's target address as seen from the Sender. Each role accepts a configuration file, for example `./kreamlink -c examples/agent-recv.yaml`. See the [Hub](examples/hub.yaml), [Receiver](examples/agent-recv.yaml), and [Sender](examples/agent-send.yaml) examples.

Agents require verified WSS by default, including on shared machines. Only the explicit `--insecure` test option permits plain WS or unverified WSS on a numeric loopback address.

Use your existing HTTPS endpoint for the public WSS URL. The Hub accepts a standard HTTP/1.1 WebSocket upgrade on its configured path and checks the registration password after the upgrade. HTTPS termination belongs to the deployment. Direct TLS is also available with `--tls-cert` and `--tls-key`. The agents use the channel secret for end-to-end encryption. If the Hub restricts pairing with `allowed_tokens`, use derived channel IDs to keep the secret off the Hub. Protocol v2 allows an active relay to replay previously authenticated frames.

## Upgrading to protocol v2

Update the Hub, Receiver and Sender together. Mixed v1 and v2 endpoints cannot register, even on the same WebSocket path. The new default is `/api/v2/stream`. Update both Hub URLs and any proxy route, or keep a matching custom path on all three roles.

You can keep the Hub password and channel secret. If the Hub uses precomputed channel IDs in `allowed_tokens`, [regenerate each v2 ID](docs/protocol-v2.md#channel-id-and-encryption-key) from its channel secret before restarting the Hub. The old IDs cannot be converted directly.

For wire formats and interoperability, see the [v2 protocol specification](docs/protocol-v2.md). For repository layout, implementation guidance, and tests, see [AGENTS.md](AGENTS.md).
