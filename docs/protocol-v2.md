# kreamlink protocol v2

A Receiver and a Sender each open a WebSocket connection to the Hub. Text messages register the two roles and report connection state. Once paired, the Hub forwards each binary message to the other agent with its payload unchanged. Each binary message carries one encrypted stream command or relay progress check. Several streams can share a pair of WebSocket connections.

## Version boundary

All three roles require v2. The default path is `/api/v2/stream`. A custom path and an optional WebSocket subprotocol do not select the kreamlink version. The registration request and success reply must each contain the JSON integer `"version":2`. A string, duplicate version, missing version, or any other version fails registration. Neither side retries with v1.

The v2 action is `register`. A v1 Hub expects `subscribe` and ignores unknown fields, so the action change prevents an older Hub from registering a v2 agent even when both use the same path. A v2 Hub rejects v1 registrations before channel lookup or peer replacement. A v2 agent waits for a valid v2 success reply before opening any streams.

## Transport and pairing

Both agents are WebSocket clients. They mask outbound WebSocket frames, and the Hub sends unmasked frames. The implementation accepts fragmented data messages up to 65,536 bytes after reassembly. With WSS, TLS protects each agent's connection to its TLS endpoint. The encrypted binary records described below extend between the agents.

The Hub accepts a standard HTTP/1.1 WebSocket upgrade on its configured path. External HTTPS termination is a deployment choice. Forwarding headers, cookies, and the User-Agent have no role in registration or authorization. A configured Hub subprotocol is selected only when the client offers it. If there is no match, the Hub omits the subprotocol field from its upgrade response. Older Hub configurations that specified a cookie now use the registration password as their access control.

Control messages are flat JSON objects. Values can be unescaped strings, booleans, or decimal integers. The parser rejects embedded NUL bytes, nested structures, and duplicate recognized fields. Field order is immaterial.

| Exchange | Fields and behavior |
| --- | --- |
| Agent registers | The first message is at most 1,024 bytes of text with `action="register"`, `version=2`, `role="recv"` or `"send"`, and `channel` set to the 64-character lowercase hexadecimal channel ID. The required string `hub_auth` is standard padded Base64 of the configured Hub password bytes. |
| Hub accepts | The reply contains `status="ok"`, `version=2`, `authenticated=true`, a random 32-character hexadecimal `session` string, and a boolean `peer_online`. The session string is informational. |
| Hub rejects | An invalid registration object, including an unsupported action or version, receives `status="error"` and numeric `code=400`. A missing or incorrect password, or a channel rejected by the allowlist, receives `code=403`. The Hub then closes the connection. |
| Peer arrives | The waiting agent receives `{"type":"peer","online":true}`. The arriving agent learns the peer's state from its registration reply. |
| Heartbeat | The agent sends a text message with `type="ping"` and an integer Unix timestamp `ts`. The Hub replies with `type="pong"` and its own timestamp. WebSocket control-frame ping and pong are handled separately. |

During registration each endpoint accepts at most 16 WebSocket frames per message, including intervening control frames, within a single read deadline. The password is a reusable credential shared with the Hub. Base64 is reversible, so cross-machine registration requires verified WSS. The TLS termination point must be trusted. Agents require the authentication acknowledgment and reject legacy success replies. The password check applies to both roles and precedes channel lookup and peer replacement. Either role may arrive first.

A channel has one slot per role. When a paired agent disconnects, the Hub closes the surviving connection too. Registering a replacement for an occupied role retires the old pair. Connections registered afterward form a new pairing. TCP streams end with their pairing, and the Receiver keeps its local listener open across reconnects.

The optional boolean `relay_probe` enables encrypted progress checks between the agents. Each agent offers `"relay_probe":true` at registration. Only when both agents offer it does the Hub include `"relay_probe":true` in the arriving agent's success reply and the waiting agent's online notification. Without confirmation, the agents use the original v2 commands. A new pairing negotiates again. The Hub still forwards each binary message unchanged.

The optional boolean `stream_offsets` is negotiated independently using the same rules. When both agents offer it, the Hub confirms it to both peers, enabling commands 10 and 11 for that pairing. Otherwise the pair uses the original data and EOF records.

The optional boolean `slot_pressure` uses the same negotiation rules. It allows the Receiver to notify the Sender of a refused connection when all workers are occupied. Without confirmation, a new Receiver can still apply its own local policy and a new Sender receives no remote nominations.

The default heartbeat interval is 15 seconds. The agent schedules each heartbeat with jitter and caps the delay at 80 seconds to stay below the Hub's 90-second idle timeout. Three configured heartbeat intervals without any inbound traffic trigger a reconnect. If a WebSocket message or TLS record is still arriving, the agent allows up to the WebSocket write timeout for a complete message. This extension expires after three heartbeat intervals without new bytes. Partial reads grant no stream credit and never acknowledge a probe. While the Hub pauses reads to let a relay queue drain, it sends a keepalive pong about once per second. If inbound traffic continues but a pending WebSocket write makes no progress, the agent reconnects after the longer of 90 seconds and three configured heartbeat intervals. The peers do not negotiate these timers.

## Channel ID and encryption key

Let `secret` be the bytes of the configured channel secret. The literal strings below are ASCII, without a terminating NUL.

```text
channel_id = lowercase_hex(SHA256("kreamlink:channel-id:v2:" || secret))
key        = HKDF-SHA256(ikm=secret, salt="kreamlink-e2ee-salt-v2",
                         info="kreamlink-aes256gcm-key-v2", length=32)
```

Here `||` denotes byte concatenation. Registration sends the channel ID. Both agents independently derive the same AES-256-GCM key and use it in both directions. The registration session string does not participate in key derivation. The v2 labels change both the channel ID and the encryption key for the same secret. Recompute any stored channel IDs from the original secrets.

To generate a v2 allowlist entry on an agent host, load `KREAMLINK_CHANNEL` using the [credential instructions](credentials.md#environment-variables). Run the following in Bash with tracing disabled. Copy only the resulting 64 lowercase hexadecimal characters to the Hub.

```bash
set +x
: "${KREAMLINK_CHANNEL:?Set the channel secret first}"
printf 'kreamlink:channel-id:v2:%s' "$KREAMLINK_CHANNEL" | openssl dgst -sha256 -r | cut -d' ' -f1
```

## Binary record

All v2 agents implement `WINDOW` and accept up to 1,024 padding bytes per record. Setting `padding_max` to zero disables outbound padding and leaves flow control enabled.

One WebSocket binary message contains the following fields, in order. Multi-byte integers use unsigned big-endian encoding. Offsets are measured from the start of the WebSocket message payload.

| Offset | Field | Size and meaning |
| --- | --- | --- |
| 0 | `real_len` | 2 bytes. Combined size of nonce, tag, and ciphertext. |
| 2 | `pad_len` | 2 bytes. Number of trailing padding bytes, from 0 through 1,024. |
| 4 | Nonce | 12 fresh random bytes per record. |
| 16 | GCM tag | 16 bytes. |
| 32 | Ciphertext | `real_len - 28` bytes. Decrypts to the command, stream ID, and application data. |
| `4 + real_len` | Padding | `pad_len` random bytes. The decoder skips their contents. |

The first four bytes, exactly as transmitted, are GCM additional authenticated data. The total message size must equal `4 + real_len + pad_len`. The decrypted record begins with a one-byte command and a four-byte nonzero ID, followed by 0 to 16,384 bytes of payload. The ID identifies a TCP stream for commands 1–7 and 10–12 and a probe for commands 8–9. Only `DATA` and `DATA_AT` carry application data, and `WINDOW` carries a 4-byte unsigned big-endian credit increment. An invalid length, failed authentication, unknown command, zero ID, or unexpected payload on a control command ends the agent's WebSocket session.

For example, `04 00 00 00 07 61 62 63` is the plaintext for `DATA` on stream 7 carrying the three bytes `abc`. With zero padding, its outer header is `00 24 00 00` and the complete binary message is 40 bytes.

## Stream lifecycle

| Code | Command | Direction and effect |
| --- | --- | --- |
| 1 | `OPEN` | Receiver to Sender. The Receiver allocates a stream ID and requests a connection to the Sender's configured target. |
| 2 | `OPEN_OK` | Sender to Receiver. The target connection is ready. |
| 3 | `OPEN_FAIL` | Sender to Receiver. The requested stream could not be established. |
| 4 | `DATA` | Either direction after open. Append bytes to that direction's TCP stream in arrival order. |
| 5 | `CLOSE` | Either direction. Abort this stream and stop forwarding its data. |
| 6 | `EOF` | Either direction. Finish writing all preceding data to the local socket, then half-close its write side. The opposite direction may continue sending. |
| 7 | `WINDOW` | Either direction. Four-byte big-endian nonzero credit increment replenishing the peer's per-stream send window after local writes complete. |
| 8 | `PROBE` | Either direction with `relay_probe` negotiated. Requests acknowledgment of progress through the relay. No payload. |
| 9 | `PROBE_ACK` | Reply with the same probe ID and no payload. Requires `relay_probe`. |
| 10 | `DATA_AT` | With `stream_offsets`, an unsigned 64-bit big-endian byte offset followed by 1 to 16,376 application bytes. |
| 11 | `EOF_AT` | With `stream_offsets`, the final unsigned 64-bit big-endian application byte count. No additional payload. |
| 12 | `SLOT_NEEDED` | With `slot_pressure`, Receiver to Sender. The ID is the largest active stream ID in the full pool. No payload. |

For example, a Receiver may send `DATA` followed by `EOF` when an application finishes a request. The Sender can still return a response as `DATA` followed by its own `EOF`. The stream completes when both directions have ended and queued bytes have drained.

When offsets are negotiated, each direction uses `DATA_AT` and `EOF_AT` in place of `DATA` and `EOF`. Each direction starts at zero. The receiver checks the authenticated offset before accepting any bytes and advances its counter by the application payload size. It checks the final count before permitting a clean half-close. A gap, duplicate, overflow, invalid offset record or mixed format resets only that stream. This checks continuity within a stream. It cannot determine the intended file length at the source, undo application writes or prevent replay of an entire earlier exchange.

Each established stream begins with an independent 2 MiB flow-control window in each direction. Only application bytes count against that window. Offset fields consume no credit. When credit runs out, the agent stops reading that local socket until more credit arrives. After local writes drain bytes, the agent coalesces credit into `WINDOW` updates. The new credit takes effect when the complete update has been written to the WebSocket.

Sending more bytes than the available credit, granting zero credit, or increasing the window above 2 MiB aborts only the affected stream. The same applies to data or EOF before open succeeds, data or another EOF following EOF in the same direction, and expiry of the optional local write-stall timer (`local_stall_sec`, disabled by default). A malformed `WINDOW` payload length is a framing error and ends the session.

With `local_stall_sec` at zero, an agent checks a blocked writer about once per second. Successful local reads or writes, changes in the kernel send queue, missing queue measurements and gaps in sampling restart the timer (`full_stall_sec`, default 120 seconds, zero disables this policy).

Only a rejected connection with 128 open streams can start a recovery attempt. Only writers that have already reached the stall threshold are candidates. The Receiver nominates its longest continuously blocked candidate. If it has no candidate and the pair negotiated `slot_pressure`, it sends one authenticated `SLOT_NEEDED` instead. The Sender ignores the notice unless its own pool is full and the largest active ID matches. It can then nominate its longest blocked writer. Only the nominated socket owner can reclaim its slot after retrying the write. The agent waits at least two seconds after nomination before making that final check. A slot release, a change in the stall evidence or the end of the pairing cancels the nomination. Repeated refusals are coalesced for ten seconds while the pool stays full. An expired attempt needs another refusal to trigger recovery.

Both agents arm local TCP sockets with zero `SO_LINGER` before forwarding application bytes. They disarm this only after accepting the peer's orderly EOF and writing all preceding bytes to the local socket. This requests a reset even when the process is killed mid-transfer and cannot run cleanup. A reset cannot retract an earlier FIN or bytes already delivered to an application.

## Relay progress and recovery

Each direction numbers its probes from 1, wrapping from 4,294,967,295 to 1. The receiving dispatcher queues an encrypted `PROBE_ACK` as soon as it processes the probe. An ACK confirms that earlier messages reached the peer dispatcher. Only `WINDOW` replenishes a stream's credit after a local write. Unnegotiated probe commands and unexpected or out-of-order acknowledgments end the session.

The reference agents send a probe when a batch of encrypted data and EOF records across all streams reaches 64 KiB or 32 frames, whichever comes first. The last record can extend a batch beyond 64 KiB. Each direction starts with two batches in flight and uses the spacing of acknowledgments to adjust the limit up to 32 batches. At the limit, the agent pauses its data queue. Control messages, acknowledgments, and stream credit updates can still leave. An agent also sends a probe at heartbeat time if none is outstanding.

The acknowledgment timer starts when the agent finishes writing the first outstanding probe to the WebSocket. Each valid acknowledgment restarts the timer if probes remain. For an idle probe, three heartbeat intervals without authenticated peer traffic trigger reconnection. Hub pongs never restart the acknowledgment timer.

To allow for data already traveling over a slow link, the deadline increases linearly from three heartbeat intervals at zero bytes to the WebSocket write timeout at 64 KiB. The agent uses the largest encrypted batch since the last time all probes were acknowledged. Larger batches and ongoing authenticated peer traffic get the same write timeout as a 64 KiB batch.

When the local outbound queue fills, each stream worker retains at most its current read and pauses further reads. It continues delivering inbound bytes and handling half-closes and resets. The dispatcher admits waiting frames in order as space becomes available. The agents discard all pending probes, queued data and stream state when the pairing ends.

## Obfuscation and observable metadata

The HTTP upgrade carries ordinary browser-consistent WebSocket metadata (`Origin`, `Pragma`, `Cache-Control`, `Accept-Language`, and ALPN `http/1.1` on WSS) and can include a configured User-Agent, cookie, and subprotocol. The HTTP layer can return an ordinary JSON response to requests that do not establish a WebSocket. Such a response does not indicate that a peer has paired or a target service is healthy. The Hub pairs agents using the channel ID and role.

Random trailing padding varies the transmitted size of binary records. The reference encoder defaults to a maximum of 384 padding bytes (up to 1,024), probabilistically splits medium frames (256–6,144 bytes) across independently padded `DATA` records to avoid 1:1 inner-TLS length correlation, randomizes bulk `DATA` read chunk caps across 4–16 KiB, randomizes `WINDOW` credit thresholds across 192–512 KiB, and jitters heartbeat intervals (±25%) with variable-length `id` fields to avoid fixed-size, fixed-period, or burst-table traffic signatures. Each encoder selects its own padding limit, and every decoder accepts up to 1,024. The padding length is authenticated. The padding bytes sit outside the GCM ciphertext and authentication tag coverage.

The Hub can see registration metadata, timing, direction, and both record lengths. It can calculate the payload length as `real_len - 33`, even with padding enabled. A four-byte payload could be a `WINDOW` update or four bytes of application data. With WSS, a network observer outside the TLS endpoints can still observe timing, direction, and TLS traffic sizes. v2 uses a long-lived channel key and carries no end-to-end sequence number or replay check. An active relay can replay previously authenticated records. A Hub configured with a raw channel secret can also derive the encryption key.

The implementation is in [WebSocket transport](../src/ws.c), [control parsing](../src/control.c), [Hub pairing](../src/hub.c), [record encoding](../src/crypto.c), and [stream dispatch](../src/agent.c). The [core tests](../tests/test_core.c) exercise record validation, pairing, and stream behavior.
