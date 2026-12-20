/* Exercise the private session/worker boundaries using real duplex descriptors. */
#include <sys/socket.h>
#include <errno.h>

/* Inject descriptor exhaustion only into accept, without modifying process limits. */
static unsigned accept_failures;
static int accept_for_test(int fd, struct sockaddr *addr, socklen_t *len) {
    if (accept_failures) {
        accept_failures--;
        errno = EMFILE;
        return -1;
    }
    return accept(fd, addr, len);
}
#define accept accept_for_test
#include "../src/ws.c"
#undef accept
#include "../src/hub.c"
#include "../src/agent.c"
#include <assert.h>
#include <limits.h>
#include <signal.h>

atomic_int kl_stop_requested = 0;

static const size_t frame_sizes[] = {0, 1, 125, 126, 65535, KL_MAX_WS_FRAME};
typedef struct {
    kl_ws_conn_t *conn;
    const uint8_t *data;
} writer_arg_t;

static void *write_frames(void *arg) {
    writer_arg_t *writer = arg;
    for (size_t i = 0; i < sizeof(frame_sizes) / sizeof(frame_sizes[0]); i++)
        assert(kl_ws_send_frame(writer->conn, WS_OP_BINARY, writer->data, frame_sizes[i]) == 0);
    return NULL;
}

static void test_frames(void) {
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    kl_ws_conn_t client = { .fd = fd[0], .is_client = true };
    kl_ws_conn_t server = { .fd = fd[1] };
    uint8_t input[KL_MAX_WS_FRAME], output[KL_MAX_WS_FRAME], op;
    for (size_t i = 0; i < sizeof(input); i++) input[i] = (uint8_t)i;
    writer_arg_t writer = {&client, input};
    pthread_t tid;
    assert(pthread_create(&tid, NULL, write_frames, &writer) == 0);
    for (size_t i = 0; i < sizeof(frame_sizes) / sizeof(frame_sizes[0]); i++) {
        size_t n = frame_sizes[i];
        assert(kl_ws_recv_msg(&server, &op, output, sizeof(output)) == (int)n);
        assert(op == WS_OP_BINARY && !memcmp(input, output, n));
    }
    assert(pthread_join(tid, NULL) == 0);
    assert(kl_ws_send_frame(&client, WS_OP_PING, NULL, 0) == 0);
    assert(kl_ws_recv_event(&server, &op, output, sizeof(output)) == 0 && op == WS_OP_PING);
    assert(kl_ws_recv_event(&client, &op, output, sizeof(output)) == 0 && op == WS_OP_PONG);
    /* A control frame between two fragments must preserve message boundaries. */
    const uint8_t fragments[] = {0x01, 1, 'a', 0x89, 1, 'p', 0x80, 1, 'b'};
    assert(write(server.fd, fragments, sizeof(fragments)) == sizeof(fragments));
    assert(kl_ws_recv_msg(&client, &op, output, 2) == 2);
    assert(op == WS_OP_TEXT && !memcmp(output, "ab", 2));
    assert(kl_ws_send_text(&client, "done") == 0);
    assert(kl_ws_recv_msg(&server, &op, output, 4) == 4 && !memcmp(output, "done", 4));

    /* The last allowed registration frame can complete the message. */
    for (int i = 1; i < KL_REGISTRATION_MAX_FRAMES; i++)
        assert(!kl_ws_send_frame(&client, WS_OP_PONG, NULL, 0));
    assert(!kl_ws_send_text(&client, "ok"));
    assert(kl_ws_recv_registration(&server, &op, output, 2) == 2 && op == WS_OP_TEXT);
    for (int i = 0; i < KL_REGISTRATION_MAX_FRAMES; i++)
        assert(!kl_ws_send_frame(&client, WS_OP_PONG, NULL, 0));
    assert(kl_ws_recv_registration(&server, &op, output, 2) < 0);

    const uint8_t over_capacity[] = {0x02, 1, 'x', 0x80, 2, 'y', 'z'};
    assert(write(server.fd, over_capacity, sizeof(over_capacity)) == sizeof(over_capacity));
    assert(kl_ws_recv_msg(&client, &op, output, 2) < 0);
    kl_ws_close(&client);
    kl_ws_close(&server);
}

static void test_nb_frames(void) {
    int fd[2], sz = 4096;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(kl_set_nonblocking(fd[0], true) == 0);
    assert(kl_set_nonblocking(fd[1], true) == 0);
    assert(setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0);
    assert(setsockopt(fd[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0);

    kl_ws_conn_t client = { .fd = fd[0], .is_client = true };
    kl_ws_conn_t server = { .fd = fd[1] };
    uint8_t payload[KL_MAX_WS_FRAME];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i * 7 + 3);

    /* Non-blocking send + receive of max-size frame across small socket buffers. */
    assert(kl_ws_nb_tx_begin(&client, WS_OP_BINARY, payload, sizeof(payload)) == 0);
    uint8_t op = 0;
    const uint8_t *rx_data = NULL;
    size_t rx_len = 0;
    bool got = false;
    while (!got || kl_ws_nb_tx_pending(&client)) {
        if (kl_ws_nb_tx_pending(&client)) assert(kl_ws_nb_tx_flush(&client) >= 0);
        if (!got) {
            int r = kl_ws_nb_recv(&server, &op, &rx_data, &rx_len);
            assert(r >= 0);
            if (r == 1) got = true;
        }
    }
    assert(got && op == WS_OP_BINARY && rx_len == sizeof(payload) && !memcmp(rx_data, payload, sizeof(payload)));

    /* Fragmented message with interleaved PING must stage auto-PONG and reassemble. */
    const uint8_t frags[] = {0x01, 1, 'h', 0x89, 2, 'p', 'i', 0x80, 1, 'i'};
    assert(write(server.fd, frags, sizeof(frags)) == (ssize_t)sizeof(frags));
    assert(kl_ws_nb_recv(&client, &op, &rx_data, &rx_len) == 1);
    assert(op == WS_OP_TEXT && rx_len == 2 && !memcmp(rx_data, "hi", 2));
    assert(client.rx.has_pong && client.rx.pong_len == 2 && !memcmp(client.rx.pong_buf, "pi", 2));

    /* Long runs of fragments yield to the event loop, retaining parser state. */
    uint8_t parts[2 * 100] = {0x02, 0};
    parts[sizeof(parts) - 2] = 0x80;
    assert(write(server.fd, parts, sizeof(parts)) == sizeof(parts));
    assert(!kl_ws_nb_recv(&client, &op, &rx_data, &rx_len) && client.rx.msg_started);
    int r;
    do {
        r = kl_ws_nb_recv(&client, &op, &rx_data, &rx_len);
    } while (r == 0);
    assert(r == 1 && op == WS_OP_BINARY && !rx_len);

    /* Yield between every byte of the extended length, mask, and body. */
    uint8_t partial[8 + 126] = {0x82, 0xfe, 0, 126, 3, 9, 17, 23};
    for (size_t i = 8; i < sizeof(partial); i++)
        partial[i] = payload[i - 8] ^ partial[4 + (i & 3)];
    for (size_t i = 0; i < sizeof(partial); i++) {
        assert(!kl_ws_nb_recv(&server, &op, &rx_data, &rx_len) && !server.rx.progressed);
        assert(write(client.fd, partial + i, 1) == 1);
        assert(kl_ws_nb_recv(&server, &op, &rx_data, &rx_len) == (i + 1 == sizeof(partial)));
        assert(server.rx.progressed);
    }
    assert(op == WS_OP_BINARY && rx_len == 126 && !memcmp(rx_data, payload, rx_len));

    /* CLOSE control frame returns -2 cleanly. */
    const uint8_t close_frame[] = {0x88, 0x00};
    assert(write(server.fd, close_frame, sizeof(close_frame)) == (ssize_t)sizeof(close_frame));
    assert(kl_ws_nb_recv(&client, &op, &rx_data, &rx_len) == -2);

    kl_ws_close(&client);
    kl_ws_close(&server);
}

typedef struct {
    pthread_t tid;
    kl_ws_conn_t conn;
} test_peer_t;

static int connect_peer(test_peer_t *peer, const kl_config_t *cfg, SSL_CTX *tls, const char *host) {
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    hub_client_t *c = calloc(1, sizeof(*c));
    assert(c);
    c->client_fd = fd[1];
    c->cfg = cfg;
    c->tls_ctx = tls;
    assert(pipe(c->wake_pipe) == 0);
    assert(kl_set_nonblocking(c->wake_pipe[0], true) == 0);
    assert(kl_set_nonblocking(c->wake_pipe[1], true) == 0);
    assert(pthread_mutex_init(&c->q_mu, NULL) == 0);
    assert(pthread_create(&peer->tid, NULL, hub_client_thread, c) == 0);

    kl_url_t url = {.use_tls = true, .port = 443};
    assert(kl_copy_setting(url.host, sizeof(url.host), host) == 0);
    assert(kl_copy_setting(url.path, sizeof(url.path), cfg->ws_path) == 0);
    return ws_connect_fd(&peer->conn, fd[0], &url, cfg, 3000);
}

static int expect_text(test_peer_t *peer, const char *expected) {
    uint8_t op, buf[256];
    int n = kl_ws_recv_msg(&peer->conn, &op, buf, sizeof(buf) - 1);
    assert(n > 0 && op == WS_OP_TEXT);
    buf[n] = 0;
    assert(strstr((char *)buf, expected));
    kl_control_t reply;
    assert(kl_control_parse((char *)buf, (size_t)n, &reply));
    if (reply.status && !strcmp(reply.status, "ok")) {
        assert(reply.version == 2 && reply.authenticated == 1);
    }
    return (reply.relay_probe == 1 ? 1 : 0) | (reply.stream_offsets == 1 ? 2 : 0) |
           (reply.slot_pressure == 1 ? 4 : 0);
}

static void register_peer(test_peer_t *peer, const char *role, const char *channel, const char *auth) {
    char req[256];
    snprintf(req, sizeof(req), "{\"action\":\"register\",\"version\":2,\"role\":\"%s\",\"channel\":\"%s\"%s%s%s}",
             role, channel, auth ? ",\"hub_auth\":\"" : "", auth ? auth : "", auth ? "\"" : "");
    assert(kl_ws_send_text(&peer->conn, req) == 0);
}

static void finish_peer(test_peer_t *peer) {
    kl_ws_close(&peer->conn);
    assert(pthread_join(peer->tid, NULL) == 0);
}

static void test_tls_hub(const char *cert, const char *key) {
    kl_config_t cfg;
    kl_config_init(&cfg);
    assert(kl_copy_setting(cfg.tls_cert, sizeof(cfg.tls_cert), cert) == 0);
    assert(kl_copy_setting(cfg.tls_key, sizeof(cfg.tls_key), key) == 0);
    assert(kl_channel_hash_hex("test channel", cfg.allowed_channel_ids[0]) == 0);
    cfg.allowed_token_count = 1;
    assert(!kl_set_hub_password(&cfg, "TLS test password"));
    SSL_CTX *tls = create_hub_tls_ctx(&cfg);
    assert(tls);

    test_peer_t recv_peer, send_peer, replacement;
    assert(connect_peer(&recv_peer, &cfg, tls, "incorrect.test") != 0);
    finish_peer(&recv_peer);
    assert(connect_peer(&recv_peer, &cfg, tls, "127.0.0.2") != 0);
    finish_peer(&recv_peer);
    assert(connect_peer(&recv_peer, &cfg, tls, "localhost") == 0);
    char hash[KL_CHAN_HASH_HEX_LEN + 1];
    assert(kl_channel_hash_hex("different channel", hash) == 0);
    register_peer(&recv_peer, "recv", hash, cfg.hub_auth);
    expect_text(&recv_peer, "\"code\":403");
    finish_peer(&recv_peer);

    memcpy(hash, cfg.allowed_channel_ids[0], sizeof(hash));
    /* Without a channel allowlist the Hub must still require a password. */
    cfg.allowed_token_count = 0;
    assert(connect_peer(&send_peer, &cfg, tls, "localhost") == 0);
    register_peer(&send_peer, "send", hash, NULL);
    expect_text(&send_peer, "\"code\":403");
    finish_peer(&send_peer);
    assert(!g_channels);
    assert(connect_peer(&send_peer, &cfg, tls, "localhost") == 0);
    register_peer(&send_peer, "send", hash, cfg.hub_auth);
    expect_text(&send_peer, "\"peer_online\":false");
    finish_peer(&send_peer);
    assert(!g_channels);

    cfg.allowed_token_count = 1;
    assert(connect_peer(&recv_peer, &cfg, tls, "127.0.0.1") == 0);
    assert(!kl_ws_send_frame(&recv_peer.conn, WS_OP_PING, NULL, 0));
    register_peer(&recv_peer, "recv", hash, cfg.hub_auth);
    expect_text(&recv_peer, "\"peer_online\":false");
    assert(connect_peer(&send_peer, &cfg, tls, "localhost") == 0);
    register_peer(&send_peer, "send", hash, cfg.hub_auth);
    expect_text(&send_peer, "\"peer_online\":true");
    expect_text(&recv_peer, "\"online\":true");
    uint8_t op, buf[64];
    assert(kl_ws_send_frame(&send_peer.conn, WS_OP_BINARY, (const uint8_t *)"hello", 5) == 0);
    assert(kl_ws_recv_msg(&recv_peer.conn, &op, buf, sizeof(buf)) == 5);
    assert(op == WS_OP_BINARY && !memcmp(buf, "hello", 5));

    /* Use an allowed v2 ID and correct password on the same path. Version
     * failures must leave the current pair intact, even for a replacement. */
    const char *invalid_headers[] = {
        "\"action\":\"subscribe\"", "\"action\":\"subscribe\",\"version\":2",
        "\"action\":\"register\"", "\"action\":\"register\",\"version\":1",
        "\"action\":\"register\",\"version\":3", "\"action\":\"register\",\"version\":\"2\"",
        "\"action\":\"register\",\"version\":2,\"version\":2"
    };
    for (size_t i = 0; i < sizeof(invalid_headers) / sizeof(invalid_headers[0]); i++) {
        char request[KL_REGISTRATION_MAX_BYTES + 1];
        snprintf(request, sizeof(request),
                 "{%s,\"role\":\"%s\",\"channel\":\"%s\",\"hub_auth\":\"%s\"}",
                 invalid_headers[i], i % 2 ? "recv" : "send", hash, cfg.hub_auth);
        assert(!connect_peer(&replacement, &cfg, tls, "localhost"));
        assert(!kl_ws_send_text(&replacement.conn, request));
        expect_text(&replacement, "\"code\":400");
        finish_peer(&replacement);
    }

    /* A denied registration must leave the established pair usable. */
    char wrong_auth[KL_HUB_AUTH_CAP];
    strcpy(wrong_auth, cfg.hub_auth);
    wrong_auth[0] = (wrong_auth[0] == 'A') ? 'B' : 'A';
    const char *bad_auth[] = {NULL, "", wrong_auth};
    for (size_t i = 0; i < sizeof(bad_auth) / sizeof(bad_auth[0]); i++) {
        assert(connect_peer(&replacement, &cfg, tls, "localhost") == 0);
        register_peer(&replacement, i % 2 ? "recv" : "send", hash, bad_auth[i]);
        expect_text(&replacement, "\"code\":403");
        finish_peer(&replacement);
    }
    assert(kl_ws_send_frame(&recv_peer.conn, WS_OP_BINARY, (const uint8_t *)"ok", 2) == 0);
    assert(kl_ws_recv_msg(&send_peer.conn, &op, buf, sizeof(buf)) == 2);
    assert(op == WS_OP_BINARY && !memcmp(buf, "ok", 2));

    assert(connect_peer(&replacement, &cfg, tls, "localhost") == 0);
    register_peer(&replacement, "send", hash, cfg.hub_auth);
    expect_text(&replacement, "\"peer_online\":false");
    assert(kl_ws_recv_msg(&recv_peer.conn, &op, buf, sizeof(buf)) < 0);
    assert(kl_ws_recv_msg(&send_peer.conn, &op, buf, sizeof(buf)) < 0);
    finish_peer(&recv_peer);
    finish_peer(&send_peer);
    finish_peer(&replacement);
    assert(!g_channels);
    /* Both agents must opt in. Check the reply and peer notification. */
    for (unsigned offers = 0; offers < 64; offers++) {
        test_peer_t *peers[] = {&recv_peer, &send_peer};
        for (unsigned i = 0; i < 2; i++) {
            char request[KL_REGISTRATION_MAX_BYTES + 1];
            assert(!connect_peer(peers[i], &cfg, tls, "localhost"));
            snprintf(request, sizeof(request),
                     "{\"action\":\"register\",\"version\":2,\"role\":\"%s\","
                     "\"channel\":\"%s\",\"hub_auth\":\"%s\"%s%s%s}",
                     i ? "send" : "recv", hash, cfg.hub_auth,
                     (offers & (1u << i)) ? ",\"relay_probe\":true" : "",
                     (offers & (4u << i)) ? ",\"stream_offsets\":true" : "",
                     (offers & (16u << i)) ? ",\"slot_pressure\":true" : "");
            assert(!kl_ws_send_text(&peers[i]->conn, request));
            if (!i) assert(expect_text(peers[i], "\"peer_online\":false") == 0);
        }
        int expected = ((offers & 3) == 3 ? 1 : 0) | ((offers & 12) == 12 ? 2 : 0) |
                       ((offers & 48) == 48 ? 4 : 0);
        assert(expect_text(&send_peer, "\"peer_online\":true") == expected);
        assert(expect_text(&recv_peer, "\"online\":true") == expected);
        finish_peer(&recv_peer);
        finish_peer(&send_peer);
        assert(!g_channels);
    }
    /* Hold the low-water latch as if the receiver were unable to drain.
     * The shortest supported agent watchdog fires after three seconds. */
    assert(!connect_peer(&recv_peer, &cfg, tls, "localhost"));
    register_peer(&recv_peer, "recv", hash, cfg.hub_auth);
    expect_text(&recv_peer, "\"peer_online\":false");
    assert(!connect_peer(&send_peer, &cfg, tls, "localhost"));
    register_peer(&send_peer, "send", hash, cfg.hub_auth);
    expect_text(&send_peer, "\"peer_online\":true");
    expect_text(&recv_peer, "\"online\":true");
    pthread_mutex_lock(&g_hub_mu);
    hub_client_t *sink = g_channels->receiver;
    pthread_mutex_lock(&sink->q_mu);
    sink->peer_waiting = true;
    pthread_mutex_unlock(&sink->q_mu);
    wake_client(g_channels->sender);
    pthread_mutex_unlock(&g_hub_mu);
    for (int i = 0; i < 2; i++) {
        int64_t start = kl_now_ms();
        expect_text(&send_peer, "\"type\":\"pong\"");
        assert(kl_now_ms() - start < 3000);
    }
    finish_peer(&recv_peer);
    finish_peer(&send_peer);
    assert(!g_channels);
    SSL_CTX_free(tls);
}

/* Exercise the actual queue limits, control priority and low-water wakeup. */
static void test_hub_backpressure(size_t len, int frames) {
    hub_client_t source = {0};
    hub_client_t *sink = calloc(1, sizeof(*sink));
    int fd[2], size = 4096;
    assert(sink && !g_channels);
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    assert(!setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    assert(!kl_set_nonblocking(fd[0], true) && !kl_set_nonblocking(fd[1], true));
    sink->conn.fd = fd[0];
    assert(!pthread_mutex_init(&sink->q_mu, NULL));
    assert(!pipe(source.wake_pipe) && !pipe(sink->wake_pipe));
    assert(!kl_set_nonblocking(sink->wake_pipe[1], true));
    assert(!kl_set_nonblocking(source.wake_pipe[0], true));
    hub_channel_t channel = {.sender = &source, .receiver = sink};
    g_channels = &channel;
    uint8_t data[KL_MAX_WS_FRAME] = {0};
    for (int i = 0; i < frames; i++) {
        assert(peer_has_room(&source));
        relay_frame(&source, data, len);
    }
    assert(!peer_has_room(&source) && sink->peer_waiting && !sink->closing);
    client_enqueue_ctrl(sink, "ok", true);
    assert(!hub_pump_tx(sink));
    assert(read(fd[1], data, 4) == 4 && !memcmp(data, "\x81\x02ok", 4));
    assert(sink->q_count < frames && sink->peer_waiting);
    assert(!peer_has_room(&source));
    assert(read(source.wake_pipe[0], data, 1) < 0 && errno == EAGAIN);
    while (sink->peer_waiting) {
        while (read(fd[1], data, sizeof(data)) > 0) {}
        assert(!hub_pump_tx(sink));
    }
    assert(sink->q_count <= KL_HUB_RESUME_FRAMES && sink->q_bytes <= KL_HUB_RESUME_BYTES);
    assert(read(source.wake_pipe[0], data, 1) == 1 && peer_has_room(&source));
    assert(!sink->closing);
    g_channels = NULL;
    kl_ws_close(&sink->conn);
    client_destroy(sink);
    close(fd[1]);
    close(source.wake_pipe[0]);
    close(source.wake_pipe[1]);
}

static int flush_agent_queue_test(agent_t *ag, kl_ws_conn_t *conn) {
    uint8_t drain[64];
    while (read(ag->wake_pipe[0], drain, sizeof(drain)) > 0) {}

    return agent_pump_tx(ag, conn);
}

static int next_command(agent_t *ag, kl_ws_conn_t *tx, kl_ws_conn_t *rx,
                        uint8_t *cmd, uint32_t *sid, uint8_t *data) {
    struct pollfd fds[] = {{ag->wake_pipe[0], POLLIN, 0}, {rx->fd, POLLIN, 0}};
    for (;;) {
        assert(poll(fds, 2, 3000) > 0);
        if (fds[0].revents & POLLIN) assert(flush_agent_queue_test(ag, tx) == 0);
        if (fds[1].revents & POLLIN) break;
    }
    uint8_t op, buf[KL_MAX_WS_FRAME];
    int n = kl_ws_recv_msg(rx, &op, buf, sizeof(buf));
    assert(n >= 0 && op == WS_OP_BINARY);
    return kl_frame_open(&ag->crypto, buf, (size_t)n, cmd, sid, data, KL_MAX_PAYLOAD);
}

static void feed_command(agent_t *ag, uint8_t cmd, uint32_t sid, const char *payload) {
    uint8_t buf[KL_MAX_WS_FRAME];
    int n = kl_frame_seal(&ag->crypto, cmd, sid, (const uint8_t *)payload, strlen(payload),
                          buf, sizeof(buf));
    assert(n > 0 && handle_mux_frame(ag, buf, (size_t)n) == 0);
}

static void wait_for_workers(agent_t *ag) {
    kl_workers_join(&ag->workers);
    assert(!ag->streams);
}

/* Give the authenticated dispatcher a live stream whose worker is parked. Its small kernel socket buffer cannot hold these frames. */
#define PAUSED_FRAMES 16
static kl_stream_t *make_local_stream(agent_t *ag, int app[2]) {
    int sndbuf = 4096;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, app));
    assert(!setsockopt(app[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)));
    assert(!kl_set_nonblocking(app[1], true));
    kl_stream_t *s = stream_create(ag, 0, app[1]);
    assert(s);
    s->open_ok = true;
    return s;
}

static void queue_paused_stream(agent_t *ag, kl_stream_t *s) {
    uint8_t frame[KL_MAX_WS_FRAME], data[KL_MAX_PAYLOAD];
    s->produced = s->consumed = UINT_MAX - 100;
    for (int i = 0; i < PAUSED_FRAMES; i++) {
        memset(data, i, sizeof(data));
        int n = kl_frame_seal(&ag->crypto, KL_CMD_DATA, s->id, data, sizeof(data), frame, sizeof(frame));
        assert(n > 0 && !handle_mux_frame(ag, frame, (size_t)n));
    }
    feed_command(ag, KL_CMD_EOF, s->id, "");
    assert(s->produced - s->consumed == PAUSED_FRAMES * KL_MAX_PAYLOAD);
}

typedef struct {
    agent_t *ag;
    kl_stream_t *stream;
    int gate[2];
} paused_pump_t;

static void *wait_to_pump(void *arg) {
    paused_pump_t *worker = arg;
    char signal_byte;
    assert(read(worker->gate[0], &signal_byte, 1) == 1);
    pump_stream(worker->ag, worker->stream, worker->stream->local_fd);
    return NULL;
}

static void *read_paused_stream(void *arg) {
    int fd = *(int *)arg;
    uint8_t data[KL_MAX_PAYLOAD];
    for (int i = 0; i < PAUSED_FRAMES; i++) {
        assert(recv(fd, data, sizeof(data), MSG_WAITALL) == sizeof(data));
        for (size_t j = 0; j < sizeof(data); j++) assert(data[j] == i);
    }
    assert(read(fd, data, 1) == 0);
    close(fd);
    return NULL;
}

static void test_capacity_policy(void) {
    kl_config_t cfg;
    kl_config_init(&cfg);
    assert(cfg.full_stall_sec == 120 && !cfg.local_stall_sec);
    int limit = cfg.full_stall_sec * 1000;
    stall_watch_t watch = {0};
    for (int t = 1000; t < 121000; t += 1000)
        assert(!write_still_blocked(&watch, 1000, t, limit));
    /* A single byte drained by the kernel restarts the entire grace period. */
    for (int t = 121000; t < 241000; t += 1000)
        assert(!write_still_blocked(&watch, 999, t, limit));
    assert(write_still_blocked(&watch, 999, 241000, limit));
    /* A suspended worker cannot vouch for an unobserved interval. */
    assert(!write_still_blocked(&watch, 999, 400000, limit));
    assert(!write_still_blocked(&watch, -1, 401000, limit));
    assert(!watch.blocked_since_ms);

    agent_t ag = {.mu = PTHREAD_MUTEX_INITIALIZER, .ws_connected = true, .peer_online = true};
    kl_stream_t streams[KL_MAX_WORKERS] = {0};
    for (int i = 0; i < KL_MAX_WORKERS; ++i) {
        atomic_init(&streams[i].closed, false);
        streams[i].id = i + 1;
        streams[i].open_ok = true;
        streams[i].next = ag.streams;
        ag.streams = &streams[i];
    }
    publish_stall(&ag, &streams[1], 100);
    publish_stall(&ag, &streams[2], 200);
    streams[0].open_ok = false;
    note_pressure(&ag, 0, 1000);
    assert(!reserve_reclaim(&ag, &streams[1], 1000));
    streams[0].open_ok = true;
    streams[0].closed = true;
    note_pressure(&ag, 0, 2000);
    assert(!reserve_reclaim(&ag, &streams[1], 2000));
    streams[0].closed = false;
    assert(!reserve_reclaim(&ag, &streams[1], 5000)); /* full without a refusal */
    note_pressure(&ag, KL_MAX_WORKERS - 1, 5000);
    assert(!ag.candidate); /* stale remote hint */
    note_pressure(&ag, KL_MAX_WORKERS, 6000);
    assert(ag.candidate == &streams[1]);
    assert(!reserve_reclaim(&ag, &streams[1], 7999));
    publish_stall(&ag, &streams[1], 0);
    note_pressure(&ag, KL_MAX_WORKERS, 8000);
    assert(!reserve_reclaim(&ag, &streams[1], 8000));
    assert(!reserve_reclaim(&ag, &streams[2], 8000)); /* no substitute */
    note_pressure(&ag, 0, 17000);
    assert(!reserve_reclaim(&ag, &streams[2], 28000)); /* expired */
    note_pressure(&ag, 0, 28000);
    assert(reserve_reclaim(&ag, &streams[2], 30000));
    assert(!reserve_reclaim(&ag, &streams[1], 30000));
    pthread_mutex_destroy(&ag.mu);
}

static void test_local_deadline(agent_t *ag, kl_config_t *cfg, kl_ws_conn_t *tx, kl_ws_conn_t *rx) {
    cfg->local_stall_sec = 1;
    int app[2];
    kl_stream_t *s = make_local_stream(ag, app);
    uint8_t data[KL_MAX_PAYLOAD] = {0};
    while (write(app[1], data, sizeof(data)) > 0) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    feed_command(ag, KL_CMD_DATA, s->id, "one queued frame");
    int64_t start = kl_now_ms();
    pump_stream(ag, s, app[1]);
    assert(kl_now_ms() - start >= 950 && s->closed && s->reset_on_close && !ag->session_failed);
    uint8_t cmd;
    uint32_t sid;
    assert(!next_command(ag, tx, rx, &cmd, &sid, data) && cmd == KL_CMD_CLOSE && sid == s->id);
    stream_release(ag, s);
    close(app[0]);
    cfg->local_stall_sec = 0;
}

static void feed_window(agent_t *ag, uint32_t sid, uint32_t delta) {
    uint8_t payload[4] = {
        (uint8_t)((delta >> 24) & 0xFF),
        (uint8_t)((delta >> 16) & 0xFF),
        (uint8_t)((delta >> 8)  & 0xFF),
        (uint8_t)(delta & 0xFF)
    };
    uint8_t buf[KL_MAX_WS_FRAME];
    int n = kl_frame_seal(&ag->crypto, KL_CMD_WINDOW, sid, payload, 4, buf, sizeof(buf));
    assert(n > 0 && handle_mux_frame(ag, buf, (size_t)n) == 0);
}

static void test_window_lifetime(agent_t *ag) {
    int app[2];
    uint8_t byte;
    kl_stream_t *s = make_local_stream(ag, app);
    assert(!agent_send_window(ag, s, 1));
    assert(ag->win_head == s);
    stream_release(ag, s);
    /* A queued credit must never delay FIN or hold a retired stream alive. */
    assert(!ag->win_head && !ag->win_tail);
    assert(recv(app[0], &byte, 1, MSG_DONTWAIT) == 0);
    close(app[0]);
}

static void expect_queued(agent_t *ag, uint8_t cmd, uint32_t id) {
    uint8_t wire[KL_MAX_WS_FRAME], payload[KL_MAX_PAYLOAD], op, actual;
    size_t len;
    uint32_t sid;
    assert(agent_pop_next_frame(ag, &op, wire, sizeof(wire), &len) == 1 && op == WS_OP_BINARY);
    int n = kl_frame_open(&ag->crypto, wire, len, &actual, &sid, payload, sizeof(payload));
    assert(n >= 0 && actual == cmd && sid == id);
    if (actual == KL_CMD_PROBE) {
        assert(ag->relay.probe == PROBE_WRITING);
        probe_flushed(&ag->relay, kl_now_ms());
    }
}

static void test_stream_offsets(agent_t *ag) {
    /* Feed real encrypted records back to the receiving dispatcher. */
    ag->stream_offsets = true;
    for (unsigned fault = 0; fault < 6; ++fault) {
        int app[2];
        kl_stream_t *s = make_local_stream(ag, app);
        if (!fault) {
            /* Cross the 4 GiB boundary in both directions. */
            s->sent_bytes = s->received_bytes = UINT32_MAX - 2;
        }
        assert(!send_record(ag, s, (const uint8_t *)"first", 5));
        assert(!send_record(ag, s, (const uint8_t *)"last", 4));
        assert(!send_record(ag, s, NULL, 0));
        uint8_t frames[3][KL_MAX_WS_FRAME], op;
        size_t len[3];
        for (int i = 0; i < 3; ++i) {
            assert(agent_pop_next_frame(ag, &op, frames[i], sizeof(frames[i]), &len[i]) == 1);
            assert(op == WS_OP_BINARY);
        }
        if (fault == 1) { /* Reordered, starting in the middle. */
            assert(!handle_mux_frame(ag, frames[1], len[1]));
            assert(s->produced == 0);
        } else {
            assert(!handle_mux_frame(ag, frames[0], len[0]));
            assert(s->produced == 5 && !memcmp(s->local_buf, "first", 5));
            switch (fault) {
                case 0:
                    assert(!handle_mux_frame(ag, frames[1], len[1]));
                    assert(!handle_mux_frame(ag, frames[2], len[2]));
                    assert(s->remote_eof && s->received_bytes == (uint64_t)UINT32_MAX + 7);
                    assert(s->produced == 9 && !memcmp(s->local_buf, "firstlast", 9));
                    assert(s->recv_window == KL_LOCAL_BUFFER_SIZE - 9);
                    break;
                case 2: /* Last block lost before a valid final count. */
                    assert(!handle_mux_frame(ag, frames[2], len[2]));
                    break;
                case 3: /* Duplicate data. */
                    assert(!handle_mux_frame(ag, frames[0], len[0]));
                    break;
                case 4:
                    feed_command(ag, KL_CMD_EOF, s->id, "");
                    break;
                case 5:
                    feed_command(ag, KL_CMD_DATA_AT, s->id, "short");
                    break;
            }
        }
        if (fault) {
            assert(s->closed && s->reset_on_close && !s->remote_eof && s->produced <= 5);
            expect_queued(ag, KL_CMD_CLOSE, s->id);
        }
        assert(!ag->session_failed);
        stream_release(ag, s);
        close(app[0]);
    }
    ag->stream_offsets = false;
}

static void test_blocked_probe(agent_t *ag) {
    int fd[2], size = 4096;
    uint8_t data[KL_MAX_PAYLOAD] = {0};
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    assert(!setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    assert(!kl_set_nonblocking(fd[0], true) && !kl_set_nonblocking(fd[1], true));
    kl_ws_conn_t conn = {.fd = fd[0], .is_client = true};
    while (write(fd[0], data, sizeof(data)) > 0) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    ag->relay = (relay_flow_t){.enabled = true, .probe = PROBE_DUE};
    bool failed;
    assert(agent_has_tx_work(ag, &conn, &failed) && !failed);
    assert(!agent_pump_tx(ag, &conn) && kl_ws_nb_tx_pending(&conn));
    assert(ag->relay.probe == PROBE_WRITING);
    assert(!ag->relay.outstanding && !ag->relay.last_progress_ms);
    assert(!relay_stalled(&ag->relay, 100000, 0, 3000, 90000));
    assert(accept_probe_ack(&ag->relay, 1, kl_now_ms()) < 0);
    while (read(fd[1], data, sizeof(data)) > 0) {}
    int64_t resume = kl_now_ms();
    assert(!agent_pump_tx(ag, &conn) && !kl_ws_nb_tx_pending(&conn));
    assert(ag->relay.probe == PROBE_IDLE && ag->relay.outstanding == 1);
    assert(ag->relay.last_progress_ms >= resume);
    feed_command(ag, KL_CMD_PROBE_ACK, 1, "");
    assert(!ag->relay.outstanding);
    kl_ws_close(&conn);
    close(fd[1]);
    clear_agent_queue(ag);
}

/* One 64 KiB batch takes more than three seconds at 16 KB/s. Verify both
 * deadlines without making the test wait for a real 90 second timeout. */
static void test_probe_deadlines(void) {
    relay_flow_t flow = {.enabled = true, .bytes_since_probe = KL_PROBE_INTERVAL_BYTES};
    probe_flushed(&flow, 1000);
    assert(!relay_stalled(&flow, 4000, 1000, 3000, 90000));
    assert(!relay_stalled(&flow, 90999, 1000, 3000, 90000));
    assert(relay_stalled(&flow, 91000, 90999, 3000, 90000));
    assert(!accept_probe_ack(&flow, 1, 92000));
    assert(!flow.pending_batch_bytes);

    probe_flushed(&flow, 93000);
    assert(!relay_stalled(&flow, 95999, 92000, 3000, 90000));
    assert(relay_stalled(&flow, 96000, 92000, 3000, 90000));
    assert(!relay_stalled(&flow, 96000, 95000, 3000, 90000));
    assert(relay_stalled(&flow, 183000, 182999, 3000, 90000));
    assert(!accept_probe_ack(&flow, 2, 184000));

    /* A heartbeat may follow a partial final batch. Half a batch gets
     * half the grace between the 3s and 90s deadlines. */
    flow.bytes_since_probe = KL_PROBE_INTERVAL_BYTES / 2;
    probe_flushed(&flow, 185000);
    assert(!relay_stalled(&flow, 231499, 184000, 3000, 90000));
    assert(relay_stalled(&flow, 231500, 184000, 3000, 90000));
    flow.bytes_since_probe = KL_PROBE_INTERVAL_BYTES + 1;
    probe_flushed(&flow, 232000);
    assert(!accept_probe_ack(&flow, 3, 233000));
    assert(!relay_stalled(&flow, 322999, 184000, 3000, 90000));
    assert(relay_stalled(&flow, 323000, 184000, 3000, 90000));
    assert(!accept_probe_ack(&flow, 4, 324000));
    assert(!flow.pending_batch_bytes);
}

static void wait_for_tx_pause(kl_stream_t *s) {
    int64_t deadline = kl_now_ms() + 2000;
    while (!s->tx_paused && kl_now_ms() < deadline) poll(NULL, 0, 1);
    assert(s->tx_paused);
}

static void test_full_duplex_queue(agent_t *ag, kl_ws_conn_t *tx, kl_ws_conn_t *rx) {
    int app[2];
    uint8_t cmd, data[KL_MAX_PAYLOAD] = {0};
    uint32_t id;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, app));
    assert(start_worker(ag, app[1], NULL));
    assert(!next_command(ag, tx, rx, &cmd, &id, data) && cmd == KL_CMD_OPEN);
    kl_stream_t *s = stream_find_ref(ag, id);
    assert(s);
    for (int i = 0; i < KL_AGENT_QUEUE_MAX; i++)
        assert(!agent_send_mux(ag, NULL, KL_CMD_DATA, 123, data, 1));
    feed_command(ag, KL_CMD_OPEN_OK, id, "");
    assert(write(app[0], "out", 3) == 3);
    assert(!shutdown(app[0], SHUT_WR));
    wait_for_tx_pause(s);

    /* With no room for another outgoing frame, this very same worker
     * must still write peer bytes to its application. */
    feed_command(ag, KL_CMD_DATA, id, "in");
    struct pollfd ready = {.fd = app[0], .events = POLLIN};
    assert(poll(&ready, 1, 2000) > 0);
    assert(recv(app[0], data, 2, MSG_WAITALL) == 2 && !memcmp(data, "in", 2));

    /* Free exactly one slot. DATA enters the FIFO and EOF must wait its turn,
     * even if the reverse direction finishes in the meantime. */
    expect_queued(ag, KL_CMD_DATA, 123);
    wait_for_tx_pause(s);
    feed_command(ag, KL_CMD_EOF, id, "");
    for (int i = 1; i < KL_AGENT_QUEUE_MAX; i++) expect_queued(ag, KL_CMD_DATA, 123);
    wait_for_workers(ag);
    assert(!s->reset_on_close && !s->tx_paused);
    stream_unref(s);
    assert(read(app[0], data, 1) == 0);
    close(app[0]);
    uint32_t got;
    assert(!flush_agent_queue_test(ag, tx));
    assert(next_command(ag, tx, rx, &cmd, &got, data) == 3 && got == id && cmd == KL_CMD_DATA);
    assert(!memcmp(data, "out", 3));
    assert(!next_command(ag, tx, rx, &cmd, &got, data) && got == id && cmd == KL_CMD_EOF);
    assert(!ag->q_count && !ag->tx_wait_head && !ag->tx_wait_tail);
}

static void test_waiting_writers(agent_t *ag) {
    int a[2], b[2];
    kl_stream_t *first = make_local_stream(ag, a);
    kl_stream_t *second = make_local_stream(ag, b);
    const uint8_t part = 'a';
    for (int i = 0; i < KL_AGENT_QUEUE_MAX; i++)
        assert(!agent_send_mux(ag, NULL, KL_CMD_DATA, 123, &part, 1));
    /* A split read can have two pending frames, but no further read. */
    for (int i = 0; i < 2; i++)
        assert(!agent_send_mux(ag, first, KL_CMD_DATA, first->id, &part, 1));
    assert(!agent_send_mux(ag, second, KL_CMD_DATA, second->id, &part, 1));
    assert(first->tx_paused && second->tx_paused && ag->q_count == KL_AGENT_QUEUE_MAX);
    feed_command(ag, KL_CMD_CLOSE, second->id, "");
    assert(!second->tx_paused && !second->deferred && ag->tx_wait_tail == first);
    expect_queued(ag, KL_CMD_DATA, 123);
    assert(first->tx_paused && first->deferred && !first->deferred->next);
    expect_queued(ag, KL_CMD_DATA, 123);
    assert(!first->tx_paused && !ag->tx_wait_head && !ag->tx_wait_tail);
    assert(!agent_send_mux(ag, first, KL_CMD_EOF, first->id, NULL, 0));
    assert(first->tx_paused);
    stream_close_all(ag);
    clear_agent_queue(ag);
    assert(!ag->tx_wait_head && !ag->tx_wait_tail && !ag->q_count && !first->deferred);
    stream_release(ag, first);
    stream_release(ag, second);
    close(a[0]);
    close(b[0]);
}

static void test_relay_flow(agent_t *ag) {
    uint8_t data[KL_MAX_PAYLOAD] = {0}, frame[KL_MAX_WS_FRAME];
    int n = kl_frame_seal(&ag->crypto, KL_CMD_SLOT_NEEDED, 1, NULL, 0, frame, sizeof(frame));
    assert(n > 0 && handle_mux_frame(ag, frame, (size_t)n) < 0); /* not negotiated */
    ag->slot_pressure = true;
    assert(ag->cfg->mode == KL_MODE_RECV && handle_mux_frame(ag, frame, (size_t)n) < 0);
    ag->ctrl_count = KL_AGENT_CTRL_MAX;
    assert(agent_send_mux(ag, NULL, KL_CMD_SLOT_NEEDED, 1, NULL, 0) < 0);
    assert(!ag->session_failed && !ag->ctrl_head);
    ag->ctrl_count = 0;
    ag->slot_pressure = false;
    n = kl_frame_seal(&ag->crypto, KL_CMD_PROBE, 1, NULL, 0, frame, sizeof(frame));
    assert(n > 0 && handle_mux_frame(ag, frame, (size_t)n) < 0); /* not negotiated */
    ag->relay.enabled = true;
    /* Withhold ACKs while alternating streams. A single credit pool bounds
     * the aggregate backlog, regardless of the number of busy streams. */
    for (unsigned i = 1; i <= KL_PROBE_LIMIT; i++) {
        for (unsigned j = 0; j < KL_PROBE_INTERVAL_BYTES / sizeof(data); j++) {
            uint32_t id = 1 + (j % 2);
            assert(!agent_send_mux(ag, NULL, KL_CMD_DATA, id, data, sizeof(data)));
            expect_queued(ag, KL_CMD_DATA, id);
        }
        expect_queued(ag, KL_CMD_PROBE, i);
    }
    assert(ag->relay.outstanding == KL_PROBE_LIMIT);
    for (int i = 0; i < KL_AGENT_QUEUE_MAX; i++)
        assert(!agent_send_mux(ag, NULL, KL_CMD_DATA, 1, data, 1));
    kl_ws_conn_t conn = {0};
    bool failed;
    assert(!agent_has_tx_work(ag, &conn, &failed) && !failed);
    uint8_t op;
    size_t len;
    assert(!agent_pop_next_frame(ag, &op, frame, sizeof(frame), &len));

    /* Neither direction may deadlock when both have exhausted credit. */
    int app[2];
    kl_stream_t *s = make_local_stream(ag, app);
    assert(!agent_send_window(ag, s, 1));
    feed_command(ag, KL_CMD_PROBE, 55, "");
    assert(!agent_send_mux(ag, s, KL_CMD_OPEN_OK, s->id, NULL, 0));
    expect_queued(ag, KL_CMD_PROBE_ACK, 55);
    expect_queued(ag, KL_CMD_OPEN_OK, s->id);
    expect_queued(ag, KL_CMD_WINDOW, s->id);
    assert(!agent_has_tx_work(ag, &conn, &failed) && !failed);
    int64_t now = ag->relay.last_progress_ms;
    assert(accept_probe_ack(&ag->relay, 2, now) < 0);
    assert(!accept_probe_ack(&ag->relay, 1, now));
    assert(accept_probe_ack(&ag->relay, 1, now) < 0);
    assert(agent_has_tx_work(ag, &conn, &failed) && !failed);
    expect_queued(ag, KL_CMD_DATA, 1);
    /* A slow ACK stream lowers the allowed backlog. */
    assert(!accept_probe_ack(&ag->relay, 2, now + 500));
    assert(!relay_has_room(&ag->relay));
    stream_release(ag, s);
    close(app[0]);
    clear_agent_queue(ag);
    assert(!ag->relay.enabled && !ag->relay.outstanding && !ag->relay.acked && !ag->q_head);
    ag->relay = (relay_flow_t){.enabled = true, .sent = UINT32_MAX, .acked = UINT32_MAX};
    for (unsigned i = 0; i < KL_PROBE_INTERVAL_FRAMES; i++) {
        assert(!agent_send_mux(ag, NULL, KL_CMD_DATA, 2, data, 1));
        expect_queued(ag, KL_CMD_DATA, 2);
    }
    expect_queued(ag, KL_CMD_PROBE, 1);
    feed_command(ag, KL_CMD_PROBE_ACK, 1, "");
    assert(!ag->relay.outstanding && ag->relay.acked == 1);
    clear_agent_queue(ag);
}

static void test_window_limits(agent_t *ag) {
    int app[2];
    kl_stream_t *s = make_local_stream(ag, app);
    uint8_t data[KL_MAX_PAYLOAD] = {0}, wire[KL_MAX_WS_FRAME];
    for (unsigned n = 0; n < KL_LOCAL_BUFFER_SIZE; n += sizeof(data)) {
        int len = kl_frame_seal(&ag->crypto, KL_CMD_DATA, s->id, data, sizeof(data), wire, sizeof(wire));
        assert(len > 0 && !handle_mux_frame(ag, wire, (size_t)len));
    }
    assert(!s->closed && s->produced == KL_LOCAL_BUFFER_SIZE);
    /* Local writes free buffer space before the peer receives more credit. */
    s->consumed = KL_MAX_PAYLOAD;
    assert(!agent_send_window(ag, s, KL_MAX_PAYLOAD));
    assert(!s->recv_window);
    int fd[2], size = 4096;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    kl_ws_conn_t blocked = {.fd = fd[0], .is_client = true};
    assert(!setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    assert(!kl_set_nonblocking(fd[0], true));
    while (write(fd[0], data, sizeof(data)) > 0) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    assert(!agent_pump_tx(ag, &blocked) && kl_ws_nb_tx_pending(&blocked));
    assert(!s->recv_window);
    feed_command(ag, KL_CMD_DATA, s->id, "x");
    assert(s->closed && s->reset_on_close && !ag->session_failed);
    stream_release(ag, s);
    close(app[0]);
    assert(!kl_set_nonblocking(fd[1], true));
    while (read(fd[1], data, sizeof(data)) > 0) {}
    assert(!agent_pump_tx(ag, &blocked) && !kl_ws_nb_tx_pending(&blocked));
    kl_ws_close(&blocked);
    close(fd[1]);
    clear_agent_queue(ag);

    /* A stream cannot complete before OPEN_OK or receive data after EOF. */
    for (int opened = 0; opened <= 1; opened++) {
        s = make_local_stream(ag, app);
        s->open_ok = opened;
        feed_command(ag, KL_CMD_EOF, s->id, "");
        if (opened) {
            assert(s->remote_eof && !s->closed);
            feed_command(ag, KL_CMD_DATA, s->id, "late");
        }
        assert(s->closed && s->reset_on_close && !s->produced && !ag->session_failed);
        stream_release(ag, s);
        close(app[0]);
        clear_agent_queue(ag);
    }

    const uint32_t invalid[] = {0, 1, UINT32_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        s = make_local_stream(ag, app);
        feed_window(ag, s->id, invalid[i]);
        assert(s->closed && s->reset_on_close && !ag->session_failed);
        stream_release(ag, s);
        close(app[0]);
        clear_agent_queue(ag);
    }
}

static void test_window_flow_control(agent_t *ag, kl_ws_conn_t *tx, kl_ws_conn_t *rx) {
    int app[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, app) == 0);
    assert(start_worker(ag, app[1], NULL));
    uint8_t cmd, data[KL_MAX_PAYLOAD];
    uint32_t sid, id;
    assert(next_command(ag, tx, rx, &cmd, &sid, data) == 0 && cmd == KL_CMD_OPEN);
    /* Constrain send_window to 16 bytes and write 64 bytes from the local app. */
    kl_stream_t *s = stream_find_ref(ag, sid);
    assert(s);
    atomic_store_explicit(&s->send_window, 16, memory_order_release);
    feed_command(ag, KL_CMD_OPEN_OK, sid, "");
    char msg[64];
    for (int i = 0; i < 64; i++) msg[i] = (char)('A' + (i % 26));
    assert(write(app[0], msg, sizeof(msg)) == (ssize_t)sizeof(msg));

    int n = next_command(ag, tx, rx, &cmd, &id, data);
    assert(n == 16 && cmd == KL_CMD_DATA && id == sid && !memcmp(data, msg, 16));
    assert(atomic_load_explicit(&s->send_window, memory_order_acquire) == 0);

    /* Grant 48 bytes of window credit -> remaining 48 bytes must arrive immediately. */
    feed_window(ag, sid, 48);
    n = next_command(ag, tx, rx, &cmd, &id, data);
    assert(n == 48 && cmd == KL_CMD_DATA && id == sid && !memcmp(data, msg + 16, 48));

    /* Send 512-byte medium payloads (may probabilistically split into 2 DATA frames)
     * and verify exact byte-for-byte reassembly and window accounting. */
    feed_window(ag, sid, 64);
    uint8_t med[512], reassembled[512];
    for (size_t i = 0; i < sizeof(med); i++) med[i] = (uint8_t)(i * 13 + 5);
    for (int round = 0; round < 8; round++) {
        feed_window(ag, sid, (uint32_t)sizeof(med));
        assert(write(app[0], med, sizeof(med)) == (ssize_t)sizeof(med));
        size_t got_med = 0;
        while (got_med < sizeof(med)) {
            int piece = next_command(ag, tx, rx, &cmd, &id, data);
            assert(piece > 0 && cmd == KL_CMD_DATA && id == sid);
            assert(got_med + (size_t)piece <= sizeof(med));
            memcpy(reassembled + got_med, data, (size_t)piece);
            got_med += (size_t)piece;
        }
        assert(!memcmp(med, reassembled, sizeof(med)));
    }

    /* Deliver KL_WINDOW_THRESH_MAX bytes inbound and verify KL_CMD_WINDOW is emitted. */
    uint8_t chunk[KL_MAX_PAYLOAD], frame[KL_MAX_WS_FRAME];
    memset(chunk, 0x5A, sizeof(chunk));
    unsigned fed = 0;
    while (fed < KL_WINDOW_THRESH_MAX) {
        int flen = kl_frame_seal(&ag->crypto, KL_CMD_DATA, sid, chunk, sizeof(chunk), frame, sizeof(frame));
        assert(flen > 0 && handle_mux_frame(ag, frame, (size_t)flen) == 0);
        fed += sizeof(chunk);
    }
    uint8_t drain[KL_MAX_PAYLOAD];
    unsigned got = 0;
    while (got < fed) {
        ssize_t r = recv(app[0], drain, sizeof(drain), 0);
        assert(r > 0);
        got += (unsigned)r;
    }
    n = next_command(ag, tx, rx, &cmd, &id, data);
    assert(n == 4 && cmd == KL_CMD_WINDOW && id == sid);
    uint32_t credit = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                      ((uint32_t)data[2] << 8)  | (uint32_t)data[3];
    assert(credit >= KL_WINDOW_THRESH_MIN && credit <= fed);

    /* Return credit for the final medium payload, then finish cleanly. */
    feed_window(ag, sid, 64);
    stream_unref(s);
    assert(shutdown(app[0], SHUT_WR) == 0);
    /* A final local write may race the first WINDOW and yield a second one. */
    while ((n = next_command(ag, tx, rx, &cmd, &id, data)) > 0) {
        assert(cmd == KL_CMD_WINDOW && id == sid && n == 4);
        uint32_t extra = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                         ((uint32_t)data[2] << 8) | data[3];
        assert(extra && extra <= fed - credit);
        credit += extra;
    }
    assert(n == 0 && cmd == KL_CMD_EOF && id == sid);
    feed_command(ag, KL_CMD_EOF, sid, "");
    assert(read(app[0], data, 1) == 0);
    close(app[0]);
    wait_for_workers(ag);
}

static void test_receiver_worker(bool test_isolation) {
    kl_config_t cfg;
    kl_config_init(&cfg);
    cfg.mode = KL_MODE_RECV;
    agent_t ag = {.cfg = &cfg, .ws_connected = true, .peer_online = true};
    assert(!kl_workers_init(&ag.workers));
    assert(!pthread_mutex_init(&ag.mu, NULL));
    assert(!pthread_cond_init(&ag.peer_cv, NULL));
    assert(pipe(ag.wake_pipe) == 0);
    assert(kl_set_nonblocking(ag.wake_pipe[0], true) == 0);
    assert(kl_set_nonblocking(ag.wake_pipe[1], true) == 0);
    assert(kl_crypto_init(&ag.crypto, "test secret", 192) == 0);
    int fd[2], app[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    kl_ws_conn_t tx = {.fd = fd[0], .is_client = true}, rx = {.fd = fd[1]};
    int paused_app[2];
    kl_stream_t *paused = NULL;
    paused_pump_t pump = {.ag = &ag};
    pthread_t parked;
    if (test_isolation) {
        paused = make_local_stream(&ag, paused_app);
        pump.stream = paused;
        assert(!pipe(pump.gate));
        assert(!pthread_create(&parked, NULL, wait_to_pump, &pump));
        queue_paused_stream(&ag, paused);
    }
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, app) == 0);
    assert(start_worker(&ag, app[1], NULL));
    uint8_t cmd, data[KL_MAX_PAYLOAD];
    uint32_t sid, id;
    assert(next_command(&ag, &tx, &rx, &cmd, &sid, data) == 0 && cmd == KL_CMD_OPEN);
    feed_command(&ag, KL_CMD_OPEN_OK, sid, "");
    assert(write(app[0], "abc", 3) == 3);
    assert(next_command(&ag, &tx, &rx, &cmd, &id, data) == 3 && cmd == KL_CMD_DATA && id == sid);
    assert(!memcmp(data, "abc", 3));
    feed_command(&ag, KL_CMD_DATA, sid, "reply");
    assert(recv(app[0], data, 5, MSG_WAITALL) == 5 && !memcmp(data, "reply", 5));
    bool half_closed = shutdown(app[0], SHUT_WR) == 0;
    if (!half_closed) {
        assert(errno == EPERM);
        puts("SKIP kernel half-close check: shutdown(2) is denied");
        close(app[0]);
    }
    assert(next_command(&ag, &tx, &rx, &cmd, &id, data) == 0 && cmd == KL_CMD_EOF && id == sid);
    if (half_closed) {
        feed_command(&ag, KL_CMD_DATA, sid, "late");
        assert(recv(app[0], data, 4, MSG_WAITALL) == 4 && !memcmp(data, "late", 4));
    }
    feed_command(&ag, KL_CMD_EOF, sid, "");
    kl_workers_join(&ag.workers);
    assert(ag.streams == paused);
    if (paused) {
        pthread_t reader;
        assert(!pthread_create(&reader, NULL, read_paused_stream, &paused_app[0]));
        assert(write(pump.gate[1], "x", 1) == 1);
        assert(!pthread_join(parked, NULL));
        close(pump.gate[0]);
        close(pump.gate[1]);
        assert(!pthread_join(reader, NULL));
        assert(paused->consumed == paused->produced && !paused->reset_on_close);
        /* Paused stream wrote PAUSED_FRAMES * 16 KiB = 256 KiB; with remote_eof already set,
         * no redundant WINDOW update is needed before EOF. */
        assert(!next_command(&ag, &tx, &rx, &cmd, &id, data) && cmd == KL_CMD_EOF && id == paused->id);
        stream_release(&ag, paused);
        test_window_lifetime(&ag);
        test_stream_offsets(&ag);
        test_blocked_probe(&ag);
        test_full_duplex_queue(&ag, &tx, &rx);
        test_waiting_writers(&ag);
        test_relay_flow(&ag);
        test_window_limits(&ag);
        test_window_flow_control(&ag, &tx, &rx);
        test_local_deadline(&ag, &cfg, &tx, &rx);
    }
    if (half_closed) {
        assert(read(app[0], data, 1) == 0);
        close(app[0]);
    }

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, app) == 0);
    assert(start_worker(&ag, app[1], NULL));
    assert(next_command(&ag, &tx, &rx, &cmd, &sid, data) == 0 && cmd == KL_CMD_OPEN);
    kl_stream_t *aborted = stream_find_ref(&ag, sid);
    assert(aborted);
    stream_close_all(&ag);
    wait_for_workers(&ag);
    assert(aborted->reset_on_close);
    stream_unref(aborted);
    assert(read(app[0], data, 1) == 0);
    close(app[0]);
    kl_ws_close(&tx);
    kl_ws_close(&rx);
    close(ag.wake_pipe[0]);
    close(ag.wake_pipe[1]);
    pthread_cond_destroy(&ag.peer_cv);
    pthread_mutex_destroy(&ag.workers.mu);
    pthread_mutex_destroy(&ag.mu);
}

static void test_addresses(void) {
    char host[256];
    uint16_t port;
    assert(kl_parse_hostport(":8080", host, sizeof(host), &port) == 0 && port == 8080);
    assert(!strcmp(host, "0.0.0.0"));
    assert(kl_parse_hostport("[::1]:443", host, sizeof(host), &port) == 0 && port == 443);
    assert(!strcmp(host, "::1"));
    assert(kl_parse_hostport("host:80extra", host, sizeof(host), &port) < 0);
    kl_url_t url;
    assert(kl_parse_url("wss://[::1]:443", &url) == 0 && !strcmp(url.path, "/"));
    assert(kl_parse_url("ws://localhost?q=1", &url) == 0 && !strcmp(url.path, "/?q=1"));
    assert(kl_parse_url("ws://[::1]junk/", &url) < 0);
    assert(kl_parse_url("ws://host:65536/", &url) < 0);
}

static void test_authenticated_frames(void) {
    kl_crypto_t sender, other;
    assert(kl_crypto_init(&sender, "frame test", KL_MAX_PADDING) == 0);
    /* Independent SHA-256 / HKDF test vector for the v2 domain labels. */
    assert(!strcmp(sender.channel_hash, "1d819f2065a11afefdcfc0ad750e754d6b8eb7630cc448acad0a828775fd723c"));
    static const uint8_t key[KL_KEY_LEN] = {
        0xf0, 0x97, 0xb9, 0x22, 0x5b, 0x54, 0xe4, 0xb0,
        0xdb, 0xdf, 0x12, 0x85, 0x38, 0x28, 0xad, 0xb6,
        0x56, 0x49, 0x0d, 0x6a, 0x6c, 0xe9, 0xf3, 0x29,
        0xf3, 0xcf, 0xeb, 0x2c, 0x93, 0xdb, 0xd5, 0x00
    };
    assert(!memcmp(sender.key, key, sizeof(key)));
    assert(kl_crypto_init(&other, "different key", 0) == 0);
    uint8_t input[KL_MAX_PAYLOAD], sealed[KL_MAX_WS_FRAME], output[KL_MAX_PAYLOAD];
    for (size_t i = 0; i < sizeof(input); i++) input[i] = (uint8_t)i;
    const size_t lengths[] = {0, 1, sizeof(input)};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        size_t len = lengths[i];
        int n = kl_frame_seal(&sender, KL_CMD_DATA, 7, input, len, sealed, sizeof(sealed));
        uint32_t sid = 0;
        uint8_t cmd = 0;
        assert(n > 0);
        assert(kl_frame_open(&sender, sealed, (size_t)n, &cmd, &sid, output, sizeof(output)) == (int)len);
        assert(cmd == KL_CMD_DATA && sid == 7 && !memcmp(input, output, len));
        memset(output, 0xa5, sizeof(output));
        cmd = 42;
        sid = 99;
        assert(kl_frame_open(&other, sealed, (size_t)n, &cmd, &sid, output, sizeof(output)) < 0);
        sealed[4 + KL_NONCE_LEN] ^= 1;
        assert(kl_frame_open(&sender, sealed, (size_t)n, &cmd, &sid, output, sizeof(output)) < 0);
        assert(cmd == 42 && sid == 99);
        for (size_t j = 0; j < sizeof(output); j++) assert(output[j] == 0xa5);
    }
}

static void test_control_messages(void) {
    char response[] = " { \"peer_online\" : true, \"status\" : \"ok\", \"ts\": 123 }\r\n";
    kl_control_t msg;
    assert(kl_control_parse(response, sizeof(response) - 1, &msg));
    assert(msg.version == -1);
    assert(msg.relay_probe == -1 && msg.stream_offsets == -1 && msg.slot_pressure == -1);
    assert(msg.status && !strcmp(msg.status, "ok") && msg.peer_online == 1 && msg.online == -1);

    const char *bad[] = {
        "{\"version\":true}", "{\"version\":-1}", "{\"version\":02}",
        "{\"version\":4294967298}", "{\"version\":2.0}", "{\"version\":2,\"version\":1}",
        "{\"online\":false,\"online\":true}", "{\"online\":\"false\"}",
        "{\"relay_probe\":1}", "{\"relay_probe\":true,\"relay_probe\":false}",
        "{\"stream_offsets\":0}", "{\"stream_offsets\":true,\"stream_offsets\":true}",
        "{\"slot_pressure\":1}", "{\"slot_pressure\":true,\"slot_pressure\":false}",
        "{\"type\":\"peer\"} extra", "{\"online\" false}", "{\"type\":\"peer\",}",
        "{\"status\":true}", "{\"role\":\"recv}", "{\"ts\":01}"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char input[128];
        strcpy(input, bad[i]);
        assert(!kl_control_parse(input, strlen(input), &msg));
    }
    char embedded_nul[] = "{\"status\":\"ok\"}\0tail";
    assert(!kl_control_parse(embedded_nul, sizeof(embedded_nul) - 1, &msg));
}

static void test_allowlist(void) {
    char path[] = "/tmp/kreamlink-allowlist-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    char first[65], second[65], unintended[65];
    assert(!kl_channel_hash_hex("test secret one", first));
    assert(!kl_channel_hash_hex("test secret two", second));
    assert(!kl_channel_hash_hex(second, unintended));
    assert(fprintf(f, "allowed_tokens:\n  - test secret one\n  - %s\n", second) > 0);
    assert(!fclose(f));
    kl_config_t cfg;
    kl_config_init(&cfg);
    assert(!kl_config_load_yaml(&cfg, path));
    assert(!unlink(path));
    assert(cfg.allowed_token_count == 2);
    assert(token_is_allowed(&cfg, first) && token_is_allowed(&cfg, second));
    assert(!token_is_allowed(&cfg, unintended));
}

static void test_write_deadline(void) {
    int fd[2], size = 4096;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    assert(!setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    char data[4096] = {0};
    assert(!kl_set_nonblocking(fd[0], true));
    while (write(fd[0], data, sizeof(data)) > 0) {}
    assert(errno == EWOULDBLOCK || errno == EAGAIN);
    int64_t start = kl_now_ms();
    assert(kl_tcp_write_all(fd[0], (const uint8_t *)data, sizeof(data), 100) < 0);
    assert(kl_now_ms() - start >= 90);
    close(fd[0]);
    close(fd[1]);
}

/* Use an actual loopback listener in the TCP suite, leaving the socketpair
 * tests usable on systems without permission to bind an Internet socket. */
static void test_accept_recovery(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(listener, 1) == 0 && kl_set_nonblocking(listener, true) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    assert(client >= 0 && connect(client, (struct sockaddr *)&addr, len) == 0);
    accept_failures = 2;
    int64_t start = kl_now_ms();
    int server = kl_tcp_accept(listener);
    assert(server >= 0 && accept_failures == 0 && kl_now_ms() - start >= 190);
    /* No new credit will arrive after the local application aborts. The
     * worker must report CLOSE even while it cannot read another byte. */
    agent_t ag = {.mu = PTHREAD_MUTEX_INITIALIZER,
                  .ws_connected = true, .peer_online = true};
    assert(!pipe(ag.wake_pipe));
    assert(!kl_set_nonblocking(server, true));
    kl_stream_t *s = stream_create(&ag, 0, server);
    assert(s);
    s->send_window = 0;
    reset_and_close_fd(client);
    pump_stream(&ag, s, server);
    assert(s->closed && s->reset_on_close && ag.ctrl_count == 1 && !ag.session_failed);
    stream_release(&ag, s);
    clear_agent_queue(&ag);

    /* The application has already read a valid prefix. Omit the last DATA
     * record and deliver its authenticated final count over the dispatcher. */
    client = socket(AF_INET, SOCK_STREAM, 0);
    assert(client >= 0 && !connect(client, (struct sockaddr *)&addr, len));
    server = kl_tcp_accept(listener);
    close(listener);
    assert(server >= 0 && !kl_set_nonblocking(server, true));
    assert(!kl_crypto_init(&ag.crypto, "test channel", 0));
    ag.stream_offsets = true;
    s = stream_create(&ag, 0, server);
    assert(s);
    s->open_ok = true;
    paused_pump_t pump = {.ag = &ag, .stream = s};
    pthread_t tid;
    assert(!pipe(pump.gate));
    assert(!pthread_create(&tid, NULL, wait_to_pump, &pump));
    assert(write(pump.gate[1], "x", 1) == 1);
    uint8_t data[] = {0,0,0,0,0,0,0,0,'a','b','c'}, final[] = {0,0,0,0,0,0,0,6};
    uint8_t frame[KL_MAX_WS_FRAME], got[3];
    int n = kl_frame_seal(&ag.crypto, KL_CMD_DATA_AT, s->id, data, sizeof(data), frame, sizeof(frame));
    assert(n > 0 && !handle_mux_frame(&ag, frame, (size_t)n));
    assert(recv(client, got, 3, MSG_WAITALL) == 3 && !memcmp(got, "abc", 3));
    n = kl_frame_seal(&ag.crypto, KL_CMD_EOF_AT, s->id, final, sizeof(final), frame, sizeof(frame));
    assert(n > 0 && !handle_mux_frame(&ag, frame, (size_t)n));
    assert(!pthread_join(tid, NULL));
    assert(s->reset_on_close && !s->remote_eof && !ag.session_failed);
    stream_release(&ag, s);
    assert(read(client, got, 1) == -1 && errno == ECONNRESET);
    close(client);
    close(pump.gate[0]);
    close(pump.gate[1]);
    clear_agent_queue(&ag);
    close(ag.wake_pipe[0]);
    close(ag.wake_pipe[1]);
    pthread_mutex_destroy(&ag.mu);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--test-isolation")) {
        signal(SIGPIPE, SIG_IGN);
        alarm(45);
        test_receiver_worker(true);
        puts("Paused worker, ordered half-close, counter wrap and stalled write deadline passed.");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--test-accept")) {
        alarm(5);
        test_accept_recovery();
        return 0;
    }
    assert(argc == 3);
    signal(SIGPIPE, SIG_IGN);
    alarm(45);
    kl_log_set_level(KL_LOG_ERROR);
    assert(next_heartbeat_delay_ms(120000) < KL_HUB_IDLE_TIMEOUT_MS);
    test_capacity_policy();
    test_authenticated_frames();
    test_control_messages();
    test_probe_deadlines();
    test_allowlist();
    test_write_deadline();
    test_addresses();
    test_frames();
    test_nb_frames();
    test_hub_backpressure(1, KL_HUB_QUEUE_FRAMES);
    test_hub_backpressure(KL_MAX_WS_FRAME, KL_HUB_QUEUE_BYTES / KL_MAX_WS_FRAME);
    test_tls_hub(argv[1], argv[2]);
    test_receiver_worker(false);
    puts("Frame, verified TLS, Hub pairing and receiver worker tests passed.");
    return 0;
}
