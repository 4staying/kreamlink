#include "kreamlink.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Bound the additional backlog ahead of a new stream on the local side. */
#define KL_AGENT_QUEUE_MAX      16
#define KL_AGENT_CTRL_MAX       1024
#define KL_PROBE_INTERVAL_BYTES (64u * 1024u)
#define KL_PROBE_INTERVAL_FRAMES 32u
#define KL_PROBE_LIMIT          32
#define KL_RELAY_TARGET_MS      400
#define KL_LOCAL_BUFFER_SIZE    (2u * 1024u * 1024u)
#define KL_WINDOW_THRESH_MIN    (192u * 1024u)
#define KL_WINDOW_THRESH_MAX    (512u * 1024u)
#define KL_DATA_CHUNK_MIN       4096u
#define KL_OFFSET_BYTES         8u
#define KL_PRESSURE_TTL_MS      10000
#define KL_RECLAIM_GRACE_MS     2000
_Static_assert((KL_LOCAL_BUFFER_SIZE & (KL_LOCAL_BUFFER_SIZE - 1)) == 0,
               "stream ring capacity must be a power of two");

static uint64_t fast_prng_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

static unsigned next_window_threshold(uint64_t *rng) {
    unsigned span = KL_WINDOW_THRESH_MAX - KL_WINDOW_THRESH_MIN + 1u;
    return KL_WINDOW_THRESH_MIN + (unsigned)(fast_prng_next(rng) % span);
}

static size_t next_data_chunk_cap(uint64_t *rng, int padding_max) {
    if (padding_max <= 0) return KL_MAX_PAYLOAD;
    size_t span = KL_MAX_PAYLOAD - KL_DATA_CHUNK_MIN + 1u;
    return KL_DATA_CHUNK_MIN + (size_t)(fast_prng_next(rng) % span);
}

typedef struct out_frame {
    uint8_t opcode;
    bool    is_ping;
    size_t  len;
    struct out_frame *next;
    uint8_t data[];
} out_frame_t;

typedef struct kl_stream {
    uint32_t id;
    int      local_fd;   /* Closed ONLY when refcount reaches 0 (prevents FD-reuse race) */
    bool     open_done;
    bool     open_ok;
    atomic_bool remote_eof;
    atomic_bool closed;
    bool reset_on_close;
    bool reclaiming; /* Protected by ag->mu until the worker retires. */
    int64_t blocked_since_ms; /* Published under ag->mu only after the stall threshold. */
    bool offsets; /* Fixed for the lifetime of this stream. */
    uint64_t sent_bytes;     /* Worker only */
    uint64_t received_bytes; /* Dispatcher only */
    /* Per-stream flow control: remaining bytes we are permitted to send. */
    atomic_uint send_window;
    /* Only the WS thread spends and replenishes advertised receive credit. */
    uint32_t recv_window;
    /* Coalesced outgoing KL_CMD_WINDOW credit (guarded by ag->mu). */
    uint32_t pending_window;
    bool     window_queued;
    struct kl_stream *win_next;
    /* When the shared FIFO fills, keep just the worker's current read here.
     * One read can produce two frames. Only tx_paused is read outside mu. */
    atomic_bool tx_paused;
    out_frame_t *deferred;
    struct kl_stream *tx_next;
    /* Only the WS thread publishes bytes; only the stream worker consumes them.
     * Unsigned subtraction gives the occupancy even across counter wrap. */
    atomic_uint produced;
    atomic_uint consumed;
    uint8_t *local_buf;
    int wake_pipe[2];
    atomic_uint refcount;
    pthread_cond_t open_cv;
    struct kl_stream *next;
} kl_stream_t;

/* Owned by the WS thread. Bound DATA already handed to the transport across
 * all streams, including the queues in front of and behind the Hub. */
typedef struct {
    bool enabled;
    enum { PROBE_IDLE, PROBE_DUE, PROBE_WRITING } probe;
    unsigned outstanding;
    size_t pending_batch_bytes;
    size_t bytes_since_probe;
    unsigned frames_since_probe;
    uint32_t sent, acked;
    int64_t last_progress_ms;
    int64_t ack_gap_ms;
} relay_flow_t;

typedef struct {
    const kl_config_t *cfg;
    kl_crypto_t crypto;

    pthread_mutex_t mu;
    pthread_cond_t  peer_cv;

    bool ws_connected;
    bool peer_online;
    bool stream_offsets;
    bool slot_pressure;
    bool session_failed;
    relay_flow_t relay;
    kl_workers_t workers;
    uint32_t next_stream_id;

    int wake_pipe[2];
    /* Priority control queue (ping, OPEN, OPEN_OK, OPEN_FAIL, CLOSE). */
    out_frame_t *ctrl_head;
    out_frame_t *ctrl_tail;
    int ctrl_count;
    bool ping_queued;
    /* Window queue borrows table entries under mu. Unlink before retiring a stream. */
    kl_stream_t *win_head;
    kl_stream_t *win_tail;
    kl_stream_t *tx_window; /* Borrowed under mu until the current frame flushes. */
    uint32_t tx_credit;    /* Only accessed by the WS thread. */
    /* Ordered per-session data queue (DATA and EOF). */
    out_frame_t *q_head;
    out_frame_t *q_tail;
    int q_count;
    kl_stream_t *tx_wait_head;
    kl_stream_t *tx_wait_tail;

    kl_stream_t *streams;
    /* A rejected open can nominate at most one worker. Borrowed under mu. */
    int64_t pressure_since_ms;
    kl_stream_t *candidate;
    bool listener_failed;
    int listen_fd; /* Permanent port-holding socket in RECV mode */
} agent_t;

/* Arm the socket before any application bytes can be forwarded. A process
 * killed mid-stream cannot run the normal error cleanup. Only disarm after
 * accepting the peer's EOF and writing every preceding byte. */
static int reset_on_drop(int fd, bool enabled) {
    struct linger policy = {.l_onoff = enabled, .l_linger = 0};
    return setsockopt(fd, SOL_SOCKET, SO_LINGER, &policy, sizeof(policy));
}

static void reset_and_close_fd(int fd) {
    if (fd < 0) return;
    reset_on_drop(fd, true);
    close(fd);
}

static void wake_fd(int fd) {
    uint8_t b = 1;
    ssize_t r;
    do {
        r = write(fd, &b, 1);
    } while (r < 0 && errno == EINTR);
}

/* ag->mu protects both the FIFO and its waiting producers. The waiting list
 * borrows stream table entries, just like the coalesced WINDOW queue. */
static void enqueue_data_locked(agent_t *ag, out_frame_t *f) {
    f->next = NULL;
    if (ag->q_tail) ag->q_tail->next = f;
    else ag->q_head = f;
    ag->q_tail = f;
    ag->q_count++;
}

static void unlink_writer_locked(agent_t *ag, kl_stream_t *s) {
    if (!s->tx_paused) return;
    kl_stream_t *prev = NULL;
    for (kl_stream_t *it = ag->tx_wait_head; it != s; it = it->tx_next)
        prev = it;
    if (prev) prev->tx_next = s->tx_next;
    else ag->tx_wait_head = s->tx_next;
    if (ag->tx_wait_tail == s) ag->tx_wait_tail = prev;
    s->tx_next = NULL;
    while (s->deferred) {
        out_frame_t *f = s->deferred;
        s->deferred = f->next;
        free(f);
    }
    atomic_store_explicit(&s->tx_paused, false, memory_order_release);
}

static void admit_writer_locked(agent_t *ag) {
    kl_stream_t *s = ag->tx_wait_head;
    if (!s) return;
    out_frame_t *f = s->deferred;
    s->deferred = f->next;
    enqueue_data_locked(ag, f);
    if (!s->deferred) {
        unlink_writer_locked(ag, s);
        wake_fd(s->wake_pipe[1]);
    }
}

/* ag->mu is held. A reset wakes both pre-open and established workers. */
static void stream_cancel_locked(agent_t *ag, kl_stream_t *s, bool reset) {
    s->reset_on_close |= reset;
    atomic_store_explicit(&s->closed, true, memory_order_release);
    pthread_cond_broadcast(&s->open_cv);
    unlink_writer_locked(ag, s);
    wake_fd(s->wake_pipe[1]);
}

/* Enqueue frame with true backpressure (never silently drops bytes mid-stream).
 * Control commands use the priority control queue; DATA/EOF preserve FIFO order.
 * Returns 0 on success, -1 if disconnected or stopped. */
static int agent_send_mux(agent_t *ag, kl_stream_t *stream, uint8_t cmd, uint32_t sid,
                          const uint8_t *data, size_t len) {
    uint8_t sealed[4 + KL_NONCE_LEN + KL_TAG_LEN + KL_MUX_HDR_LEN + KL_MAX_PAYLOAD + KL_MAX_PADDING];
    int n = kl_frame_seal(&ag->crypto, cmd, sid, data, len, sealed, sizeof(sealed));
    out_frame_t *f = NULL;
    if (n >= 0) {
        f = malloc(sizeof(*f) + (size_t)n);
        if (f) {
            f->opcode = WS_OP_BINARY;
            f->is_ping = false;
            f->len = (size_t)n;
            f->next = NULL;
            memcpy(f->data, sealed, f->len);
        }
    }

    bool is_ctrl = cmd != KL_CMD_DATA && cmd != KL_CMD_EOF &&
                   cmd != KL_CMD_DATA_AT && cmd != KL_CMD_EOF_AT;

    pthread_mutex_lock(&ag->mu);
    /* Always commit local reset on CLOSE even if the session is already tearing down. */
    if (cmd == KL_CMD_CLOSE && stream) {
        bool already_closed = atomic_load_explicit(&stream->closed, memory_order_acquire);
        stream_cancel_locked(ag, stream, true);
        if (already_closed || !ag->ws_connected || ag->session_failed || kl_stop_requested) {
            pthread_mutex_unlock(&ag->mu);
            free(f);
            return -1;
        }
    } else if (!ag->ws_connected || ag->session_failed ||
               (stream && atomic_load_explicit(&stream->closed, memory_order_acquire)) ||
               kl_stop_requested) {
        pthread_mutex_unlock(&ag->mu);
        free(f);
        return -1;
    }

    if (!f || (is_ctrl && ag->ctrl_count >= KL_AGENT_CTRL_MAX)) {
        /* A capacity hint is optional. Losing it must never cost the pair. */
        if (cmd != KL_CMD_SLOT_NEEDED) ag->session_failed = true;
        pthread_mutex_unlock(&ag->mu);
        free(f);
        wake_fd(ag->wake_pipe[1]);
        return -1;
    }

    if (is_ctrl) {
        if (ag->ctrl_tail) ag->ctrl_tail->next = f;
        else ag->ctrl_head = f;
        ag->ctrl_tail = f;
        ag->ctrl_count++;
    } else if (ag->q_count < KL_AGENT_QUEUE_MAX) {
        enqueue_data_locked(ag, f);
    } else {
        /* Block further local reads only. The worker must keep delivering
         * inbound data, credit updates, resets and half-closes. */
        if (!stream || (stream->deferred && stream->deferred->next)) {
            pthread_mutex_unlock(&ag->mu);
            free(f);
            return -1;
        }
        if (stream->deferred) {
            stream->deferred->next = f;
        } else {
            stream->deferred = f;
            atomic_store_explicit(&stream->tx_paused, true, memory_order_release);
            if (ag->tx_wait_tail) ag->tx_wait_tail->tx_next = stream;
            else ag->tx_wait_head = stream;
            ag->tx_wait_tail = stream;
        }
    }
    pthread_mutex_unlock(&ag->mu);
    wake_fd(ag->wake_pipe[1]);
    return 0;
}

static uint32_t next_probe_id(uint32_t id) {
    return id == UINT32_MAX ? 1 : id + 1;
}

/* Keep about one ACK interval plus 400 ms of traffic in flight. A fast path
 * can pipeline up to KL_PROBE_LIMIT batches. Keep two to observe ACK spacing
 * even on a slow link. Never gate control frames on transport credit. */
static bool relay_has_room(const relay_flow_t *flow) {
    if (flow->outstanding < 2) return true;
    return flow->outstanding < KL_PROBE_LIMIT &&
           flow->outstanding * flow->ack_gap_ms <= KL_RELAY_TARGET_MS;
}

static bool probe_batch_full(const relay_flow_t *flow) {
    return flow->bytes_since_probe >= KL_PROBE_INTERVAL_BYTES ||
           flow->frames_since_probe >= KL_PROBE_INTERVAL_FRAMES;
}

/* A heartbeat can flush a partial batch almost as large as a full one.
 * Scale its grace by wire bytes, up to the transport write deadline.
 * Idle probes get no grace from Hub pongs alone. */
static bool relay_stalled(const relay_flow_t *flow, int64_t now_ms, int64_t last_peer_ms,
                          int64_t dead_timeout_ms, int64_t write_timeout_ms) {
    if (!flow->outstanding) return false;
    int64_t timeout = write_timeout_ms;
    if (now_ms - last_peer_ms >= dead_timeout_ms &&
        flow->pending_batch_bytes < KL_PROBE_INTERVAL_BYTES) {
        int64_t grace = write_timeout_ms - dead_timeout_ms;
        timeout = dead_timeout_ms + grace * (int64_t)flow->pending_batch_bytes / KL_PROBE_INTERVAL_BYTES;
    }
    return now_ms - flow->last_progress_ms >= timeout;
}

static int accept_probe_ack(relay_flow_t *flow, uint32_t id, int64_t now_ms) {
    if (!flow->enabled || !flow->outstanding || id != next_probe_id(flow->acked)) return -1;
    if (flow->outstanding > 1) {
        int64_t gap = now_ms - flow->last_progress_ms;
        /* Smooth bursts of ACKs and ignore time between idle probes. */
        flow->ack_gap_ms = (3 * flow->ack_gap_ms + gap + 2) / 4;
    }
    flow->acked = id;
    flow->outstanding--;
    if (!flow->outstanding) flow->pending_batch_bytes = 0;
    flow->last_progress_ms = now_ms;
    return 0;
}

/* A queued or partially written probe is governed by the transport write
 * deadline. It cannot be acknowledged until the entire frame has left. */
static void probe_flushed(relay_flow_t *flow, int64_t now_ms) {
    if (!flow->outstanding) flow->last_progress_ms = now_ms;
    flow->outstanding++;
    /* Keep the largest batch until the outstanding probes drain. */
    if (flow->bytes_since_probe > flow->pending_batch_bytes)
        flow->pending_batch_bytes = flow->bytes_since_probe;
    flow->sent = next_probe_id(flow->sent);
    flow->probe = PROBE_IDLE;
    flow->bytes_since_probe = 0;
    flow->frames_since_probe = 0;
}

static int agent_send_ping(agent_t *ag, const char *ping) {
    size_t len = strlen(ping);
    out_frame_t *f = malloc(sizeof(*f) + len);
    if (!f) return -1;
    f->opcode = WS_OP_TEXT;
    f->is_ping = true;
    f->len = len;
    f->next = NULL;
    memcpy(f->data, ping, len);

    pthread_mutex_lock(&ag->mu);
    if (!ag->ws_connected || ag->session_failed || ag->ping_queued || kl_stop_requested) {
        pthread_mutex_unlock(&ag->mu);
        free(f);
        return 0;
    }
    if (ag->ctrl_count >= KL_AGENT_CTRL_MAX) {
        ag->session_failed = true;
        pthread_mutex_unlock(&ag->mu);
        free(f);
        return -1;
    }
    if (ag->ctrl_tail) ag->ctrl_tail->next = f;
    else ag->ctrl_head = f;
    ag->ctrl_tail = f;
    ag->ctrl_count++;
    ag->ping_queued = true;
    pthread_mutex_unlock(&ag->mu);
    wake_fd(ag->wake_pipe[1]);
    return 0;
}

static int agent_send_window(agent_t *ag, kl_stream_t *s, uint32_t delta) {
    if (!delta) return 0;
    pthread_mutex_lock(&ag->mu);
    if (!ag->ws_connected || ag->session_failed ||
        atomic_load_explicit(&s->closed, memory_order_acquire) || kl_stop_requested) {
        pthread_mutex_unlock(&ag->mu);
        return -1;
    }
    if (delta > KL_LOCAL_BUFFER_SIZE - s->pending_window) {
        pthread_mutex_unlock(&ag->mu);
        return -1;
    }
    s->pending_window += delta;
    if (!s->window_queued) {
        s->window_queued = true;
        s->win_next = NULL;
        if (ag->win_tail) ag->win_tail->win_next = s;
        else ag->win_head = s;
        ag->win_tail = s;
    }
    pthread_mutex_unlock(&ag->mu);
    wake_fd(ag->wake_pipe[1]);
    return 0;
}

/* The final owner closes the descriptors outside the session lock. */
static void stream_unref(kl_stream_t *s) {
    if (atomic_fetch_sub_explicit(&s->refcount, 1, memory_order_acq_rel) != 1) return;
    if (s->local_fd >= 0) {
        if (s->reset_on_close) reset_on_drop(s->local_fd, true);
        close(s->local_fd);
    }
    close(s->wake_pipe[0]);
    close(s->wake_pipe[1]);
    free(s->local_buf);
    pthread_cond_destroy(&s->open_cv);
    free(s);
}

static kl_stream_t *stream_create(agent_t *ag, uint32_t id, int local_fd) {
    kl_stream_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->local_fd = local_fd;
    atomic_init(&s->refcount, 2); /* 1 for table + 1 for caller */
    if (pthread_cond_init(&s->open_cv, NULL) != 0) {
        free(s);
        return NULL;
    }

    atomic_init(&s->remote_eof, false);
    atomic_init(&s->closed, false);
    atomic_init(&s->send_window, KL_LOCAL_BUFFER_SIZE);
    atomic_init(&s->tx_paused, false);
    s->recv_window = KL_LOCAL_BUFFER_SIZE;
    atomic_init(&s->produced, 0);
    atomic_init(&s->consumed, 0);
    if (pipe(s->wake_pipe) != 0) goto fail;
    if (kl_set_nonblocking(s->wake_pipe[0], true) != 0 ||
        kl_set_nonblocking(s->wake_pipe[1], true) != 0) goto fail_pipe;

    pthread_mutex_lock(&ag->mu);
    if (!ag->ws_connected || !ag->peer_online || kl_stop_requested) {
        pthread_mutex_unlock(&ag->mu);
        goto fail_pipe;
    }
    if (local_fd >= 0) {
        /* Keep zero reserved and skip live IDs if the counter wraps. */
        bool in_use;
        do {
            id = ++ag->next_stream_id;
            in_use = id == 0;
            for (kl_stream_t *it = ag->streams; it && !in_use; it = it->next)
                in_use = it->id == id;
        } while (in_use);
    }
    s->id = id;
    s->offsets = ag->stream_offsets;
    s->next = ag->streams;
    ag->streams = s;
    pthread_mutex_unlock(&ag->mu);
    return s;

fail_pipe:
    close(s->wake_pipe[0]);
    close(s->wake_pipe[1]);
fail:
    pthread_cond_destroy(&s->open_cv);
    free(s);
    return NULL;
}

static kl_stream_t *stream_find_ref(agent_t *ag, uint32_t id) {
    pthread_mutex_lock(&ag->mu);
    kl_stream_t *s = ag->streams;
    while (s) {
        if (s->id == id && !s->closed) {
            atomic_fetch_add_explicit(&s->refcount, 1, memory_order_relaxed);
            break;
        }
        s = s->next;
    }
    pthread_mutex_unlock(&ag->mu);
    return s;
}

/* ag->mu protects both the table and this list. No queued update owns an fd. */
static void unlink_window_locked(agent_t *ag, kl_stream_t *s) {
    if (!s->window_queued) return;
    kl_stream_t *prev = NULL;
    for (kl_stream_t *it = ag->win_head; it != s; it = it->win_next)
        prev = it;
    if (prev) prev->win_next = s->win_next;
    else ag->win_head = s->win_next;
    if (ag->win_tail == s) ag->win_tail = prev;
    s->win_next = NULL;
    s->window_queued = false;
    s->pending_window = 0;
}

static void stream_release(agent_t *ag, kl_stream_t *target) {
    pthread_mutex_lock(&ag->mu);
    kl_stream_t **pp = &ag->streams;
    while (*pp) {
        if (*pp == target) {
            ag->pressure_since_ms = 0;
            ag->candidate = NULL;
            unlink_window_locked(ag, target);
            unlink_writer_locked(ag, target);
            if (ag->tx_window == target) ag->tx_window = NULL;
            *pp = target->next;
            target->next = NULL;
            /* The worker still pins the stream while we drop the table reference. */
            atomic_fetch_sub_explicit(&target->refcount, 1, memory_order_relaxed);
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&ag->mu);
    stream_unref(target);
}

static void stream_close_all(agent_t *ag) {
    pthread_mutex_lock(&ag->mu);
    for (kl_stream_t *s = ag->streams; s; s = s->next)
        stream_cancel_locked(ag, s, true);
    pthread_mutex_unlock(&ag->mu);
}

/* The producer never waits for space or takes a lock owned by the writer.
 * A release-store publishes complete frames only. The worker keeps its share
 * of the buffer until write() has accepted the corresponding bytes. */
static bool queue_local_data(kl_stream_t *s, const uint8_t *data, unsigned len) {
    unsigned head = atomic_load_explicit(&s->produced, memory_order_relaxed);
    unsigned tail = atomic_load_explicit(&s->consumed, memory_order_acquire);
    if (len > s->recv_window || len > KL_LOCAL_BUFFER_SIZE - (head - tail)) return false;
    s->recv_window -= len;
    if (!s->local_buf) {
        s->local_buf = malloc(KL_LOCAL_BUFFER_SIZE);
        if (!s->local_buf) return false;
    }
    unsigned offset = head % KL_LOCAL_BUFFER_SIZE;
    unsigned first = KL_LOCAL_BUFFER_SIZE - offset;
    if (first > len) first = len;
    memcpy(s->local_buf + offset, data, first);
    memcpy(s->local_buf, data + first, len - first);
    atomic_store_explicit(&s->produced, head + len, memory_order_release);
    wake_fd(s->wake_pipe[1]);
    return true;
}

/* Called only after a refused Receiver connection, or its negotiated notice
 * on the Sender. Never evict just because the last free slot was used.
 * Prefer the longest locally blocked writer. If there is none, delegate
 * this decision once, so the same refusal cannot retire both directions. */
static void note_pressure(agent_t *ag, uint32_t sender_hint, int64_t now) {
    pthread_mutex_lock(&ag->mu);
    if (!ag->ws_connected || !ag->peer_online || ag->session_failed || kl_stop_requested ||
        (ag->pressure_since_ms && now - ag->pressure_since_ms < KL_PRESSURE_TTL_MS)) {
        pthread_mutex_unlock(&ag->mu);
        return;
    }
    unsigned live = 0;
    kl_stream_t *anchor = NULL, *oldest = NULL;
    for (kl_stream_t *it = ag->streams; it; it = it->next) {
        if (!it->open_ok || it->closed || it->reclaiming) continue;
        live++;
        if (!anchor || it->id > anchor->id) anchor = it;
        if (it->blocked_since_ms &&
            (!oldest || it->blocked_since_ms < oldest->blocked_since_ms)) oldest = it;
    }
    if (live != KL_MAX_WORKERS || !anchor || (sender_hint && sender_hint != anchor->id)) {
        pthread_mutex_unlock(&ag->mu);
        return;
    }
    ag->pressure_since_ms = now;
    ag->candidate = oldest;
    bool delegate = !sender_hint && !oldest && ag->slot_pressure;
    uint32_t candidate_id = oldest ? oldest->id : 0;
    if (delegate) atomic_fetch_add_explicit(&anchor->refcount, 1, memory_order_relaxed);
    pthread_mutex_unlock(&ag->mu);
    if (candidate_id) KL_DEBUG("Full pool: checking stalled stream #%u", candidate_id);
    else KL_DEBUG("Full pool: %s", delegate ? "notifying Sender" : "no local candidate");
    if (delegate) {
        agent_send_mux(ag, anchor, KL_CMD_SLOT_NEEDED, anchor->id, NULL, 0);
        stream_unref(anchor);
    }
}

/* Only the socket owner can confirm, after a fresh failed write. Any
 * retirement, progress, or loss of evidence cancels the nomination. */
static bool reserve_reclaim(agent_t *ag, kl_stream_t *s, int64_t now) {
    pthread_mutex_lock(&ag->mu);
    int64_t age = now - ag->pressure_since_ms;
    bool ok = ag->candidate == s && age >= KL_RECLAIM_GRACE_MS && age < KL_PRESSURE_TTL_MS &&
              ag->ws_connected && ag->peer_online && !ag->session_failed && !kl_stop_requested;
    if (ok) {
        unsigned live = 0;
        for (kl_stream_t *it = ag->streams; it; it = it->next)
            if (it->open_ok && !it->closed && !it->reclaiming) live++;
        ok = live == KL_MAX_WORKERS && !s->closed && !s->reclaiming;
    }
    if (ok) {
        s->reclaiming = true;
        ag->candidate = NULL;
    }
    pthread_mutex_unlock(&ag->mu);
    return ok;
}

/* A slowly draining kernel queue may not yet have woken POLLOUT. Never
 * treat an unavailable measurement as evidence that a socket is stuck. */
static int socket_bytes_queued(int fd) {
    int bytes;
#if defined(__APPLE__) && defined(SO_NWRITE)
    socklen_t len = sizeof(bytes);
    if (getsockopt(fd, SOL_SOCKET, SO_NWRITE, &bytes, &len) == 0) return bytes;
#elif defined(TIOCOUTQ)
    if (ioctl(fd, TIOCOUTQ, &bytes) == 0) return bytes;
#else
    (void)fd;
#endif
    return -1;
}

typedef struct {
    int64_t next_check_ms;
    int64_t blocked_since_ms;
    int queued;
    bool published;
} stall_watch_t;

/* Sample only after a second without progress, never on the fast path. */
static bool write_still_blocked(stall_watch_t *watch, int queued, int64_t now, int64_t limit_ms) {
    bool gap = watch->next_check_ms && now > watch->next_check_ms + 2000;
    watch->next_check_ms = now + 1000;
    if (gap || queued < 0 || !watch->blocked_since_ms || queued != watch->queued) {
        watch->blocked_since_ms = queued < 0 ? 0 : now;
        watch->queued = queued;
        return false;
    }
    return now - watch->blocked_since_ms >= limit_ms;
}

/* Only invoked when the sampled stall changes, never per data frame. */
static void publish_stall(agent_t *ag, kl_stream_t *s, int64_t since) {
    pthread_mutex_lock(&ag->mu);
    s->blocked_since_ms = since;
    if (ag->candidate == s) ag->candidate = NULL;
    pthread_mutex_unlock(&ag->mu);
}

/* Send the offset inside the authenticated payload. A separate command
 * prevents a mismatched peer from delivering metadata as application data. */
static int send_record(agent_t *ag, kl_stream_t *s, const uint8_t *data, size_t len) {
    if (!s->offsets)
        return agent_send_mux(ag, s, len ? KL_CMD_DATA : KL_CMD_EOF, s->id, data, len);
    uint8_t record[KL_MAX_PAYLOAD];
    if (len > sizeof(record) - KL_OFFSET_BYTES || len > UINT64_MAX - s->sent_bytes)
        return -1;
    for (unsigned i = 0; i < KL_OFFSET_BYTES; i++)
        record[i] = (uint8_t)(s->sent_bytes >> (56 - 8 * i));
    if (len) memcpy(record + KL_OFFSET_BYTES, data, len);
    int rc = agent_send_mux(ag, s, len ? KL_CMD_DATA_AT : KL_CMD_EOF_AT,
                            s->id, record, KL_OFFSET_BYTES + len);
    if (!rc) s->sent_bytes += len;
    return rc;
}

static void pump_stream(agent_t *ag, kl_stream_t *s, int fd) {
    bool read_eof = false, write_eof = false, clean_finish = false;
    bool saw_hangup = false;
    unsigned tail = atomic_load_explicit(&s->consumed, memory_order_relaxed);
    unsigned consumed_unacked = 0;
    uint64_t rng = 0;
    if (kl_random_bytes((uint8_t *)&rng, sizeof(rng)) != 0 || rng == 0)
        rng = ((uint64_t)kl_now_ms() << 17) ^ ((uint64_t)s->id * 0x9E3779B97F4A7C15ULL) ^ 1ULL;
    unsigned window_thresh = next_window_threshold(&rng);
    int64_t deadline = 0;
    int stall_ms = (ag->cfg && ag->cfg->local_stall_sec > 0)
                 ? ag->cfg->local_stall_sec * 1000 : 0;
    /* An explicit all-load deadline keeps its original semantics. */
    int full_ms = ag->cfg && !stall_ms ? ag->cfg->full_stall_sec * 1000 : 0;
    stall_watch_t watch = {0};
    uint8_t buf[KL_MAX_PAYLOAD];

    while (!kl_stop_requested && !atomic_load_explicit(&s->closed, memory_order_acquire)) {
        /* Read EOF before head: seeing EOF must also expose all preceding DATA. */
        bool eof = atomic_load_explicit(&s->remote_eof, memory_order_acquire);
        unsigned head = atomic_load_explicit(&s->produced, memory_order_acquire);
        unsigned pending = head - tail;
        bool tx_paused = atomic_load_explicit(&s->tx_paused, memory_order_acquire);
        if (eof && !pending) {
            if (!write_eof && reset_on_drop(fd, false) != 0) break;
            /* A deferred local EOF must enter the session FIFO before the
             * worker can retire its stream table entry. */
            if (read_eof && !tx_paused) {
                clean_finish = true;
                break;
            }
            if (!write_eof) {
                if (shutdown(fd, SHUT_WR) != 0) break;
                write_eof = true;
            }
        }

        int timeout = -1;
        if (pending && stall_ms > 0) {
            int64_t now = kl_now_ms();
            if (!deadline) deadline = now + stall_ms;
            timeout = deadline <= now ? 0 : (int)(deadline - now);
        } else {
            deadline = 0;
        }
        if (pending && full_ms > 0) {
            int64_t now = kl_now_ms();
            if (!watch.next_check_ms) watch.next_check_ms = now + 1000;
            timeout = now >= watch.next_check_ms ? 0 : (int)(watch.next_check_ms - now);
        }

        unsigned send_win = atomic_load_explicit(&s->send_window, memory_order_acquire);
        bool want_read = !read_eof && !tx_paused && send_win > 0;
        short events = (want_read ? POLLIN : 0) | (pending ? POLLOUT : 0);
        /* With no credit (or after a FIN) we cannot read even if data is
         * buffered. Darwin reports no events for an empty poll mask, even
         * on RST. Check SO_ERROR periodically without consuming any bytes. */
        if (!events) timeout = 500;
        struct pollfd fds[] = {
            /* Other kernels can report a reset immediately. Avoid spinning
             * on a persistent HUP until the worker has credit to drain it. */
            {.fd = events || !saw_hangup ? fd : -1, .events = events},
            {.fd = s->wake_pipe[0], .events = POLLIN}
        };
        int ready = poll(fds, 2, timeout);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[1].revents & POLLIN) {
            uint8_t signals[256];
            while (read(s->wake_pipe[0], signals, sizeof(signals)) > 0) {}
        }
        if (atomic_load_explicit(&s->closed, memory_order_acquire) || kl_stop_requested) break;
        if (fds[0].revents & (POLLNVAL | POLLERR)) break;
        if (fds[0].revents & POLLHUP) saw_hangup = true;
        if (!events || (fds[0].revents & POLLHUP)) {
            int error = 0;
            socklen_t len = sizeof(error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error) break;
        }
        bool check = pending && (full_ms > 0 || stall_ms > 0) && (!ready || timeout == 0);
        bool blocked = false;
        if (pending && (check || (fds[0].revents & (POLLOUT | POLLHUP)))) {
            unsigned offset = tail % KL_LOCAL_BUFFER_SIZE;
            unsigned chunk = KL_LOCAL_BUFFER_SIZE - offset;
            if (chunk > pending) chunk = pending;
            ssize_t n = write(fd, s->local_buf + offset, chunk);
            if (n > 0) {
                if (watch.published) publish_stall(ag, s, 0);
                watch = (stall_watch_t){0};
                tail += (unsigned)n;
                atomic_store_explicit(&s->consumed, tail, memory_order_release);
                consumed_unacked += (unsigned)n;
                deadline = ((unsigned)n == pending || stall_ms <= 0)
                         ? 0 : kl_now_ms() + stall_ms;
                if (!eof && consumed_unacked >= window_thresh) {
                    if (agent_send_window(ag, s, consumed_unacked) != 0) break;
                    consumed_unacked = 0;
                    window_thresh = next_window_threshold(&rng);
                }
            } else if (n < 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) {
                if (check && stall_ms > 0) {
                    KL_WARN("Stream #%u: local write stalled", s->id);
                    break;
                }
                blocked = check;
            } else if (n == 0 || errno != EINTR) {
                break;
            }
        }
        if (want_read && (fds[0].revents & (POLLIN | POLLHUP))) {
            size_t max_read = next_data_chunk_cap(&rng, ag->crypto.padding_max);
            if (s->offsets && max_read > KL_MAX_PAYLOAD - KL_OFFSET_BYTES)
                max_read = KL_MAX_PAYLOAD - KL_OFFSET_BYTES;
            if (send_win < max_read) max_read = send_win;
            ssize_t n = recv(fd, buf, max_read, 0);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                break;
            }
            /* Keep a working reverse direction, including a new half-close. */
            if (watch.published) publish_stall(ag, s, 0);
            watch = (stall_watch_t){0};
            blocked = false;
            if (n == 0) {
                read_eof = true;
                if (send_record(ag, s, NULL, 0) != 0) break;
            } else {
                size_t total = (size_t)n;
                atomic_fetch_sub_explicit(&s->send_window, (unsigned)total, memory_order_acq_rel);
                /* Probabilistically split medium frames (256..6144 B, covering inner TLS
                 * handshakes and HTTP headers) into two independently padded DATA frames
                 * so inner record lengths do not echo 1:1 on the outer TLS stream. */
                if (ag->crypto.padding_max > 0 && total >= 256 && total <= 6144 &&
                    (fast_prng_next(&rng) & 1ULL) == 0) {
                    const size_t min_part = 64;
                    size_t cut = min_part + (size_t)(fast_prng_next(&rng) % (total - 2 * min_part + 1));
                    if (send_record(ag, s, buf, cut) != 0) break;
                    if (send_record(ag, s, buf + cut, total - cut) != 0) break;
                } else {
                    if (send_record(ag, s, buf, total) != 0) break;
                }
            }
        }
        if (blocked) {
            int queued = socket_bytes_queued(fd);
            int64_t now = kl_now_ms();
            bool due = write_still_blocked(&watch, queued, now, full_ms);
            /* A momentary download pause must not hide an already stalled
             * upload or turn an earlier refusal into a future eviction. */
            if (due != watch.published) {
                publish_stall(ag, s, due ? watch.blocked_since_ms : 0);
                watch.published = due;
                if (due) KL_DEBUG("Stream #%u: stall threshold reached (%d bytes queued)", s->id, queued);
            }
            if (due && reserve_reclaim(ag, s, now)) {
                KL_WARN("Stream #%u: reclaiming stalled local writer after %ds at capacity (%d slots)",
                        s->id, full_ms / 1000, KL_MAX_WORKERS);
                break;
            }
        }
    }
    if (!clean_finish) {
        pthread_mutex_lock(&ag->mu);
        bool already_closed = atomic_load_explicit(&s->closed, memory_order_acquire);
        s->reset_on_close = true;
        pthread_mutex_unlock(&ag->mu);
        if (!already_closed && !kl_stop_requested)
            agent_send_mux(ag, s, KL_CMD_CLOSE, s->id, NULL, 0);
#if defined(__APPLE__) && defined(SO_NWRITE)
        /* Darwin can lose an abortive close while a reader is draining a
         * full TCP send buffer. Give already-written bytes a bounded chance
         * to drain before zero-linger close. Only this worker waits, never
         * the dispatcher or the final reference holder on another thread. */
        int64_t until = kl_now_ms() + 100;
        while (!write_eof && kl_now_ms() < until) {
            if (socket_bytes_queued(fd) <= 0) break;
            struct timespec delay = {.tv_nsec = 2000000};
            nanosleep(&delay, NULL);
        }
#endif
    }
}

/* ---------------- Receiver local stream worker (permanent port-holder) ---------------- */
typedef struct {
    agent_t *ag;
    int local_fd;
    kl_stream_t *stream;
} worker_arg_t;

static void recv_stream(agent_t *ag, int lfd) {
    if (reset_on_drop(lfd, true) != 0 || kl_set_nonblocking(lfd, true) != 0) {
        reset_and_close_fd(lfd);
        return;
    }
    kl_set_tcp_nodelay(lfd);

    /* Wait briefly if remote sender is temporarily reconnecting */
    pthread_mutex_lock(&ag->mu);
    if (!(ag->ws_connected && ag->peer_online) && ag->cfg->wait_peer_ms > 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        long add_ms = ag->cfg->wait_peer_ms;
        ts.tv_sec += add_ms / 1000;
        ts.tv_nsec += (add_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        while (!(ag->ws_connected && ag->peer_online) && !kl_stop_requested) {
            int rc = pthread_cond_timedwait(&ag->peer_cv, &ag->mu, &ts);
            if (rc != 0) break;
        }
    }

    if (!(ag->ws_connected && ag->peer_online) || kl_stop_requested) {
        pthread_mutex_unlock(&ag->mu);
        KL_WARN("Local connection closed: remote sender is offline (local port stays held)");
        reset_and_close_fd(lfd);
        return;
    }

    pthread_mutex_unlock(&ag->mu);

    kl_stream_t *s = stream_create(ag, 0, lfd);
    if (!s) {
        reset_and_close_fd(lfd);
        return;
    }

    uint32_t sid = s->id;
    KL_DEBUG("Stream #%u: opening tunnel to remote sender", sid);
    if (agent_send_mux(ag, s, KL_CMD_OPEN, sid, NULL, 0) != 0) {
        pthread_mutex_lock(&ag->mu);
        s->reset_on_close = true;
        pthread_mutex_unlock(&ag->mu);
        stream_release(ag, s);
        return;
    }

    /* Wait for Sender's OPEN_OK / OPEN_FAIL */
    pthread_mutex_lock(&ag->mu);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 10;
    while (!s->open_done && !s->closed && !kl_stop_requested) {
        int rc = pthread_cond_timedwait(&s->open_cv, &ag->mu, &ts);
        if (rc != 0) break;
    }
    bool closed = s->closed;
    bool replied = s->open_done;
    bool ok = s->open_ok && !closed;
    pthread_mutex_unlock(&ag->mu);

    if (!ok) {
        if (closed || kl_stop_requested)
            KL_DEBUG("Stream #%u: cancelled while opening", sid);
        else if (replied)
            KL_WARN("Stream #%u: Sender returned OPEN_FAIL (check target and worker capacity)", sid);
        else
            KL_WARN("Stream #%u: no OPEN reply from Sender within 10s", sid);
        agent_send_mux(ag, s, KL_CMD_CLOSE, sid, NULL, 0);
        stream_release(ag, s);
        return;
    }

    KL_DEBUG("Stream #%u: established", sid);
    pump_stream(ag, s, lfd);
    stream_release(ag, s);
    KL_DEBUG("Stream #%u: closed", sid);
}

static void send_stream(agent_t *ag, kl_stream_t *s);

static void *run_worker(void *arg) {
    worker_arg_t *work = arg;
    agent_t *ag = work->ag;
    if (work->stream) send_stream(ag, work->stream);
    else recv_stream(ag, work->local_fd);
    free(work);
    return NULL;
}

static bool start_worker(agent_t *ag, int fd, kl_stream_t *s) {
    worker_arg_t *work = malloc(sizeof(*work));
    if (!work) return false;
    *work = (worker_arg_t){ .ag = ag, .local_fd = fd, .stream = s };
    if (kl_stop_requested || !kl_workers_start(&ag->workers, run_worker, work)) {
        free(work);
        return false;
    }
    return true;
}

/* Permanent port-holding accept thread (runs for the entire lifetime of Receiver) */
static void *recv_listen_thread(void *arg) {
    agent_t *ag = (agent_t *)arg;
    while (!kl_stop_requested) {
        int lfd = kl_tcp_accept(ag->listen_fd);
        if (lfd < 0) {
            if (!kl_stop_requested) {
                ag->listener_failed = true;
                kl_stop_requested = 1;
            }
            break;
        }
        if (!start_worker(ag, lfd, NULL)) {
            reset_and_close_fd(lfd);
            note_pressure(ag, 0, kl_now_ms());
        }
    }
    return NULL;
}

/* ---------------- Sender on-demand target dialer ---------------- */
static void send_stream(agent_t *ag, kl_stream_t *s) {
    uint32_t sid = s->id;
    char host[256];
    uint16_t port = 0;
    int tfd = -1;
    if (kl_parse_hostport(ag->cfg->target_addr, host, sizeof(host), &port) == 0) {
        tfd = kl_tcp_connect(host, port, 5000);
    }

    if (tfd >= 0 && (reset_on_drop(tfd, true) != 0 || kl_set_nonblocking(tfd, true) != 0)) {
        reset_and_close_fd(tfd);
        tfd = -1;
    }
    if (tfd < 0) {
        KL_WARN("Stream #%u: failed to connect to target %s", sid, ag->cfg->target_addr);
        agent_send_mux(ag, s, KL_CMD_OPEN_FAIL, sid, NULL, 0);
        stream_release(ag, s);
        return;
    }

    pthread_mutex_lock(&ag->mu);
    bool aborted = s->closed;
    if (!aborted) {
        s->local_fd = tfd;
        s->open_done = true;
        s->open_ok = true;
    }
    pthread_mutex_unlock(&ag->mu);

    if (aborted) {
        reset_and_close_fd(tfd);
        stream_release(ag, s);
        return;
    }

    KL_DEBUG("Stream #%u: connected to target %s", sid, ag->cfg->target_addr);
    if (agent_send_mux(ag, s, KL_CMD_OPEN_OK, sid, NULL, 0) == 0) {
        pump_stream(ag, s, tfd);
    } else {
        pthread_mutex_lock(&ag->mu);
        s->reset_on_close = true;
        pthread_mutex_unlock(&ag->mu);
    }
    stream_release(ag, s);
    KL_DEBUG("Stream #%u: target connection closed", sid);
}

/* ---------------- Dispatch decrypted binary mux frame ---------------- */
static int handle_mux_frame(agent_t *ag, const uint8_t *raw, size_t raw_len) {
    uint8_t cmd = 0;
    uint32_t sid = 0;
    uint8_t plain[KL_MAX_PAYLOAD];

    int dlen = kl_frame_open(&ag->crypto, raw, raw_len, &cmd, &sid, plain, sizeof(plain));
    if (dlen < 0) {
        KL_WARN("Closing session after frame authentication failure");
        return -1;
    }

    if (!sid) return -1;
    if (cmd == KL_CMD_WINDOW) {
        if (dlen != 4) return -1;
    } else if (cmd != KL_CMD_DATA && cmd != KL_CMD_DATA_AT && cmd != KL_CMD_EOF_AT && dlen != 0) {
        return -1;
    }

    switch (cmd) {
        case KL_CMD_OPEN: {
            if (ag->cfg->mode != KL_MODE_SEND) return 0;
            kl_stream_t *s = stream_find_ref(ag, sid);
            if (s) {
                stream_unref(s);
                return 0;
            }
            s = stream_create(ag, sid, -1);
            if (!s) {
                KL_WARN("Stream #%u: unable to allocate Sender stream", sid);
                agent_send_mux(ag, s, KL_CMD_OPEN_FAIL, sid, NULL, 0);
                return 0;
            }
            if (!start_worker(ag, -1, s)) {
                KL_WARN("Stream #%u: no Sender worker available (limit %d)", sid, KL_MAX_WORKERS);
                agent_send_mux(ag, s, KL_CMD_OPEN_FAIL, sid, NULL, 0);
                stream_release(ag, s);
            }
            break;
        }
        case KL_CMD_OPEN_OK:
        case KL_CMD_OPEN_FAIL: {
            kl_stream_t *s = stream_find_ref(ag, sid);
            if (!s) return 0;
            pthread_mutex_lock(&ag->mu);
            if (ag->cfg->mode == KL_MODE_RECV && !s->open_done) {
                s->open_done = true;
                s->open_ok = (cmd == KL_CMD_OPEN_OK);
            }
            pthread_cond_broadcast(&s->open_cv);
            pthread_mutex_unlock(&ag->mu);
            stream_unref(s);
            break;
        }
        case KL_CMD_DATA:
        case KL_CMD_EOF:
        case KL_CMD_DATA_AT:
        case KL_CMD_EOF_AT: {
            kl_stream_t *s = stream_find_ref(ag, sid);
            if (!s) return 0;
            pthread_mutex_lock(&ag->mu);
            bool deliver = s->open_ok && !s->closed && !s->remote_eof;
            pthread_mutex_unlock(&ag->mu);
            bool positioned = cmd == KL_CMD_DATA_AT || cmd == KL_CMD_EOF_AT;
            bool eof = cmd == KL_CMD_EOF || cmd == KL_CMD_EOF_AT;
            const uint8_t *payload = plain;
            size_t length = (size_t)dlen;
            bool valid = positioned == s->offsets;
            if (positioned && valid) {
                valid = eof ? length == KL_OFFSET_BYTES : length > KL_OFFSET_BYTES;
                if (valid) {
                    uint64_t offset = 0;
                    for (unsigned i = 0; i < KL_OFFSET_BYTES; i++)
                        offset = (offset << 8) | plain[i];
                    payload += KL_OFFSET_BYTES;
                    length -= KL_OFFSET_BYTES;
                    valid = offset == s->received_bytes && length <= UINT64_MAX - offset;
                }
            }
            if (!deliver || !valid) {
                /* Never silently discard bytes or accept a premature clean EOF. */
                if (!valid) KL_WARN("Stream #%u: invalid record or byte offset, resetting", sid);
                agent_send_mux(ag, s, KL_CMD_CLOSE, sid, NULL, 0);
            } else if (eof) {
                atomic_store_explicit(&s->remote_eof, true, memory_order_release);
                wake_fd(s->wake_pipe[1]);
            } else if (length && !queue_local_data(s, payload, (unsigned)length)) {
                KL_WARN("Stream #%u: local write buffer unavailable or full, or credit exceeded", sid);
                agent_send_mux(ag, s, KL_CMD_CLOSE, sid, NULL, 0);
            } else if (positioned) {
                s->received_bytes += length;
            }
            stream_unref(s);
            break;
        }
        case KL_CMD_CLOSE: {
            kl_stream_t *s = stream_find_ref(ag, sid);
            if (!s) return 0;
            pthread_mutex_lock(&ag->mu);
            stream_cancel_locked(ag, s, true);
            pthread_mutex_unlock(&ag->mu);
            stream_unref(s);
            break;
        }
        case KL_CMD_SLOT_NEEDED:
            if (!ag->slot_pressure || ag->cfg->mode != KL_MODE_SEND) return -1;
            note_pressure(ag, sid, kl_now_ms());
            break;
        case KL_CMD_PROBE:
            if (!ag->relay.enabled) return -1;
            return agent_send_mux(ag, NULL, KL_CMD_PROBE_ACK, sid, NULL, 0);
        case KL_CMD_PROBE_ACK:
            return accept_probe_ack(&ag->relay, sid, kl_now_ms());
        case KL_CMD_WINDOW: {
            uint32_t delta = ((uint32_t)plain[0] << 24) |
                             ((uint32_t)plain[1] << 16) |
                             ((uint32_t)plain[2] << 8)  |
                             (uint32_t)plain[3];
            kl_stream_t *s = stream_find_ref(ag, sid);
            if (!s) return 0;
            unsigned cur = atomic_load_explicit(&s->send_window, memory_order_acquire);
            if (!delta || delta > KL_LOCAL_BUFFER_SIZE || cur > KL_LOCAL_BUFFER_SIZE - delta) {
                KL_WARN("Stream #%u: invalid window credit %u (current %u)", sid, delta, cur);
                agent_send_mux(ag, s, KL_CMD_CLOSE, sid, NULL, 0);
                stream_unref(s);
                return 0;
            }
            atomic_fetch_add_explicit(&s->send_window, delta, memory_order_acq_rel);
            wake_fd(s->wake_pipe[1]);
            stream_unref(s);
            break;
        }
        default:
            return -1;
    }
    return 0;
}

/* Send a due probe before starting another batch. All control frames bypass
 * the DATA gate. Return 1 for a frame, 0 for no sendable work, -1 on error. */
static int agent_pop_next_frame(agent_t *ag, uint8_t *opcode_out,
                                uint8_t *buf_out, size_t buf_cap, size_t *len_out) {
    for (;;) {
        pthread_mutex_lock(&ag->mu);
        if (ag->session_failed) {
            pthread_mutex_unlock(&ag->mu);
            return -1;
        }

        if (ag->relay.probe == PROBE_DUE) {
            pthread_mutex_unlock(&ag->mu);
            int n = kl_frame_seal(&ag->crypto, KL_CMD_PROBE, next_probe_id(ag->relay.sent),
                                  NULL, 0, buf_out, buf_cap);
            if (n < 0) return -1;
            ag->relay.probe = PROBE_WRITING;
            *opcode_out = WS_OP_BINARY;
            *len_out = (size_t)n;
            return 1;
        }

        if (ag->ctrl_head) {
            out_frame_t *f = ag->ctrl_head;
            ag->ctrl_head = f->next;
            if (!ag->ctrl_head) ag->ctrl_tail = NULL;
            ag->ctrl_count--;
            if (f->is_ping) ag->ping_queued = false;
            pthread_mutex_unlock(&ag->mu);
            if (f->len > buf_cap) {
                free(f);
                return -1;
            }
            *opcode_out = f->opcode;
            *len_out = f->len;
            if (f->len) memcpy(buf_out, f->data, f->len);
            free(f);
            return 1;
        }

        if (ag->win_head) {
            kl_stream_t *s = ag->win_head;
            uint32_t delta = s->pending_window;
            uint32_t sid = s->id;
            unlink_window_locked(ag, s);
            bool ok = !s->closed && !s->remote_eof && delta > 0;
            if (ok) {
                ag->tx_window = s;
                ag->tx_credit = delta;
            }
            pthread_mutex_unlock(&ag->mu);
            if (!ok) continue;

            uint8_t payload[4] = {
                (uint8_t)((delta >> 24) & 0xFF),
                (uint8_t)((delta >> 16) & 0xFF),
                (uint8_t)((delta >> 8)  & 0xFF),
                (uint8_t)(delta & 0xFF)
            };
            int n = kl_frame_seal(&ag->crypto, KL_CMD_WINDOW, sid, payload, 4, buf_out, buf_cap);
            if (n < 0) return -1;
            *opcode_out = WS_OP_BINARY;
            *len_out = (size_t)n;
            return 1;
        }

        if (ag->q_head && relay_has_room(&ag->relay)) {
            out_frame_t *f = ag->q_head;
            ag->q_head = f->next;
            if (!ag->q_head) ag->q_tail = NULL;
            ag->q_count--;
            admit_writer_locked(ag);
            pthread_mutex_unlock(&ag->mu);
            if (f->len > buf_cap) {
                free(f);
                return -1;
            }
            *opcode_out = f->opcode;
            *len_out = f->len;
            if (f->len) memcpy(buf_out, f->data, f->len);
            free(f);
            if (ag->relay.enabled) {
                ag->relay.bytes_since_probe += *len_out;
                ag->relay.frames_since_probe++;
                /* Short writes can fill the Hub's frame limit well before
                 * they reach its byte limit, especially without padding. */
                if (probe_batch_full(&ag->relay))
                    ag->relay.probe = PROBE_DUE;
            }
            return 1;
        }

        pthread_mutex_unlock(&ag->mu);
        return 0;
    }
}

static bool agent_has_tx_work(agent_t *ag, const kl_ws_conn_t *conn, bool *failed_out) {
    pthread_mutex_lock(&ag->mu);
    *failed_out = ag->session_failed;
    bool queued = ag->relay.probe == PROBE_DUE || ag->ctrl_head || ag->win_head ||
                  (ag->q_head && relay_has_room(&ag->relay));
    pthread_mutex_unlock(&ag->mu);
    return queued || kl_ws_nb_tx_pending(conn) || conn->rx.has_pong;
}

static int agent_pump_tx(agent_t *ag, kl_ws_conn_t *conn) {
    uint8_t wire[KL_MAX_WS_FRAME];
    for (unsigned batch = 0; batch < 32; batch++) {
        if (!kl_ws_nb_tx_pending(conn)) {
            if (conn->rx.has_pong) {
                conn->rx.has_pong = false;
                if (kl_ws_nb_tx_begin(conn, WS_OP_PONG,
                                      conn->rx.pong_buf, conn->rx.pong_len) != 0)
                    return -1;
            } else {
                uint8_t op = 0;
                size_t len = 0;
                int popped = agent_pop_next_frame(ag, &op, wire, sizeof(wire), &len);
                if (popped <= 0) return popped;
                if (kl_ws_nb_tx_begin(conn, op, wire, len) != 0) return -1;
            }
        }
        int r = kl_ws_nb_tx_flush(conn);
        if (r <= 0) return r;
        if (ag->relay.probe == PROBE_WRITING)
            probe_flushed(&ag->relay, kl_now_ms());
        /* A partial WINDOW cannot grant credit while inbound DATA is still
         * being dispatched. The stream may retire during a blocked write. */
        if (ag->tx_credit) {
            pthread_mutex_lock(&ag->mu);
            if (ag->tx_window) ag->tx_window->recv_window += ag->tx_credit;
            ag->tx_window = NULL;
            ag->tx_credit = 0;
            pthread_mutex_unlock(&ag->mu);
        }
    }
    return 0;
}

static void clear_agent_queue(agent_t *ag) {
    pthread_mutex_lock(&ag->mu);
    out_frame_t *cf = ag->ctrl_head;
    ag->ctrl_head = ag->ctrl_tail = NULL;
    ag->ctrl_count = 0;
    ag->ping_queued = false;

    out_frame_t *df = ag->q_head;
    ag->q_head = ag->q_tail = NULL;
    ag->q_count = 0;

    ag->tx_window = NULL;
    ag->tx_credit = 0;
    ag->relay = (relay_flow_t){0};
    ag->stream_offsets = false;
    ag->slot_pressure = false;
    ag->pressure_since_ms = 0;
    ag->candidate = NULL;
    while (ag->win_head) unlink_window_locked(ag, ag->win_head);
    while (ag->tx_wait_head) unlink_writer_locked(ag, ag->tx_wait_head);
    pthread_mutex_unlock(&ag->mu);

    while (cf) {
        out_frame_t *nx = cf->next;
        free(cf);
        cf = nx;
    }
    while (df) {
        out_frame_t *nx = df->next;
        free(df);
        df = nx;
    }
}

static int64_t next_heartbeat_delay_ms(int64_t base_ms) {
    uint8_t r = 128;
    (void)kl_random_bytes(&r, 1);
    /* Apply +-25% jitter so heartbeats never form a fixed-period beacon. */
    int64_t jitter = ((int64_t)r - 128) * (base_ms / 4) / 128;
    int64_t delay = base_ms + jitter;
    /* Allow margin for scheduling and transport before the Hub expires us. */
    if (delay > KL_HUB_IDLE_TIMEOUT_MS - 10000) return KL_HUB_IDLE_TIMEOUT_MS - 10000;
    return delay < 250 ? 250 : delay;
}

static void format_agent_ping(char *out, size_t out_sz) {
    uint8_t n = 4;
    (void)kl_random_bytes(&n, 1);
    size_t id_bytes = 2 + (n % 11); /* 4..24 random hex chars */
    char id_hex[32] = {0};
    if (kl_random_hex(id_hex, id_bytes) != 0) {
        snprintf(out, out_sz, "{\"type\":\"ping\",\"ts\":%ld}", (long)time(NULL));
    } else {
        snprintf(out, out_sz, "{\"type\":\"ping\",\"ts\":%ld,\"id\":\"%s\"}",
                 (long)time(NULL), id_hex);
    }
}

/* Exponential backoff sleep with +-20% jitter, interruptible every 100ms */
static void sleep_backoff_jitter(int base_sec) {
    int base_ms = base_sec * 1000;
    uint8_t r = 128;
    kl_random_bytes(&r, 1);
    /* Scale jitter to [-20%, +20%] */
    int jitter_ms = ((int)r - 128) * (base_ms / 5) / 128;
    int total_ms = base_ms + jitter_ms;
    if (total_ms < 200) total_ms = 200;

    int slices = total_ms / 100;
    for (int i = 0; i < slices && !kl_stop_requested; i++) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 100 * 1000000L };
        nanosleep(&ts, NULL);
    }
}

int kl_agent_run(const kl_config_t *cfg) {
    agent_t ag;
    memset(&ag, 0, sizeof(ag));
    ag.cfg = cfg;
    ag.listen_fd = -1;
    ag.wake_pipe[0] = ag.wake_pipe[1] = -1;
    int result = -1;
    if (pthread_mutex_init(&ag.mu, NULL) != 0) return -1;
    if (pthread_cond_init(&ag.peer_cv, NULL) != 0) goto destroy_mutex;
    if (kl_workers_init(&ag.workers) != 0) goto destroy_peer_cv;
    if (kl_crypto_init(&ag.crypto, cfg->channel, cfg->padding_max) != 0) {
        KL_ERROR("Failed to initialize E2EE crypto context");
        goto cleanup;
    }
    if (pipe(ag.wake_pipe) != 0 || kl_set_nonblocking(ag.wake_pipe[0], true) != 0 ||
        kl_set_nonblocking(ag.wake_pipe[1], true) != 0) {
        KL_ERROR("Failed to create nonblocking wakeup pipe");
        goto cleanup;
    }

    /* CRITICAL: In RECV mode, bind and hold the local listening port IMMEDIATELY
     * and PERMANENTLY — regardless of whether Hub or remote Sender is online!
     * Local apps on the receiver machine can always point to this fixed port. */
    pthread_t listen_tid;
    bool has_listener = false;
    if (cfg->mode == KL_MODE_RECV) {
        ag.listen_fd = kl_tcp_listen(cfg->listen_addr);
        if (ag.listen_fd < 0) goto cleanup;
        KL_INFO("Receiver holding local port %s permanently (channel=%.12s..)",
                cfg->listen_addr, ag.crypto.channel_hash);
        if (pthread_create(&listen_tid, NULL, recv_listen_thread, &ag) != 0) {
            goto cleanup;
        }
        has_listener = true;
    } else {
        KL_INFO("Sender started: exposing target=%s (channel=%.12s..)",
                cfg->target_addr, ag.crypto.channel_hash);
    }


    int backoff = 1;
    unsigned long reconnect_attempts = 0;
    const int64_t hb_interval_ms = (int64_t)cfg->heartbeat_sec * 1000LL;
    const int64_t dead_timeout_ms = hb_interval_ms * 3; /* 3 missed heartbeats => force reconnect */

    /* A live Hub may pause reads until the peer drains. Silence still
     * triggers the shorter heartbeat watchdog independently. */
    const int64_t write_timeout_ms = dead_timeout_ms > KL_HUB_IDLE_TIMEOUT_MS
                                   ? dead_timeout_ms : KL_HUB_IDLE_TIMEOUT_MS;

    while (!kl_stop_requested) {
        kl_ws_conn_t conn;
        reconnect_attempts++;
        KL_INFO("Connecting to Hub %s (attempt #%lu) ...", cfg->hub_url, reconnect_attempts);
        if (kl_ws_connect(&conn, cfg, 10000) != 0) {
            KL_WARN("Hub connection failed; retrying in ~%ds%s",
                    backoff, cfg->mode == KL_MODE_RECV ? " (local port still held)" : "");
            sleep_backoff_jitter(backoff);
            if (backoff < 30) backoff *= 2;
            continue;
        }

        /* v1 Hubs ignore unknown fields. A different action prevents them
         * from admitting us even on an explicitly shared WebSocket path. */
        char hs[KL_REGISTRATION_MAX_BYTES + 1];
        int hs_len = snprintf(hs, sizeof(hs),
                 "{\"action\":\"%s\",\"version\":%d,"
                 "\"channel\":\"%s\",\"hub_auth\":\"%s\",\"role\":\"%s\","
                 "\"relay_probe\":true,\"stream_offsets\":true,\"slot_pressure\":true}",
                 KL_REGISTER_ACTION, KL_PROTOCOL_VERSION,
                 ag.crypto.channel_hash, cfg->hub_auth,
                 cfg->mode == KL_MODE_SEND ? "send" : "recv");
        if (hs_len < 0 || (size_t)hs_len >= sizeof(hs) || kl_ws_send_text(&conn, hs) != 0) {
            kl_ws_close(&conn);
            sleep_backoff_jitter(backoff);
            if (backoff < 30) backoff *= 2;
            continue;
        }

        uint8_t op = 0;
        uint8_t reg_buf[KL_REGISTRATION_MAX_BYTES + 1];
        int n = kl_ws_recv_registration(&conn, &op, reg_buf, KL_REGISTRATION_MAX_BYTES);
        if (n <= 0 || op != WS_OP_TEXT) {
            KL_WARN("Hub handshake failed");
            kl_ws_close(&conn);
            sleep_backoff_jitter(backoff);
            if (backoff < 30) backoff *= 2;
            continue;
        }
        kl_control_t msg;
        if (!kl_control_parse((char *)reg_buf, (size_t)n, &msg) ||
            msg.version != KL_PROTOCOL_VERSION || !msg.status || strcmp(msg.status, "ok") ||
            msg.peer_online < 0 || msg.authenticated != 1) {
            KL_ERROR("Hub rejected registration or sent an invalid response (protocol v%d required)",
                     KL_PROTOCOL_VERSION);
            kl_ws_close(&conn);
            sleep_backoff_jitter(backoff);
            if (backoff < 30) backoff *= 2;
            continue;
        }

        bool peer_online = msg.peer_online == 1;
        backoff = 1;
        reconnect_attempts = 0;

        pthread_mutex_lock(&ag.mu);
        ag.session_failed = false;
        ag.ws_connected = true;
        ag.peer_online = peer_online;
        ag.stream_offsets = peer_online && msg.stream_offsets == 1;
        ag.slot_pressure = peer_online && msg.slot_pressure == 1;
        /* Start with two batches until ACK spacing is known. */
        ag.relay = (relay_flow_t){.enabled = peer_online && msg.relay_probe == 1,
                                 .ack_gap_ms = KL_RELAY_TARGET_MS};
        pthread_cond_broadcast(&ag.peer_cv);
        pthread_mutex_unlock(&ag.mu);

        KL_INFO("Connected to Hub (role=%s, peer_online=%s, relay_probe=%s, stream_offsets=%s, slot_pressure=%s)",
                cfg->mode == KL_MODE_SEND ? "send" : "recv",
                peer_online ? "true" : "false", ag.relay.enabled ? "on" : "off",
                ag.stream_offsets ? "on" : "off", ag.slot_pressure ? "on" : "off");

        int64_t last_hb_ms = kl_now_ms();
        int64_t next_hb_ms = next_heartbeat_delay_ms(hb_interval_ms);
        int64_t last_rx_ms = last_hb_ms;
        int64_t last_partial_ms = 0;
        int64_t last_peer_ms = last_hb_ms;
        bool fatal = false;

        while (!kl_stop_requested && !fatal) {
            bool failed = false;
            bool has_tx = agent_has_tx_work(&ag, &conn, &failed);
            if (failed) break;

            bool can_read = false, can_write = false, wake = false;
            int64_t until_ping = last_hb_ms + next_hb_ms - kl_now_ms();
            int timeout_ms = until_ping <= 0 ? 0 : (until_ping > 1000 ? 1000 : (int)until_ping);
            int pr = kl_ws_nb_poll(&conn, ag.wake_pipe[0], true, has_tx, timeout_ms,
                                   &can_read, &can_write, &wake);
            if (pr < 0) break;

            if (wake) {
                uint8_t drain[64];
                while (read(ag.wake_pipe[0], drain, sizeof(drain)) > 0) {}
            }

            if (can_write || ((wake || has_tx) && !kl_ws_nb_tx_pending(&conn) && !conn.rx.want_write)) {
                if (agent_pump_tx(&ag, &conn) < 0) break;
            }

            if (can_read && !conn.tx.want_read) {
                for (unsigned rbatch = 0; rbatch < 32; rbatch++) {
                    const uint8_t *msg_data = NULL;
                    size_t msg_len = 0;
                    int r = kl_ws_nb_recv(&conn, &op, &msg_data, &msg_len);
                    if (r < 0) {
                        fatal = true;
                        break;
                    }
                    if (r == 0) {
                        if (conn.rx.progressed) last_partial_ms = kl_now_ms();
                        break;
                    }
                    last_partial_ms = 0;
                    last_rx_ms = kl_now_ms();

                    if (op == WS_OP_TEXT) {
                        if (!kl_control_parse((char *)msg_data, msg_len, &msg)) {
                            fatal = true;
                            break;
                        }
                        if (msg.type && !strcmp(msg.type, "peer")) {
                            if (msg.online < 0) {
                                fatal = true;
                                break;
                            }
                            bool now_online = msg.online == 1;
                            pthread_mutex_lock(&ag.mu);
                            if (now_online && !ag.peer_online) {
                                ag.stream_offsets = msg.stream_offsets == 1;
                                ag.slot_pressure = msg.slot_pressure == 1;
                                ag.relay.enabled = msg.relay_probe == 1;
                                ag.relay.ack_gap_ms = KL_RELAY_TARGET_MS;
                            }
                            ag.peer_online = now_online;
                            pthread_cond_broadcast(&ag.peer_cv);
                            pthread_mutex_unlock(&ag.mu);

                            if (now_online)
                                KL_INFO("Remote peer is now ONLINE (tunnel ready, relay_probe=%s, stream_offsets=%s, slot_pressure=%s)",
                                        ag.relay.enabled ? "on" : "off", ag.stream_offsets ? "on" : "off",
                                        ag.slot_pressure ? "on" : "off");
                            else
                                KL_INFO("Remote peer is now OFFLINE");
                            if (!now_online) {
                                stream_close_all(&ag);
                                clear_agent_queue(&ag);
                            }
                        }
                    } else if (op == WS_OP_BINARY) {
                        if (handle_mux_frame(&ag, msg_data, msg_len) != 0) {
                            fatal = true;
                            break;
                        }
                        last_peer_ms = last_rx_ms;
                    }
                }
                if (!fatal && !kl_ws_nb_tx_pending(&conn) && !conn.rx.want_write &&
                    agent_pump_tx(&ag, &conn) < 0) break;
            }

            int64_t now_ms = kl_now_ms();
            /* A slow in-flight record may hold both pongs and probe ACKs
             * behind it. Allow bounded grace only while bytes are arriving.
             * A trickle cannot restart either hard deadline or count as an ACK. */
            bool partial = last_partial_ms && now_ms - last_partial_ms < dead_timeout_ms;
            int64_t rx_timeout_ms = partial ? write_timeout_ms : dead_timeout_ms;
            if (now_ms - last_rx_ms >= rx_timeout_ms) {
                KL_WARN("Hub link silent for %lds (blackhole/NAT drop); forcing reconnect",
                        (long)((now_ms - last_rx_ms) / 1000));
                break;
            }
            if (relay_stalled(&ag.relay, now_ms, last_peer_ms, rx_timeout_ms, write_timeout_ms)) {
                KL_WARN("No peer probe ACK for %lds (%u outstanding), forcing reconnect",
                        (long)((now_ms - ag.relay.last_progress_ms) / 1000), ag.relay.outstanding);
                break;
            }
            if (kl_ws_nb_tx_pending(&conn) &&
                now_ms - conn.tx.last_progress_ms >= write_timeout_ms) {
                KL_WARN("Hub link write stalled for %lds; forcing reconnect",
                        (long)((now_ms - conn.tx.last_progress_ms) / 1000));
                break;
            }
            if (now_ms - last_hb_ms >= next_hb_ms) {
                char ping[160];
                format_agent_ping(ping, sizeof(ping));
                if (agent_send_ping(&ag, ping) != 0) break;
                if (ag.relay.enabled && !ag.relay.outstanding && ag.relay.probe == PROBE_IDLE)
                    ag.relay.probe = PROBE_DUE;
                last_hb_ms = now_ms;
                next_hb_ms = next_heartbeat_delay_ms(hb_interval_ms);
                if (!kl_ws_nb_tx_pending(&conn) && !conn.rx.want_write &&
                    agent_pump_tx(&ag, &conn) < 0) break;
            }
        }

        /* Connection lost: tear down active streams, NEVER release listening port */
        pthread_mutex_lock(&ag.mu);
        ag.ws_connected = false;
        ag.peer_online = false;
        pthread_cond_broadcast(&ag.peer_cv);
        pthread_mutex_unlock(&ag.mu);

        stream_close_all(&ag);
        clear_agent_queue(&ag);
        kl_ws_close(&conn);

        if (!kl_stop_requested) {
            KL_WARN("Disconnected from Hub; reconnecting in ~%ds%s",
                    backoff, cfg->mode == KL_MODE_RECV ? " (local port still held)" : "");
            sleep_backoff_jitter(backoff);
            if (backoff < 30) backoff *= 2;
        }
    }

    if (has_listener) pthread_join(listen_tid, NULL);
    pthread_mutex_lock(&ag.mu);
    ag.ws_connected = false;
    ag.peer_online = false;
    pthread_cond_broadcast(&ag.peer_cv);
    pthread_mutex_unlock(&ag.mu);
    stream_close_all(&ag);
    clear_agent_queue(&ag);
    kl_workers_join(&ag.workers);
    result = ag.listener_failed ? -1 : 0;
    KL_INFO("kreamlink Agent stopped.");
cleanup:
    if (ag.listen_fd >= 0) close(ag.listen_fd);
    if (ag.wake_pipe[0] >= 0) close(ag.wake_pipe[0]);
    if (ag.wake_pipe[1] >= 0) close(ag.wake_pipe[1]);
    OPENSSL_cleanse(&ag.crypto, sizeof(ag.crypto));
    pthread_mutex_destroy(&ag.workers.mu);
destroy_peer_cv:
    pthread_cond_destroy(&ag.peer_cv);
destroy_mutex:
    pthread_mutex_destroy(&ag.mu);
    return result;
}
