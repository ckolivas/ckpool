/*
 * Copyright 2026 Con Kolivas
 *
 * SV2 per-connection reassembly + handshake rate limiting.
 */

#include "config.h"

#ifdef HAVE_SV2

#include <string.h>
#include <time.h>

#include "libckpool.h"
#include "sv2_conn.h"
#include "uthash.h"

static struct sv2_noise_server_keys g_sv2_keys;
static bool g_sv2_keys_ready;

/*
 * Per-source handshake throttle, see address_source() for what a source is.
 * - Rate window: max SV2_HS_MAX_PER_MIN starts per source per 60s.
 * - Global: max SV2_HS_MAX_GLOBAL concurrent in-flight handshakes.
 * - A source is forgotten once its window ends. Should more than
 *   SV2_HS_MAX_SOURCES be within their window at once, the oldest is forgotten
 *   early instead of refusing a new one. That only helps a peer with more
 *   sources than that, which a per-source limit can't restrain anyway, while
 *   refusing would lock out everyone else.
 */
#define SV2_HS_MAX_SOURCES	65536
#define SV2_HS_MAX_PER_MIN	30
#define SV2_HS_MAX_GLOBAL	256
#define SV2_HS_WINDOW_SECS	60
/* Expired sources freed per handshake. Each adds at most one, so anything
 * over one keeps up while bounding the time spent under the lock. */
#define SV2_HS_EXPIRE_BATCH	4

struct sv2_hs_source {
	UT_hash_handle hh;
	char addr[INET6_ADDRSTRLEN];
	time_t window_start;
	int count;
};

/* Kept in order of window_start, oldest first, as each is added at the end
 * when its window starts. */
static struct sv2_hs_source *g_hs;
static mutex_t g_hs_lock;
static int g_hs_global_inflight;
static pthread_once_t g_hs_lock_once = PTHREAD_ONCE_INIT;

static void hs_lock_init_once(void)
{
	mutex_init(&g_hs_lock);
}

static void ensure_hs_lock(void)
{
	pthread_once(&g_hs_lock_once, hs_lock_init_once);
}

bool sv2_init_server_keys(const char *authority_path, const char *static_path)
{
	if (g_sv2_keys_ready)
		return true;
	if (!sv2_noise_load_server_keys(&g_sv2_keys, authority_path, static_path, 365))
		return false;
	g_sv2_keys_ready = true;
	ensure_hs_lock();
	return true;
}

void sv2_clear_server_keys(void)
{
	if (g_sv2_keys_ready) {
		sv2_noise_server_keys_clear(&g_sv2_keys);
		g_sv2_keys_ready = false;
	}
}

const struct sv2_noise_server_keys *sv2_get_server_keys(void)
{
	return g_sv2_keys_ready ? &g_sv2_keys : NULL;
}

/* A window starting in the future means the clock was set back. */
static bool hs_expired(const struct sv2_hs_source *hs, time_t now)
{
	return now < hs->window_start || now >= hs->window_start + SV2_HS_WINDOW_SECS;
}

static void hs_forget_locked(struct sv2_hs_source *hs)
{
	HASH_DEL(g_hs, hs);
	dealloc(hs);
}

/* Find source with its current window, starting one if it has none. Caller
 * holds g_hs_lock. */
static struct sv2_hs_source *hs_get_locked(const char *source, time_t now)
{
	struct sv2_hs_source *hs;
	int i;

	for (i = 0; i < SV2_HS_EXPIRE_BATCH && g_hs && hs_expired(g_hs, now); i++) {
		hs = g_hs;
		hs_forget_locked(hs);
	}
	HASH_FIND_STR(g_hs, source, hs);
	if (hs) {
		if (!hs_expired(hs, now))
			return hs;
		hs_forget_locked(hs);
	}
	if (HASH_COUNT(g_hs) >= SV2_HS_MAX_SOURCES) {
		hs = g_hs;
		hs_forget_locked(hs);
	}
	hs = ckzalloc(sizeof(*hs));
	snprintf(hs->addr, sizeof(hs->addr), "%s", source);
	hs->window_start = now;
	HASH_ADD_STR(g_hs, addr, hs);
	return hs;
}

/*
 * Atomically enforce per-source rate + global inflight and reserve a slot.
 * Must run before sv2_conn_new() so ECDH cost is only paid after a grant.
 */
bool sv2_handshake_try_reserve(const char *address_name)
{
	char source[INET6_ADDRSTRLEN];
	struct sv2_hs_source *hs;
	time_t now = time(NULL);
	bool ok = false;

	if (!address_name || !address_name[0])
		return false;
	address_source(source, address_name);
	ensure_hs_lock();
	mutex_lock(&g_hs_lock);
	if (g_hs_global_inflight >= SV2_HS_MAX_GLOBAL)
		goto out;
	hs = hs_get_locked(source, now);
	if (hs->count >= SV2_HS_MAX_PER_MIN)
		goto out;
	hs->count++;
	g_hs_global_inflight++;
	ok = true;
out:
	mutex_unlock(&g_hs_lock);
	return ok;
}

void sv2_handshake_release(void)
{
	ensure_hs_lock();
	mutex_lock(&g_hs_lock);
	if (g_hs_global_inflight > 0)
		g_hs_global_inflight--;
	mutex_unlock(&g_hs_lock);
}

bool sv2_pre_session_expired(bool hs_inflight, time_t setup_time, bool has_channel,
			     time_t accept_time, time_t now, int *timeout)
{
	int limit;
	time_t start;

	if (has_channel)
		return false;
	if (hs_inflight) {
		limit = SV2_IDLE_HANDSHAKE_TIMEOUT;
		start = accept_time;
	} else if (!setup_time) {
		limit = SV2_IDLE_SETUP_TIMEOUT;
		start = accept_time;
	} else {
		limit = SV2_IDLE_CHANNEL_TIMEOUT;
		start = setup_time;
	}
	if (timeout)
		*timeout = limit;
	return now - start > limit;
}

struct sv2_conn *sv2_conn_new(const struct sv2_noise_server_keys *keys)
{
	struct sv2_conn *c;

	if (!keys)
		return NULL;
	c = ckzalloc(sizeof(*c));
	c->noise = sv2_noise_session_new(keys);
	if (!c->noise) {
		dealloc(c);
		return NULL;
	}
	c->rx_cap = SV2_RX_CAP_INITIAL;
	c->rx = ckalloc(c->rx_cap);
	/*
	 * Mining default: wire size of a maximum policy payload plus one read.
	 * JD overrides via sv2_conn_set_rx_max() to SV2_MAX_JD_PAYLOAD scale.
	 */
	c->rx_max = sv2_rx_max_for_payload(SV2_MAX_MINING_PAYLOAD);
	c->hs_inflight = false;	/* set by connector after try_reserve */
	return c;
}

void sv2_conn_set_rx_max(struct sv2_conn *c, size_t rx_max)
{
	if (!c || rx_max < SV2_RX_CAP_INITIAL)
		return;
	c->rx_max = rx_max;
	/* Shrink logical ceiling if we already over-allocated (rare). */
	if (c->rx_cap > c->rx_max)
		c->rx_cap = c->rx_max;
}

void sv2_conn_free(struct sv2_conn *c)
{
	if (!c)
		return;
	if (c->hs_inflight)
		sv2_handshake_release();
	sv2_noise_session_free(c->noise);
	dealloc(c->rx);
	dealloc(c);
}

bool sv2_conn_ready(const struct sv2_conn *c)
{
	return c && c->noise && sv2_noise_handshake_complete(c->noise);
}

static bool rx_append(struct sv2_conn *c, const uint8_t *data, size_t len)
{
	if (c->rx_len + len > c->rx_max)
		return false;
	if (c->rx_len + len > c->rx_cap) {
		size_t ncap = c->rx_cap;

		while (ncap < c->rx_len + len)
			ncap *= 2;
		if (ncap > c->rx_max)
			ncap = c->rx_max;
		if (ncap < c->rx_len + len)
			return false;
		c->rx = ckrealloc(c->rx, ncap);
		c->rx_cap = ncap;
	}
	memcpy(c->rx + c->rx_len, data, len);
	c->rx_len += len;
	return true;
}

bool sv2_conn_feed(struct sv2_conn *c, const uint8_t *data, size_t len,
		   uint8_t **reply, size_t *reply_len,
		   uint8_t ***frames, size_t **frame_lens, size_t *nframes)
{
	*reply = NULL;
	*reply_len = 0;
	*frames = NULL;
	*frame_lens = NULL;
	*nframes = 0;

	if (!c || !data)
		return false;

	if (!sv2_noise_handshake_complete(c->noise)) {
		if (!sv2_noise_handshake_read(c->noise, data, len, reply, reply_len))
			return false;
		if (sv2_noise_handshake_complete(c->noise) && c->hs_inflight) {
			c->hs_inflight = false;
			sv2_handshake_release();
		}
		return true;
	}

	if (!rx_append(c, data, len))
		return false;

	/* Decrypt as many complete frames as possible */
	while (c->rx_len > 0) {
		uint8_t *plain = NULL;
		size_t plainlen = 0, consumed = 0;
		int rc = sv2_noise_decrypt_frame(c->noise, c->rx, c->rx_len,
						 &consumed, &plain, &plainlen);

		if (rc == -1)
			break;
		if (rc == -2) {
			dealloc(plain);
			return false;
		}
		/* Grow frame arrays */
		{
			size_t n = *nframes + 1;
			uint8_t **nf = ckrealloc(*frames, n * sizeof(uint8_t *));
			size_t *nl = ckrealloc(*frame_lens, n * sizeof(size_t));

			*frames = nf;
			*frame_lens = nl;
			(*frames)[*nframes] = plain;
			(*frame_lens)[*nframes] = plainlen;
			(*nframes)++;
		}
		memmove(c->rx, c->rx + consumed, c->rx_len - consumed);
		c->rx_len -= consumed;
	}
	/*
	 * Release an oversized buffer once it drains. rx_cap only ever grew, so
	 * a peer that sent a single large frame — up to 8MiB on the JD path —
	 * pinned that much for the life of the connection.
	 */
	if (unlikely(!c->rx_len && c->rx_cap > SV2_RX_CAP_INITIAL)) {
		c->rx = ckrealloc(c->rx, SV2_RX_CAP_INITIAL);
		c->rx_cap = SV2_RX_CAP_INITIAL;
	}
	return true;
}

bool sv2_conn_encrypt(struct sv2_conn *c, const uint8_t *plain, size_t plainlen,
		      uint8_t **out, size_t *outlen)
{
	if (!c || !sv2_conn_ready(c))
		return false;
	return sv2_noise_encrypt_frame(c->noise, plain, plainlen, out, outlen);
}

#endif /* HAVE_SV2 */
