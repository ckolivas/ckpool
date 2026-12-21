/*
 * Copyright 2026 Con Kolivas
 *
 * SV2 Job Declaration Server (JDS) — Phase 2.
 *
 * Full-Template mode (DECLARE_TX_DATA required):
 *   SetupConnection
 *   AllocateMiningJobToken / .Success
 *   DeclareMiningJob → local payout check → request missing txs →
 *     first OK on this JD session: queue checkBlock worker (off creceiver);
 *     later declares on the same session: skip IPC (local payout only)
 *   ProvideMissingTransactions.Success (only for a pending request; matching
 *     wtxids are copied onto the pending/token so cache eviction cannot drop
 *     live reconstruction material)
 *
 * PushSolution / SetCustomMiningJob (mining path) come next.
 * checkBlock never runs on the connector creceiver thread (HOL block).
 * Payout: shared pool — 100% of spendable value to pool script; solo — miner
 * script funded (other spendable outs e.g. fee allowed). The shared rule is a
 * deviation from spec §6.4.3; see payout_rule_ok().
 */

#include "config.h"

#ifdef HAVE_SV2

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ckpool.h"
#include "libckpool.h"
#include "generator.h"
#include "connector.h"
#include "uthash.h"
#include "utlist.h"
#include "sv2_codec.h"
#include "sv2_cb.h"
#include "sv2_jd.h"
#include "sv2_tx.h"
#include "sv2_types.h"
#include "sv2_work.h"

#include <sodium.h>

#ifdef HAVE_CAPNP
#include "mining_ipc.h"
#endif

#define SV2_JD_TOKEN_BYTES		16
#define SV2_JD_MAX_TOKENS_PER_MIN	20
/* Allocations waiting for bitcoind to validate an address. A client can only
 * have as many as it could be given tokens for. */
#define SV2_JD_MAX_DEFERRED_CLIENT	SV2_JD_MAX_TOKENS_PER_MIN
#define SV2_JD_MAX_DEFERRED_GLOBAL	1024
/* More than the largest AllocateMiningJobToken, whose identity is at most 255
 * bytes */
#define SV2_JD_MAX_ALLOCATE_PAYLOAD	512
#define SV2_JD_MAX_DECLARES_PER_MIN	30
/*
 * Token lifetime. JDC keeps allocated tokens in a FIFO and may pop an
 * older unused token minutes (or longer) after Allocate.Success. A short
 * TTL races with concurrent Allocate (which runs expire_old_tokens) and
 * yields invalid-mining-job-token → SRI JDC treats that as malicious and
 * tears down the session. Keep undeclared tokens alive long enough for
 * the client queue. Declared-token metadata has a separate TTL from
 * the bounded reconstruction history; the latest snapshot never expires.
 */
#define SV2_JD_TOKEN_TTL_UNDECLARED_SECS	7200	/* 2h unused/queued */
#define SV2_JD_TOKEN_TTL_DECLARED_SECS	3600	/* 1h metadata, except latest */
#define SV2_JD_MAX_TOKENS_GLOBAL	4096
/* Tokens clients from any one address may hold, so connecting from one
 * address many times can't fill the whole table with tokens that can't be
 * reclaimed */
#define SV2_JD_MAX_SOURCE_TOKENS	512
#define SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_GLOBAL	(512ULL << 20) /* 512 MiB */
#define SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_CLIENT	(64ULL << 20)  /* 64 MiB */
/* For the clients from any one address, see address_source() */
#define SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_SOURCE	(128ULL << 20) /* 128 MiB */
#define SV2_JD_DEFAULT_ENONCE_LEN	8
#define SV2_JD_MAX_BLOCK_BYTES		(4u * 1024u * 1024u)
#define SV2_JD_MAX_CACHE_TXS		65536
/* Byte budget for the above; a full block of transactions is well under it. */
#define SV2_JD_MAX_CACHE_BYTES		(256u << 20)	/* 256 MiB */
/*
 * Cap concurrent checkBlock IPC calls (async workers). Excess declares get
 * busy immediately so the creceiver thread never waits on bitcoind.
 */
#define SV2_JD_CHECKBLOCK_MAX_INFLIGHT	4
/* Max enonce-length checkBlock attempts per declare (derived, then conf). */
#define SV2_JD_ENONCE_MAX_TRIES		2
/* Retained snapshots per connection, also tried on PushSolution.
 * Spec 6.4.9 requires only the latest successful declaration; keep a small
 * history for solutions racing with replacement jobs. */
#define SV2_JD_PUSH_TOKEN_CANDIDATES	8
/* Coalesce identical declare templates for this many seconds. */
#define SV2_JD_COALESCE_TTL_SECS	120
#define SV2_JD_COALESCE_MAX		256
/* Drop pending ProvideMissing waits that aren't answered in this long. */
#define SV2_JD_PENDING_TTL_SECS		60
/* A declare may ask for missing transactions this many times, and only again
 * when the last answer provided some of them. */
#define SV2_JD_MAX_MISSING_ROUNDS	3
/* Bound in-flight ProvideMissing state (memory / incomplete declares). */
#define SV2_JD_MAX_PENDING_GLOBAL	128
#define SV2_JD_MAX_PENDING_PER_SOURCE	32
#define SV2_JD_MAX_PENDING_PER_CLIENT	8
/* When tx cache is full, evict this many oldest entries before insert. */
#define SV2_JD_CACHE_EVICT_BATCH	256

static void fill_random(uint8_t *buf, size_t len)
{
	/* libsodium is linked for SV2 Noise; never fall back to libc random(). */
	/* Tokens must be unguessable, and identical ones would have
	 * token_fill_unique_locked() look for a new one forever */
	if (sodium_init() < 0)
		quit(1, "SV2 JD sodium_init failed, no random tokens");
	randombytes_buf(buf, len);
}

/* --- wtxid → raw tx cache --- */

struct sv2_tx_cache_ent {
	UT_hash_handle hh;
	uint8_t wtxid[32];
	uint8_t *raw;
	uint32_t raw_len;
	time_t created;
};

struct sv2_jd_client {
	UT_hash_handle hh;
	int64_t client_id;
	bool setup_ok;
	bool full_template;
	/*
	 * After one successful checkBlock on this JD TCP session (shared or
	 * solo), further declares skip IPC; our local payout rule still runs.
	 * Invalid later templates risk hashrate only; submit fails closed.
	 * Reconnect → new session → one new full check.
	 */
	bool checkblock_ok;
	char address[INET6_ADDRSTRLEN];
	int server;
	/* This session's JD user identity has been logged once at NOTICE. The
	 * identity is separate from the mining connection's user_identity and
	 * nothing cross-checks them, so an operator needs to see both. */
	bool user_logged;
	int deferred_allocs;	/* waiting for bitcoind to validate an address */
	time_t alloc_window_start;
	int alloc_count;
	time_t declare_window_start;
	int declare_count;
	time_t push_window;
	unsigned int push_count;
	bool push_pending;
	/* refs: 1 while hashed; +1 per outstanding user outside the lock */
	int refs;
};

/* Validated template identity → skip re-checkBlock for identical declares. */
struct sv2_jd_coalesce {
	UT_hash_handle hh;
	uint8_t thash[32];
	uint8_t enonce_len;
	time_t created;
};

/* Pending declare waiting on missing txs or validation */
struct sv2_jd_pending {
	uint32_t request_id;
	int64_t client_id;
	time_t created;
	uint8_t token[SV2_MAX_JOB_TOKEN];
	uint8_t token_len;
	uint32_t version;
	uint8_t *coinbase_tx_prefix;
	uint16_t coinbase_tx_prefix_len;
	uint8_t *coinbase_tx_suffix;
	uint16_t coinbase_tx_suffix_len;
	uint8_t *wtxid_list;	/* wtxid_count * 32 */
	uint16_t wtxid_count;
	/* Raw txs aligned with wtxid_list; NULL slots still missing. */
	uint8_t **tx_raws;
	uint32_t *tx_lens;
	uint64_t tx_bytes;
	/* Positions still missing (shrunk as cache fills) */
	uint16_t *missing;
	uint16_t missing_count;
	uint8_t missing_rounds;	/* ProvideMissingTransactions sent */
	bool awaiting_missing;
	/* The token's payout script, which every coinbase this declare could
	 * be validated as must fund. None if payout_script_len is 0. */
	uint8_t payout_script[255];
	uint8_t payout_script_len;
};

struct sv2_jd_token {
	UT_hash_handle hh;
	struct sv2_jd_token *client_prev, *client_next;	/* Its client's tokens */
	uint8_t token[SV2_MAX_JOB_TOKEN];
	uint8_t token_len;
	int64_t client_id;	/* Fixed once hashed */
	struct jd_source *source;	/* Its client's address, fixed once hashed */
	char user_identifier[SV2_MAX_STR_LEN + 1];
	time_t created;
	unsigned int job_refs;	/* mining slots and queued shares pin material */
	bool orphaned;		/* JDS disconnected; free after the last job */
	bool declared;		/* checkBlock accepted; material is then immutable */
	uint32_t version;
	uint16_t wtxid_count;
	/*
	 * Pool/solo payout scriptPubKey from Allocate (spec §6.4.3 first
	 * output). Declare/SetCustom MUST fund this script (value > 0).
	 * has_payout false when allocate sent empty outputs (no address).
	 */
	bool has_payout;
	uint8_t *payout_script;
	uint8_t payout_script_len;
	/* Material to rebuild on PushSolution */
	uint8_t *coinbase_tx_prefix;
	uint16_t coinbase_tx_prefix_len;
	uint8_t *coinbase_tx_suffix;
	uint16_t coinbase_tx_suffix_len;
	uint8_t *wtxid_list;
	/* Immutable raw txs for rebuild (not the assembled candidate block). */
	uint8_t **tx_raws;
	uint32_t *tx_lens;
	/* All heap material retained by this declaration (budget accounting). */
	uint64_t snapshot_bytes;
	uint64_t snapshot_order; /* declaration order, not allocation time */
	bool have_custom_commitment;
	uint8_t coinbase_zero_txid[32], merkle_zero_root[32];
	uint8_t coinbase_path[32][32], coinbase_path_len;
	bool latest_snapshot;
	uint8_t enonce_len;	/* enonce size that passed checkBlock */
};

/* Forward decls (after struct; used before definition). */
static bool pending_funds_payout(const struct sv2_jd_pending *pend, uint8_t enonce_len,
				 bool *parse_ok);
static void free_token_locked(struct sv2_jd_token *t);
static void free_tx_snapshot(uint8_t **raws, uint32_t *lens, uint16_t count);
static void free_jd_pending_fields(struct sv2_jd_pending *p);

static struct sv2_jd_client *jd_clients;
static struct sv2_jd_token *jd_tokens;

/* Each client's tokens, so finding them doesn't mean looking through every
 * token. Kept apart from struct sv2_jd_client, as pinned tokens can outlive
 * their client. Only token_hash_locked() and token_unhash_locked() change it. */
struct jd_client_tokens {
	UT_hash_handle hh;
	int64_t client_id;
	struct sv2_jd_token *head;
};
static struct jd_client_tokens *jd_client_tokens;

/* How many tokens clients from each address hold, under jd_lock */
struct jd_source {
	UT_hash_handle hh;
	char address[INET6_ADDRSTRLEN];
	unsigned int tokens;
};
static struct jd_source *jd_sources;
static struct sv2_tx_cache_ent *tx_cache;
static struct sv2_jd_coalesce *jd_coalesce;
static struct sv2_jd_pending *pending_declares; /* simple linked list */
static int pending_n;
static mutex_t jd_lock;
static int jd_token_count;
static int tx_cache_count;
static uint64_t tx_cache_bytes;
static uint64_t jd_token_snapshot_bytes;
static uint64_t jd_snapshot_order;

/* Caller holds jd_lock. The first of a client's tokens, following client_next */
static struct sv2_jd_token *client_tokens_locked(int64_t client_id)
{
	struct jd_client_tokens *ct;

	HASH_FIND_I64(jd_client_tokens, &client_id, ct);
	return ct ? ct->head : NULL;
}

/* Caller holds jd_lock. Whether client_id is still connected. */
static bool client_id_live_locked(int64_t client_id)
{
	struct sv2_jd_client *c;

	HASH_FIND_I64(jd_clients, &client_id, c);
	return c != NULL;
}

/* Caller holds jd_lock. What per address limits should treat client_id's
 * address as, empty if it has none. */
static void client_address_locked(int64_t client_id, char address[INET6_ADDRSTRLEN])
{
	struct sv2_jd_client *c;

	address[0] = '\0';
	HASH_FIND_I64(jd_clients, &client_id, c);
	if (c && c->address[0])
		address_source(address, c->address);
}

/* Caller holds jd_lock. The address client_id connected from, as a source
 * of tokens, if it has any. */
static struct jd_source *client_source_locked(int64_t client_id, bool create)
{
	char address[INET6_ADDRSTRLEN];
	struct jd_source *src;

	client_address_locked(client_id, address);
	HASH_FIND_STR(jd_sources, address, src);
	if (!src && create) {
		src = ckzalloc(sizeof(*src));
		snprintf(src->address, sizeof(src->address), "%s", address);
		HASH_ADD_STR(jd_sources, address, src);
	}
	return src;
}

/* Caller holds jd_lock. Add a token to the table and its client's list. */
static void token_hash_locked(struct sv2_jd_token *tok)
{
	struct jd_client_tokens *ct;

	HASH_ADD(hh, jd_tokens, token, SV2_JD_TOKEN_BYTES, tok);
	jd_token_count++;
	tok->source = client_source_locked(tok->client_id, true);
	tok->source->tokens++;
	HASH_FIND_I64(jd_client_tokens, &tok->client_id, ct);
	if (!ct) {
		ct = ckzalloc(sizeof(*ct));
		ct->client_id = tok->client_id;
		HASH_ADD_I64(jd_client_tokens, client_id, ct);
	}
	DL_APPEND2(ct->head, tok, client_prev, client_next);
}

/* Caller holds jd_lock. */
static void token_unhash_locked(struct sv2_jd_token *tok)
{
	struct jd_client_tokens *ct;

	HASH_DEL(jd_tokens, tok);
	jd_token_count--;
	if (likely(tok->source) && !--tok->source->tokens) {
		HASH_DEL(jd_sources, tok->source);
		dealloc(tok->source);
	}
	tok->source = NULL;
	HASH_FIND_I64(jd_client_tokens, &tok->client_id, ct);
	if (likely(ct)) {
		DL_DELETE2(ct->head, tok, client_prev, client_next);
		if (!ct->head) {
			HASH_DEL(jd_client_tokens, ct);
			dealloc(ct);
		}
	}
}
static int jd_coalesce_count;
/* In-flight checkBlock calls (global); not under jd_lock during IPC wait. */
static mutex_t jd_cb_lock;
static int jd_checkblock_inflight;
static pthread_once_t jd_locks_once = PTHREAD_ONCE_INIT;
/* Async checkBlock workers — keeps creceiver off bitcoind cs_main. */
static ckmsgq_t *jd_validate_q;
static pthread_once_t jd_validate_once = PTHREAD_ONCE_INIT;
/*
 * Async block submit — keeps creceiver off the synchronous submitblock RPC,
 * which blocks for the duration of the call and spins indefinitely while no
 * bitcoind is live. A found block must never stall the connector's single
 * receive thread: that halts reads for every client, SV1 and SV2 alike.
 * Deliberately its own queue rather than jd_validate_q, whose workers each sit
 * in a full ConnectBlock for seconds at a time.
 */
static ckmsgq_t *jd_submit_q;
static pthread_once_t jd_submit_once = PTHREAD_ONCE_INIT;
static ckmsgq_t *jd_allocq;
static pthread_once_t jd_allocq_once = PTHREAD_ONCE_INIT;
static int jd_deferred_allocs; /* Under jd_lock */

#define SV2_JD_PUSH_MAX_INFLIGHT 4
#define SV2_JD_PUSH_RATE 4
static unsigned int jd_push_inflight; /* under jd_lock */

struct jd_submit_job {
	struct sv2_push_solution sol;
	struct sv2_jd_client *client;
};

static void process_push_solution(struct jd_submit_job *job);

/* Lightweight operator metrics (process lifetime). */
static struct {
	uint64_t allocate_ok;
	uint64_t allocate_rate_limited;
	uint64_t declare_ok;
	uint64_t declare_error;
	uint64_t declare_rate_limited;
	uint64_t checkblock_busy;
	uint64_t checkblock_fail;
	uint64_t coalesce_hit;
	uint64_t provide_missing;
	uint64_t push_solution;
} jd_stats;

/*
 * Bumped from the creceiver and from the jdval/jdsubmit worker threads, so a
 * plain ++ is a data race that silently loses counts. Relaxed ordering: these
 * are independent gauges, nothing is published through them.
 */
#define JD_STAT_INC(field)	\
	__atomic_add_fetch(&jd_stats.field, 1, __ATOMIC_RELAXED)
#define JD_STAT_GET(field)	\
	__atomic_load_n(&jd_stats.field, __ATOMIC_RELAXED)

static void jd_locks_init_once(void)
{
	mutex_init(&jd_lock);
	mutex_init(&jd_cb_lock);
}

static void ensure_lock(void)
{
	pthread_once(&jd_locks_once, jd_locks_init_once);
}

/* Caller holds jd_lock. Return the pending array once it empties; removal only
 * memmoves down, so it would otherwise sit at its high water mark forever. */
static void pending_shrink_locked(void)
{
	if (!pending_n && pending_declares) {
		dealloc(pending_declares);
		pending_declares = NULL;
	}
}

/* The current tip's previous block hash, or zeros without one */
static void jd_tip_prev(uint8_t prev[32])
{
	uint32_t tip_ver, tip_ntime, tip_nbits;

	if (!stratifier_sv2_tip_for_jd(&tip_ver, &tip_ntime, &tip_nbits, prev))
		memset(prev, 0, 32);
}

/* Hash of declare template identity + tip prevhash (must re-validate on tip).
 * prev is from jd_tip_prev(), which is cheap to compare to see if the tip has
 * moved since, rather than hashing the whole template again. */
static void template_hash(const struct sv2_jd_pending *pend, const uint8_t prev[32],
			  uint8_t out[32])
{
	size_t n = 4 + 32 + pend->coinbase_tx_prefix_len + pend->coinbase_tx_suffix_len +
		   (size_t)pend->wtxid_count * 32;
	uint8_t *buf, *p;
	uint32_t le;

	buf = ckalloc(n ? n : 1);
	p = buf;
	le = htole32(pend->version);
	memcpy(p, &le, 4);
	p += 4;
	/* Scope coalesce to current tip so we never skip checkBlock across tips */
	memcpy(p, prev, 32);
	p += 32;
	if (pend->coinbase_tx_prefix_len) {
		memcpy(p, pend->coinbase_tx_prefix, pend->coinbase_tx_prefix_len);
		p += pend->coinbase_tx_prefix_len;
	}
	if (pend->coinbase_tx_suffix_len) {
		memcpy(p, pend->coinbase_tx_suffix, pend->coinbase_tx_suffix_len);
		p += pend->coinbase_tx_suffix_len;
	}
	if (pend->wtxid_count && pend->wtxid_list) {
		memcpy(p, pend->wtxid_list, (size_t)pend->wtxid_count * 32);
		p += (size_t)pend->wtxid_count * 32;
	}
	gen_hash(buf, out, (int)(p - buf));
	dealloc(buf);
}

void sv2_jd_on_tip_change(void)
{
	struct sv2_jd_coalesce *c, *tmp;

	if (!sv2_jd_enabled())
		return;
	ensure_lock();
	mutex_lock(&jd_lock);
	HASH_ITER(hh, jd_coalesce, c, tmp) {
		HASH_DEL(jd_coalesce, c);
		dealloc(c);
	}
	jd_coalesce_count = 0;
	mutex_unlock(&jd_lock);
	LOGDEBUG("SV2 JD coalesce cache cleared on tip change");
}

static void coalesce_note_locked(const uint8_t thash[32], uint8_t enonce_len, time_t now)
{
	struct sv2_jd_coalesce *c, *tmp;

	HASH_FIND(hh, jd_coalesce, thash, 32, c);
	if (c) {
		c->enonce_len = enonce_len;
		c->created = now;
		return;
	}
	/* Evict expired entries if full */
	if (jd_coalesce_count >= SV2_JD_COALESCE_MAX) {
		HASH_ITER(hh, jd_coalesce, c, tmp) {
			if (now - c->created > SV2_JD_COALESCE_TTL_SECS ||
			    jd_coalesce_count >= SV2_JD_COALESCE_MAX) {
				HASH_DEL(jd_coalesce, c);
				jd_coalesce_count--;
				dealloc(c);
				if (jd_coalesce_count < SV2_JD_COALESCE_MAX / 2)
					break;
			}
		}
	}
	c = ckzalloc(sizeof(*c));
	memcpy(c->thash, thash, 32);
	c->enonce_len = enonce_len;
	c->created = now;
	HASH_ADD(hh, jd_coalesce, thash, 32, c);
	jd_coalesce_count++;
}

static bool coalesce_lookup_locked(const uint8_t thash[32], uint8_t *enonce_len_out,
				   time_t now)
{
	struct sv2_jd_coalesce *c;

	HASH_FIND(hh, jd_coalesce, thash, 32, c);
	if (!c || now - c->created > SV2_JD_COALESCE_TTL_SECS)
		return false;
	if (enonce_len_out)
		*enonce_len_out = c->enonce_len;
	return true;
}

static bool checkblock_try_begin(void)
{
	bool ok = false;

	ensure_lock();
	mutex_lock(&jd_cb_lock);
	if (jd_checkblock_inflight < SV2_JD_CHECKBLOCK_MAX_INFLIGHT) {
		jd_checkblock_inflight++;
		ok = true;
	}
	mutex_unlock(&jd_cb_lock);
	return ok;
}

static void checkblock_end(void)
{
	ensure_lock();
	mutex_lock(&jd_cb_lock);
	if (jd_checkblock_inflight > 0)
		jd_checkblock_inflight--;
	mutex_unlock(&jd_cb_lock);
}

/* Caller holds jd_lock. Free client when last ref drops (must be unhashed). */
static void client_unref_locked(struct sv2_jd_client *c)
{
	if (!c)
		return;
	if (--c->refs > 0)
		return;
	dealloc(c);
}

/*
 * Look up or create a client and take a ref for use outside jd_lock.
 * Caller must client_put() when done.
 */
static struct sv2_jd_client *client_get(int64_t client_id, bool create)
{
	struct sv2_jd_client *c;

	ensure_lock();
	mutex_lock(&jd_lock);
	HASH_FIND_I64(jd_clients, &client_id, c);
	if (!c && create) {
		c = ckzalloc(sizeof(*c));
		c->client_id = client_id;
		c->refs = 1; /* hashed */
		HASH_ADD_I64(jd_clients, client_id, c);
	}
	if (c)
		c->refs++;
	mutex_unlock(&jd_lock);
	return c;
}

static void client_put(struct sv2_jd_client *c)
{
	if (!c)
		return;
	ensure_lock();
	mutex_lock(&jd_lock);
	client_unref_locked(c);
	mutex_unlock(&jd_lock);
}

void sv2_jd_note_client(int64_t client_id, const char *address, int server)
{
	struct sv2_jd_client *c = client_get(client_id, true);

	if (!c)
		return;
	/* Read by other threads under jd_lock */
	mutex_lock(&jd_lock);
	if (address)
		snprintf(c->address, sizeof(c->address), "%s", address);
	c->server = server;
	mutex_unlock(&jd_lock);
	client_put(c);
}

void sv2_jd_drop_client(int64_t client_id)
{
	struct sv2_jd_client *c;
	struct sv2_jd_token *t, *tmp;
	int i;

	ensure_lock();
	mutex_lock(&jd_lock);
	HASH_FIND_I64(jd_clients, &client_id, c);
	if (c) {
		/* Unhash and drop the table ref; handlers may still hold refs. */
		HASH_DEL(jd_clients, c);
		client_unref_locked(c);
	}
	DL_FOREACH_SAFE2(client_tokens_locked(client_id), t, tmp, client_next)
		free_token_locked(t);
	for (i = 0; i < pending_n; ) {
		if (pending_declares[i].client_id == client_id) {
			free_jd_pending_fields(&pending_declares[i]);
			memmove(&pending_declares[i], &pending_declares[i + 1],
				(pending_n - i - 1) * sizeof(*pending_declares));
			pending_n--;
			pending_shrink_locked();
		} else
			i++;
	}
	mutex_unlock(&jd_lock);
}

void sv2_jd_drop_all(void)
{
	struct sv2_jd_client *c, *ctmp;
	struct sv2_jd_token *t, *tmp;
	int i, ncli = 0, ntok = 0;

	ensure_lock();
	mutex_lock(&jd_lock);
	HASH_ITER(hh, jd_clients, c, ctmp) {
		HASH_DEL(jd_clients, c);
		client_unref_locked(c);
		ncli++;
	}
	HASH_ITER(hh, jd_tokens, t, tmp) {
		free_token_locked(t);
		ntok++;
	}
	for (i = 0; i < pending_n; i++)
		free_jd_pending_fields(&pending_declares[i]);
	pending_n = 0;
	mutex_unlock(&jd_lock);
	if (ncli || ntok)
		LOGNOTICE("SV2 JD drop_all: clients=%d tokens=%d", ncli, ntok);
}

/* Caller holds jd_lock. Preserve token authorization when retiring material. */
static void free_token_snapshot_locked(struct sv2_jd_token *t)
{
	if (t->job_refs)
		return;
	if (jd_token_snapshot_bytes >= t->snapshot_bytes)
		jd_token_snapshot_bytes -= t->snapshot_bytes;
	else
		jd_token_snapshot_bytes = 0;
	dealloc(t->coinbase_tx_prefix);
	dealloc(t->coinbase_tx_suffix);
	free_tx_snapshot(t->tx_raws, t->tx_lens, t->wtxid_count);
	dealloc(t->wtxid_list);
	t->coinbase_tx_prefix = NULL;
	t->coinbase_tx_suffix = NULL;
	t->tx_raws = NULL;
	t->tx_lens = NULL;
	t->wtxid_list = NULL;
	t->coinbase_tx_prefix_len = t->coinbase_tx_suffix_len = 0;
	t->wtxid_count = 0;
	t->snapshot_bytes = t->snapshot_order = 0;
	t->latest_snapshot = false;
}

/* Caller holds jd_lock. */
static void free_token_locked(struct sv2_jd_token *t)
{
	if (!t)
		return;
	if (t->job_refs) {
		t->orphaned = true;
		return;
	}
	token_unhash_locked(t);
	free_token_snapshot_locked(t);
	dealloc(t->payout_script);
	dealloc(t);
}

/* Caller holds jd_lock. Return the snapshot displaced by one more declare. */
static struct sv2_jd_token *snapshot_to_retire_locked(int64_t client_id)
{
	struct sv2_jd_token *t, *oldest = NULL;
	int count = 0;

	DL_FOREACH2(client_tokens_locked(client_id), t, client_next) {
		if (!t->snapshot_order || t->job_refs)
			continue;
		count++;
		if (!oldest || t->snapshot_order < oldest->snapshot_order)
			oldest = t;
	}
	return count >= SV2_JD_PUSH_TOKEN_CANDIDATES ? oldest : NULL;
}

/* Allocation reissues must not change reconstruction order. An identical
 * redeclare, however, makes that retained snapshot the latest one again. */
static void note_snapshot_locked(struct sv2_jd_token *tok)
{
	struct sv2_jd_token *t;

	DL_FOREACH2(client_tokens_locked(tok->client_id), t, client_next)
		t->latest_snapshot = false;
	tok->snapshot_order = ++jd_snapshot_order;
	tok->latest_snapshot = true;
}

static bool token_user_match(const struct sv2_jd_token *t, const char *user)
{
	const char *u = user ? user : "";

	return !strcmp(t->user_identifier, u);
}

/* Newest undeclared token for client + user_identifier (allocate re-issue). */
static struct sv2_jd_token *
find_client_undeclared_token_locked(int64_t client_id, const char *user)
{
	struct sv2_jd_token *t, *best = NULL;

	DL_FOREACH2(client_tokens_locked(client_id), t, client_next) {
		if (t->declared)
			continue;
		if (!token_user_match(t, user))
			continue;
		if (!best || t->created >= best->created)
			best = t;
	}
	return best;
}

/* Oldest token for client + user (declared or not) — fair re-issue under limits. */
static struct sv2_jd_token *
find_client_oldest_token_locked(int64_t client_id, const char *user)
{
	struct sv2_jd_token *t, *oldest = NULL;

	DL_FOREACH2(client_tokens_locked(client_id), t, client_next) {
		if (!token_user_match(t, user))
			continue;
		if (!oldest || t->created < oldest->created)
			oldest = t;
	}
	return oldest;
}

/* Reclaim unused authorization metadata under pressure. Retained snapshots,
 * mining/worker pins and the parent of an in-progress redeclare stay valid. */
static bool free_oldest_unused_global_locked(const struct sv2_jd_token *protect)
{
	struct sv2_jd_token *t, *tmp, *oldest = NULL;

	HASH_ITER(hh, jd_tokens, t, tmp) {
		if (t == protect || t->job_refs || t->latest_snapshot || t->snapshot_order)
			continue;
		if (!oldest || t->created < oldest->created)
			oldest = t;
	}
	if (!oldest)
		return false;
	free_token_locked(oldest);
	return true;
}

/* Caller holds jd_lock. Whether client_id's address may have another token,
 * reclaiming that address's own unused ones to make room. Like the table,
 * retained snapshots, pins and protect stay. */
static bool source_room_locked(int64_t client_id, const struct sv2_jd_token *protect)
{
	struct jd_source *src = client_source_locked(client_id, false);

	/* Every client connecting has an address; one without isn't limited */
	while (src && src->address[0] && src->tokens >= SV2_JD_MAX_SOURCE_TOKENS) {
		struct sv2_jd_token *t, *tmp, *oldest = NULL;

		HASH_ITER(hh, jd_tokens, t, tmp) {
			if (t->source != src || t == protect || t->job_refs ||
			    t->latest_snapshot || t->snapshot_order)
				continue;
			if (!oldest || t->created < oldest->created)
				oldest = t;
		}
		if (!oldest)
			return false;
		/* Never the source's last token, so src stays */
		free_token_locked(oldest);
	}
	return true;
}

/* Caller holds jd_lock. Expire stale pending declares (client never sent
 * missing txs) */
static void expire_pending_locked(time_t now)
{
	int i;

	for (i = 0; i < pending_n; ) {
		if (now - pending_declares[i].created > SV2_JD_PENDING_TTL_SECS) {
			struct sv2_jd_pending *p = &pending_declares[i];

			LOGINFO("SV2 JD expiring stale pending declare client %"PRId64
				" req=%u", p->client_id, p->request_id);
			free_jd_pending_fields(p);
			memmove(&pending_declares[i], &pending_declares[i + 1],
				(pending_n - i - 1) * sizeof(*pending_declares));
			pending_n--;
			pending_shrink_locked();
		} else
			i++;
	}
}

static void expire_old_tokens_locked(time_t now)
{
	struct sv2_jd_token *t, *tmp;
	int expired = 0;

	HASH_ITER(hh, jd_tokens, t, tmp) {
		time_t ttl = t->declared ? SV2_JD_TOKEN_TTL_DECLARED_SECS
					 : SV2_JD_TOKEN_TTL_UNDECLARED_SECS;

		if (!t->job_refs && !t->latest_snapshot && now - t->created > ttl) {
			expired++;
			free_token_locked(t);
		}
	}
	if (expired)
		LOGINFO("SV2 JD expired %d mining job token(s) (remain=%d)",
			expired, jd_token_count);
	expire_pending_locked(now);
}

/* Caller holds jd_lock. Expiry looks through every token, so do it at most
 * once a second, rather than on every allocation and declaration. */
static void expire_tokens_due_locked(time_t now)
{
	static time_t last_expiry;

	if (now == last_expiry)
		return;
	last_expiry = now;
	expire_old_tokens_locked(now);
}

static struct sv2_jd_token *find_token_locked(const uint8_t *tok, uint8_t len)
{
	struct sv2_jd_token *t;

	/* Every token we issue is SV2_JD_TOKEN_BYTES and hashed on them */
	if (len != SV2_JD_TOKEN_BYTES)
		return NULL;
	HASH_FIND(hh, jd_tokens, tok, SV2_JD_TOKEN_BYTES, t);
	return t;
}

/* Caller holds jd_lock. */
static int pending_count_client_locked(int64_t client_id)
{
	int i, n = 0;

	for (i = 0; i < pending_n; i++) {
		if (pending_declares[i].client_id == client_id)
			n++;
	}
	return n;
}

/* Caller holds jd_lock. How many are from the same address as client_id, or 0
 * if it has none and so isn't limited by it. */
static int pending_count_source_locked(int64_t client_id)
{
	char address[INET6_ADDRSTRLEN], other[INET6_ADDRSTRLEN];
	int i, n = 0;

	client_address_locked(client_id, address);
	if (!address[0])
		return 0;
	for (i = 0; i < pending_n; i++) {
		client_address_locked(pending_declares[i].client_id, other);
		if (!strcmp(address, other))
			n++;
	}
	return n;
}

/* Caller holds jd_lock. True if another pending declare may be queued. */
static bool pending_may_add_locked(int64_t client_id)
{
	expire_pending_locked(time(NULL));
	if (pending_n >= SV2_JD_MAX_PENDING_GLOBAL)
		return false;
	if (pending_count_client_locked(client_id) >= SV2_JD_MAX_PENDING_PER_CLIENT)
		return false;
	if (pending_count_source_locked(client_id) >= SV2_JD_MAX_PENDING_PER_SOURCE)
		return false;
	return true;
}

/*
 * Caller holds jd_lock. Evict the n_evict oldest entries.
 *
 * uthash iterates in insertion order and created is stamped at insertion, so
 * the head of the table is the oldest entry — no search is needed. The former
 * rescan-per-eviction cost 256 full passes over up to SV2_JD_MAX_CACHE_TXS
 * entries under jd_lock, on the connector's receive thread, every time the
 * cache refilled to its cap.
 */
static void cache_evict_oldest_locked(int n_evict)
{
	struct sv2_tx_cache_ent *e, *tmp;
	int i = 0;

	HASH_ITER(hh, tx_cache, e, tmp) {
		if (i++ >= n_evict)
			break;
		HASH_DEL(tx_cache, e);
		tx_cache_count--;
		tx_cache_bytes -= e->raw_len;
		dealloc(e->raw);
		dealloc(e);
	}
}

/* Caller holds jd_lock. Takes ownership of raw, already hashed to wtxid and
 * copied without jd_lock, returning false if it's not wanted. */
static bool cache_put_tx_locked(uint8_t *raw, uint32_t raw_len, const uint8_t wtxid[32])
{
	struct sv2_tx_cache_ent *e;

	if (!raw || !raw_len)
		return false;
	HASH_FIND(hh, tx_cache, wtxid, 32, e);
	if (e)
		return false;
	/*
	 * Bound bytes as well as entries: a transaction runs to
	 * SV2_MAX_TX_BYTES, so an entry cap alone leaves the cache byte
	 * unbounded at 65536 * 4MiB. Evict until both budgets have room.
	 */
	while ((tx_cache_count >= SV2_JD_MAX_CACHE_TXS ||
		tx_cache_bytes + raw_len > SV2_JD_MAX_CACHE_BYTES) &&
	       tx_cache_count > 0)
		cache_evict_oldest_locked(SV2_JD_CACHE_EVICT_BATCH);
	if (tx_cache_count >= SV2_JD_MAX_CACHE_TXS ||
	    tx_cache_bytes + raw_len > SV2_JD_MAX_CACHE_BYTES)
		return false;
	e = ckzalloc(sizeof(*e));
	memcpy(e->wtxid, wtxid, 32);
	e->raw = raw;
	e->raw_len = raw_len;
	e->created = time(NULL);
	HASH_ADD(hh, tx_cache, wtxid, 32, e);
	tx_cache_count++;
	tx_cache_bytes += raw_len;
	return true;
}

static struct sv2_tx_cache_ent *cache_get(const uint8_t wtxid[32])
{
	struct sv2_tx_cache_ent *e;

	HASH_FIND(hh, tx_cache, wtxid, 32, e);
	return e;
}

static uint8_t *reply_frame(uint8_t msg_type, const uint8_t *payload, size_t payload_len,
			    size_t *replylen)
{
	uint8_t *frame = NULL;

	if (!sv2_build_frame(0, msg_type, payload, (uint32_t)payload_len, &frame, replylen))
		return NULL;
	return frame;
}

/* --- Bitcoin helpers: coinbase parse, block assemble (see sv2_tx.c) --- */

/*
 * Derive the extranonce gap size between coinbase_tx_prefix and
 * coinbase_tx_suffix.
 *
 * SV2: full coinbase = prefix || extranonce || suffix. The scriptSig length
 * field lives in the prefix; the prefix ends part-way through scriptSig.
 * Remaining scriptSig bytes are the extranonce (suffix then continues with
 * sequence / outputs / optional witness / locktime).
 *
 * SRI JobFactory (DeclareMiningJob) serialises BIP141 marker+flag (0x00 0x01)
 * into the prefix — same layout as NewExtendedMiningJob before strip. Must
 * skip those two bytes or enonce derivation fails and every declare is
 * rejected as missing/unfunded pool payout.
 *
 * Trying a wrong length (e.g. nonce2length=8 when full enonce is en1+en2=12)
 * misaligns sequence/outputs → bitcoind Unserialize throws
 * ReadCompactSize(): size too large and checkBlock IPC fails hard.
 */
static bool derive_coinbase_enonce_len(const uint8_t *prefix, uint16_t prefix_len,
				       uint8_t *enonce_len_out)
{
	const uint8_t *p = prefix, *end = prefix + prefix_len;
	uint64_t sslen;
	size_t ss_in_prefix;

	if (!prefix || !enonce_len_out || prefix_len < 42)
		return false;
	/* version */
	p += 4;
	/* Optional BIP141 marker (0x00) + flag, which Bitcoin requires be 1 */
	if (sv2_have_bytes(p, end, 2) && p[0] == 0x00 && p[1] != 0x00) {
		if (p[1] != 0x01)
			return false;
		p += 2;
	}
	/* single coinbase input */
	if (p >= end || *p != 0x01)
		return false;
	p++;
	/* prevout (32 + 4) */
	if (!sv2_have_bytes(p, end, 36))
		return false;
	p += 36;
	if (!sv2_read_compact_size(&p, end, &sslen) || sslen > 10000)
		return false;
	ss_in_prefix = (size_t)(end - p);
	if (ss_in_prefix > sslen)
		return false;
	if (sslen - ss_in_prefix > 255)
		return false;
	*enonce_len_out = (uint8_t)(sslen - ss_in_prefix);
	return true;
}

static void free_tx_snapshot(uint8_t **raws, uint32_t *lens, uint16_t count)
{
	uint16_t i;

	if (raws) {
		for (i = 0; i < count; i++)
			dealloc(raws[i]);
		dealloc(raws);
	}
	dealloc(lens);
}

struct wtxid_ord {
	const uint8_t *h;
	uint16_t idx;
};

static int wtxid_ord_cmp(const void *a, const void *b)
{
	const struct wtxid_ord *x = a, *y = b;

	return memcmp(x->h, y->h, 32);
}

static void pending_alloc_tx_slots(struct sv2_jd_pending *p)
{
	if (!p || !p->wtxid_count || p->tx_raws)
		return;
	p->tx_raws = ckzalloc(sizeof(uint8_t *) * p->wtxid_count);
	p->tx_lens = ckzalloc(sizeof(uint32_t) * p->wtxid_count);
}

/* Caller holds jd_lock. Copy any still-empty slots from the global cache. */
static bool pending_tx_bytes_add(struct sv2_jd_pending *p, uint32_t raw_len)
{
	if (!p || raw_len > SV2_JD_MAX_BLOCK_BYTES ||
	    p->tx_bytes > SV2_JD_MAX_BLOCK_BYTES - raw_len)
		return false;
	p->tx_bytes += raw_len;
	return true;
}

static bool pending_fill_from_cache_locked(struct sv2_jd_pending *p)
{
	uint16_t i;

	if (!p)
		return false;
	if (!p->wtxid_count)
		return true;
	if (!p->tx_raws)
		return false;
	for (i = 0; i < p->wtxid_count; i++) {
		struct sv2_tx_cache_ent *e;

		if (p->tx_raws[i])
			continue;
		e = cache_get(p->wtxid_list + (size_t)i * 32);
		if (!e)
			continue;
		if (!pending_tx_bytes_add(p, e->raw_len))
			return false;
		p->tx_lens[i] = e->raw_len;
		p->tx_raws[i] = ckalloc(e->raw_len);
		memcpy(p->tx_raws[i], e->raw, e->raw_len);
	}
	return true;
}

static uint16_t pending_collect_missing(const struct sv2_jd_pending *p,
					uint16_t *missing, uint16_t max_missing)
{
	uint16_t i, n = 0;

	if (!p || !p->wtxid_count)
		return 0;
	for (i = 0; i < p->wtxid_count && n < max_missing; i++) {
		if (!p->tx_raws || !p->tx_raws[i])
			missing[n++] = i;
	}
	return n;
}

static bool pending_txs_complete(const struct sv2_jd_pending *p)
{
	uint16_t i;

	if (!p)
		return false;
	if (!p->wtxid_count)
		return true;
	if (!p->tx_raws)
		return false;
	for (i = 0; i < p->wtxid_count; i++) {
		if (!p->tx_raws[i])
			return false;
	}
	return true;
}

static bool pending_rebuild_size_ok(const struct sv2_jd_pending *p,
				    uint8_t enonce_len)
{
	uint64_t total;

	if (!p)
		return false;
	total = 80 + sv2_compact_size_len((uint64_t)p->wtxid_count + 1) +
		p->coinbase_tx_prefix_len + enonce_len +
		p->coinbase_tx_suffix_len + p->tx_bytes;
	return total <= SV2_JD_MAX_BLOCK_BYTES;
}

/*
 * Accept only txs whose sha256d, already in hashes, matches a wtxid on this
 * pending, setting matched[] for those so the caller can cache them. p must be
 * the caller's own, as this copies transactions and runs without jd_lock.
 */
static bool pending_store_matching_txs(struct sv2_jd_pending *p,
				       uint8_t **txs, uint32_t *lens,
				       const uint8_t *hashes, bool *matched,
				       uint16_t ntx)
{
	struct wtxid_ord *ord, key, *hit;
	uint16_t i, j;
	const uint8_t *hash;

	if (!p)
		return false;
	if (!p->wtxid_count)
		return true;
	if (!p->wtxid_list || !p->tx_raws || !txs || !lens)
		return false;
	ord = ckalloc(sizeof(*ord) * p->wtxid_count);
	for (i = 0; i < p->wtxid_count; i++) {
		ord[i].h = p->wtxid_list + (size_t)i * 32;
		ord[i].idx = i;
	}
	qsort(ord, p->wtxid_count, sizeof(*ord), wtxid_ord_cmp);

	for (i = 0; i < ntx; i++) {
		if (!txs[i] || !lens[i])
			continue;
		hash = hashes + (size_t)i * 32;
		key.h = hash;
		key.idx = 0;
		hit = bsearch(&key, ord, p->wtxid_count, sizeof(*ord), wtxid_ord_cmp);
		if (!hit)
			continue;
		matched[i] = true;
		j = (uint16_t)(hit - ord);
		while (j > 0 && !memcmp(ord[j - 1].h, hash, 32))
			j--;
		for (; j < p->wtxid_count && !memcmp(ord[j].h, hash, 32); j++) {
			uint16_t idx = ord[j].idx;

			if (p->tx_raws[idx])
				continue;
			if (!pending_tx_bytes_add(p, lens[i])) {
				dealloc(ord);
				return false;
			}
			p->tx_lens[idx] = lens[i];
			p->tx_raws[idx] = ckalloc(lens[i]);
			memcpy(p->tx_raws[idx], txs[i], lens[i]);
		}
	}
	dealloc(ord);
	return true;
}

static uint64_t pending_snapshot_bytes(const struct sv2_jd_pending *p)
{
	uint64_t bytes;

	if (!p)
		return 0;
	bytes = p->tx_bytes + p->coinbase_tx_prefix_len +
		p->coinbase_tx_suffix_len + (uint64_t)p->wtxid_count * 32;
	if (p->wtxid_count)
		bytes += (uint64_t)p->wtxid_count *
			(sizeof(*p->tx_raws) + sizeof(*p->tx_lens));
	return bytes;
}

/* Caller holds jd_lock. */
static uint64_t token_snapshot_client_bytes_locked(int64_t client_id)
{
	struct sv2_jd_token *t;
	uint64_t bytes = 0;

	DL_FOREACH2(client_tokens_locked(client_id), t, client_next)
		bytes += t->snapshot_bytes;
	return bytes;
}

/* Caller holds jd_lock. */
static bool token_snapshot_may_add_locked(int64_t client_id, uint64_t bytes,
					  uint64_t retiring_bytes)
{
	uint64_t client_bytes;

	if (bytes > SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_GLOBAL ||
	    jd_token_snapshot_bytes - retiring_bytes >
		SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_GLOBAL - bytes)
		return false;
	client_bytes = token_snapshot_client_bytes_locked(client_id) - retiring_bytes;
	if (bytes > SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_CLIENT ||
	    client_bytes > SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_CLIENT - bytes)
		return false;
	return true;
}

/* Caller holds jd_lock. The bytes retained for the clients from src, but for
 * those of retire, with *oldest set to the oldest snapshot that can go to make
 * room, being neither in use nor its client's latest, and *spare to the bytes
 * of all such. */
static uint64_t source_snapshot_bytes_locked(const struct jd_source *src,
					     const struct sv2_jd_token *retire,
					     struct sv2_jd_token **oldest, uint64_t *spare)
{
	struct sv2_jd_token *t, *tmp;
	uint64_t bytes = 0;

	*oldest = NULL;
	*spare = 0;
	HASH_ITER(hh, jd_tokens, t, tmp) {
		if (t->source != src || t == retire)
			continue;
		bytes += t->snapshot_bytes;
		if (!t->snapshot_order || t->latest_snapshot || t->job_refs)
			continue;
		*spare += t->snapshot_bytes;
		if (!*oldest || t->snapshot_order < (*oldest)->snapshot_order)
			*oldest = t;
	}
	return bytes;
}

/* Caller holds jd_lock. Whether client_id's address may retain another bytes
 * once retire has gone, given that its older snapshots can go too. */
static bool source_snapshot_may_add_locked(int64_t client_id, uint64_t bytes,
					   const struct sv2_jd_token *retire)
{
	struct jd_source *src = client_source_locked(client_id, false);
	struct sv2_jd_token *oldest;
	uint64_t used, spare;

	if (!src || !src->address[0])
		return true;
	used = source_snapshot_bytes_locked(src, retire, &oldest, &spare);
	return used - spare + bytes <= SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_SOURCE;
}

/* Caller holds jd_lock. Make the room source_snapshot_may_add_locked() found. */
static void source_snapshot_make_room_locked(int64_t client_id, uint64_t bytes,
					     const struct sv2_jd_token *retire)
{
	struct jd_source *src = client_source_locked(client_id, false);
	struct sv2_jd_token *oldest;
	uint64_t spare;

	if (!src || !src->address[0])
		return;
	while (source_snapshot_bytes_locked(src, retire, &oldest, &spare) + bytes >
	       SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_SOURCE && oldest)
		free_token_snapshot_locked(oldest);
}

/*
 * Assemble candidate block for checkBlock.
 * Coinbase = prefix || zero_enonce[enonce_len] || suffix
 * Txs follow wtxid order from the pending's own copies (not the global cache).
 * Returns ckalloc'd block; *out_len set. NULL on failure.
 */
static uint8_t *assemble_candidate_block(const struct sv2_jd_pending *pend,
					 uint8_t enonce_len, size_t *out_len)
{
	uint32_t tip_ver, tip_ntime, tip_nbits;
	uint8_t prevhash_hdr[32];
	uint8_t *coinbase, *block, *p;
	size_t coinbase_len, body_len, total;
	uint16_t i;
	int ntx;
	uint8_t (*txids)[32];
	uint8_t merkle[32];
	uint32_t le;
	uint8_t **tx_raws;
	uint32_t *tx_lens;

	*out_len = 0;
	if (!stratifier_sv2_tip_for_jd(&tip_ver, &tip_ntime, &tip_nbits, prevhash_hdr)) {
		LOGINFO("SV2 JD no tip available for checkBlock");
		return NULL;
	}
	if (!pending_txs_complete(pend))
		return NULL;

	/* Policy: rough size before assembling (weight ≈ 4*vsize; use raw bytes) */
	{
		size_t est = pend->coinbase_tx_prefix_len + enonce_len +
			     pend->coinbase_tx_suffix_len + 80 + 9;

		if (est > SV2_JD_MAX_BLOCK_BYTES)
			return NULL;
	}

	tx_raws = pend->tx_raws;
	tx_lens = pend->tx_lens;

	coinbase_len = pend->coinbase_tx_prefix_len + enonce_len +
		       pend->coinbase_tx_suffix_len;
	coinbase = ckalloc(coinbase_len);
	memcpy(coinbase, pend->coinbase_tx_prefix, pend->coinbase_tx_prefix_len);
	if (enonce_len)
		memset(coinbase + pend->coinbase_tx_prefix_len, 0, enonce_len);
	memcpy(coinbase + pend->coinbase_tx_prefix_len + enonce_len,
	       pend->coinbase_tx_suffix, pend->coinbase_tx_suffix_len);

	ntx = 1 + (int)pend->wtxid_count;
	txids = ckalloc(sizeof(*txids) * (size_t)ntx);
	if (!sv2_bitcoin_txid(coinbase, coinbase_len, txids[0])) {
		dealloc(coinbase);
		dealloc(txids);
		return NULL;
	}

	body_len = coinbase_len;
	for (i = 0; i < pend->wtxid_count; i++) {
		if (!sv2_bitcoin_txid(tx_raws[i], tx_lens[i], txids[1 + i])) {
			dealloc(coinbase);
			dealloc(txids);
			return NULL;
		}
		body_len += tx_lens[i];
	}
	sv2_merkle_root_from_txids(txids, ntx, merkle);
	dealloc(txids);

	total = 80 + sv2_compact_size_len((uint64_t)ntx) + body_len;
	if (total > SV2_JD_MAX_BLOCK_BYTES) {
		dealloc(coinbase);
		return NULL;
	}
	block = ckalloc(total);
	p = block;
	/* header: version (declare wins if non-zero), prevhash, merkle, ntime, nbits, nonce=0 */
	le = htole32(pend->version ? pend->version : tip_ver);
	memcpy(p, &le, 4);
	p += 4;
	memcpy(p, prevhash_hdr, 32);
	p += 32;
	memcpy(p, merkle, 32);
	p += 32;
	le = htole32(tip_ntime);
	memcpy(p, &le, 4);
	p += 4;
	le = htole32(tip_nbits);
	memcpy(p, &le, 4);
	p += 4;
	memset(p, 0, 4); /* nonce */
	p += 4;
	sv2_write_compact_size(&p, (uint64_t)ntx);
	memcpy(p, coinbase, coinbase_len);
	p += coinbase_len;
	dealloc(coinbase);
	for (i = 0; i < pend->wtxid_count; i++) {
		memcpy(p, tx_raws[i], tx_lens[i]);
		p += tx_lens[i];
	}
	*out_len = (size_t)(p - block);
	return block;
}

/*
 * Tip-race rejects from checkBlock. SRI JDC only treats "stale-chain-tip" as
 * non-fatal; anything else (e.g. bad-cb-height) tears down the whole session.
 * Map these so a block arriving mid-declare does not force solo fallback.
 */
static bool reason_is_stale_tip(const char *reason)
{
	if (!reason || !reason[0])
		return false;
	if (!strcmp(reason, "stale-chain-tip") ||
	    !strcmp(reason, "bad-cb-height") ||
	    /* A JDC whose node is ahead of ours declares a coinbase with a BIP54
	     * nLockTime of its own height - 1, which is not final in a block at
	     * our lower tip. A tip disagreement, not a malformed template. */
	    !strcmp(reason, "bad-txns-nonfinal") ||
	    !strcmp(reason, "inconclusive-not-best-prevblk") ||
	    !strcmp(reason, "prev-blk-not-found") ||
	    !strcmp(reason, "time-too-old") ||
	    !strcmp(reason, "time-too-new"))
		return true;
	if (strstr(reason, "not-best-prev") || strstr(reason, "bad-cb-height"))
		return true;
	return false;
}

static uint8_t *error_declare(uint32_t request_id, const char *code, size_t *replylen)
{
	struct sv2_declare_mining_job_error err;
	uint8_t pbuf[512];
	size_t plen = 0;
	const char *out = code;

	/* Wire code JDC soft-fails on */
	if (reason_is_stale_tip(code))
		out = "stale-chain-tip";

	JD_STAT_INC(declare_error);
	if (out && !strcmp(out, "busy"))
		JD_STAT_INC(checkblock_busy);
	else if (out && !strcmp(out, "rate-limited"))
		JD_STAT_INC(declare_rate_limited);
	else if (out && (!strcmp(out, "invalid-template") ||
			  !strcmp(out, "block-assemble-failed") ||
			  !strcmp(out, "validation-unavailable") ||
			  !strcmp(out, "stale-chain-tip")))
		JD_STAT_INC(checkblock_fail);

	memset(&err, 0, sizeof(err));
	err.request_id = request_id;
	snprintf(err.error_code, sizeof(err.error_code), "%s", out ? out : "invalid-template");
	/*
	 * Remapping the code above keeps a JDC that only knows "stale-chain-tip"
	 * from tearing its session down, but it must not cost the client what
	 * bitcoind actually said. error_details is the field for exactly that, so
	 * the real reason still goes on the wire, verbatim, whenever the code we
	 * send is not the one we were given. Borrowed for the encode only; code
	 * outlives this call in every caller.
	 */
	if (out != code && code && code[0]) {
		err.error_details = (const uint8_t *)code;
		err.error_details_len = strlen(code);
	}
	if (!sv2_encode_declare_mining_job_error(pbuf, sizeof(pbuf), &plen, &err))
		return NULL;
	return reply_frame(SV2_MSG_DECLARE_MINING_JOB_ERROR, pbuf, plen, replylen);
}

/*
 * What a declared job commits to, for checking custom jobs and solutions
 * against it: the coinbase txid and merkle root with the extranonce zeroed,
 * and the coinbase's merkle branch. Witness data stays in the saved block.
 */
struct sv2_jd_commit {
	uint8_t enonce_len;
	bool valid;
	uint8_t coinbase_zero_txid[32], merkle_zero_root[32];
	uint8_t coinbase_path[32][32], coinbase_path_len;
};

/* This strips and hashes every transaction, so it runs without jd_lock, on a
 * pending that belongs to the caller. */
static void pending_commit_custom(const struct sv2_jd_pending *pend, uint8_t enonce_len,
				  struct sv2_jd_commit *cm)
{
	uint8_t *cb, (*txids)[32] = NULL;
	size_t len = pend->coinbase_tx_prefix_len + enonce_len + pend->coinbase_tx_suffix_len;
	unsigned int i, n;

	memset(cm, 0, sizeof(*cm));
	cm->enonce_len = enonce_len;
	cb = ckzalloc(len ? len : 1);
	memcpy(cb, pend->coinbase_tx_prefix, pend->coinbase_tx_prefix_len);
	memcpy(cb + pend->coinbase_tx_prefix_len + enonce_len,
	       pend->coinbase_tx_suffix, pend->coinbase_tx_suffix_len);
	if (!sv2_bitcoin_txid(cb, len, cm->coinbase_zero_txid)) {
		free(cb);
		return;
	}
	free(cb);
	txids = ckzalloc(((size_t)pend->wtxid_count + 1) * 32);
	for (i = 0; i < pend->wtxid_count; i++) {
		if (!sv2_bitcoin_txid(pend->tx_raws[i], pend->tx_lens[i], txids[i + 1]))
			goto out;
	}
	/* Cache the coinbase branch once; PushSolution need only hash its coinbase. */
	for (n = pend->wtxid_count + 1; n > 1; n = (n + 1) / 2) {
		memcpy(cm->coinbase_path[cm->coinbase_path_len++], txids[1], 32);
		for (i = 0; i < n; i += 2) {
			uint8_t pair[64];

			memcpy(pair, txids[i], 32);
			memcpy(pair + 32, txids[i + 1 < n ? i + 1 : i], 32);
			gen_hash(pair, txids[i / 2], sizeof(pair));
		}
	}
	memcpy(cm->merkle_zero_root, txids[0], 32);
	cm->valid = true;
out:
	free(txids);
}

static void token_set_commit(struct sv2_jd_token *tok, const struct sv2_jd_commit *cm)
{
	tok->have_custom_commitment = cm->valid;
	memcpy(tok->coinbase_zero_txid, cm->coinbase_zero_txid, 32);
	memcpy(tok->merkle_zero_root, cm->merkle_zero_root, 32);
	memcpy(tok->coinbase_path, cm->coinbase_path, sizeof(tok->coinbase_path));
	tok->coinbase_path_len = cm->coinbase_path_len;
}

/*
 * Steal pending rebuild material onto tok. tok must not already hold
 * coinbase/tx pointers (fresh or previously undeclared).
 */
static void token_steal_declare_locked(struct sv2_jd_token *tok,
				       struct sv2_jd_pending *pend,
				       uint8_t enonce_used, uint64_t snapshot_bytes,
				       const struct sv2_jd_commit *cm)
{
	tok->declared = true;
	/* The declared TTL starts when reconstruction material is installed. */
	tok->created = time(NULL);
	tok->version = pend->version;
	tok->enonce_len = enonce_used;
	tok->wtxid_count = pend->wtxid_count;
	tok->coinbase_tx_prefix = pend->coinbase_tx_prefix;
	tok->coinbase_tx_prefix_len = pend->coinbase_tx_prefix_len;
	tok->coinbase_tx_suffix = pend->coinbase_tx_suffix;
	tok->coinbase_tx_suffix_len = pend->coinbase_tx_suffix_len;
	tok->wtxid_list = pend->wtxid_list;
	tok->tx_raws = pend->tx_raws;
	tok->tx_lens = pend->tx_lens;
	token_set_commit(tok, cm);
	tok->snapshot_bytes = snapshot_bytes;
	jd_token_snapshot_bytes += snapshot_bytes;
	pend->coinbase_tx_prefix = NULL;
	pend->coinbase_tx_suffix = NULL;
	pend->wtxid_list = NULL;
	pend->tx_raws = NULL;
	pend->tx_lens = NULL;
	pend->tx_bytes = 0;
}

/* Caller holds jd_lock. New random token bytes not already in the table. */
static void token_fill_unique_locked(struct sv2_jd_token *tok)
{
	tok->token_len = SV2_JD_TOKEN_BYTES;
	do {
		fill_random(tok->token, SV2_JD_TOKEN_BYTES);
	} while (find_token_locked(tok->token, tok->token_len));
}

/*
 * Bind this declare to an immutable reconstruction token.
 *
 * First success on an Allocate token writes material in place. An identical
 * redeclare reuses that immutable snapshot; a changed redeclare mints a new
 * token so the previous generation stays available for retained custom jobs.
 * Success returns the bound token via pend->token.
 * 0 ok, 1 bad token/material, 2 busy, 3 oversized reconstruction, or
 * TOKEN_NEEDS_COMMIT if new material needs cm, which is too slow to build under
 * jd_lock: use token_accept_declare_relock().
 */
#define TOKEN_NEEDS_COMMIT 4
static int token_accept_declare_locked(struct sv2_jd_pending *pend,
				       uint8_t enonce_used,
				       const struct sv2_jd_commit *cm)
{
	struct sv2_jd_token *parent, *tok, *retire;
	uint64_t snapshot_bytes;

	expire_tokens_due_locked(time(NULL));
	parent = find_token_locked(pend->token, pend->token_len);
	if (!parent || parent->client_id != pend->client_id)
		return 1;
	/* Checking a declare releases jd_lock, and its client may have gone
	 * meanwhile. Its tokens went with it, but for those mining that are
	 * kept till they stop, and any it got now would be kept for good
	 * as its latest, charged to no address. */
	if (parent->orphaned || !client_id_live_locked(pend->client_id))
		return 1;
	/* An identical redeclare on the token already owning this immutable
	 * reconstruction snapshot needs no new generation. The parent's enonce
	 * length is the value that actually passed checkBlock; a later skip-check
	 * derivation need not reproduce it to reuse the same material. */
	if (parent->snapshot_order && parent->version == pend->version &&
	    parent->coinbase_tx_prefix_len == pend->coinbase_tx_prefix_len &&
	    parent->coinbase_tx_suffix_len == pend->coinbase_tx_suffix_len &&
	    parent->wtxid_count == pend->wtxid_count &&
	    (!parent->coinbase_tx_prefix_len ||
	     !memcmp(parent->coinbase_tx_prefix, pend->coinbase_tx_prefix,
		     parent->coinbase_tx_prefix_len)) &&
	    (!parent->coinbase_tx_suffix_len ||
	     !memcmp(parent->coinbase_tx_suffix, pend->coinbase_tx_suffix,
		     parent->coinbase_tx_suffix_len)) &&
	    (!parent->wtxid_count ||
	     !memcmp(parent->wtxid_list, pend->wtxid_list,
		     (size_t)parent->wtxid_count * 32))) {
		parent->created = time(NULL);
		note_snapshot_locked(parent);
		LOGDEBUG("SV2 JD identical redeclare reused token client %"PRId64,
			 pend->client_id);
		return 0;
	}
	if (!pending_txs_complete(pend) && !pending_fill_from_cache_locked(pend))
		return 3;
	if (!pending_txs_complete(pend))
		return 1;
	if (!pending_rebuild_size_ok(pend, enonce_used))
		return 3;
	if (!cm || cm->enonce_len != enonce_used)
		return TOKEN_NEEDS_COMMIT;
	snapshot_bytes = pending_snapshot_bytes(pend);
	retire = snapshot_to_retire_locked(pend->client_id);
	/* Account for replacement without dropping history on a failed declare. */
	if (!token_snapshot_may_add_locked(pend->client_id, snapshot_bytes,
					  retire ? retire->snapshot_bytes : 0) ||
	    !source_snapshot_may_add_locked(pend->client_id, snapshot_bytes, retire)) {
		LOGNOTICE("SV2 JD declare snapshot budget full client %"PRId64
			  " add=%"PRIu64" client=%"PRIu64" global=%"PRIu64,
			  pend->client_id, snapshot_bytes,
			  token_snapshot_client_bytes_locked(pend->client_id),
			  jd_token_snapshot_bytes);
		return 2;
	}
	if (!parent->declared) {
		source_snapshot_make_room_locked(pend->client_id, snapshot_bytes, retire);
		token_steal_declare_locked(parent, pend, enonce_used, snapshot_bytes, cm);
		note_snapshot_locked(parent);
		if (retire)
			free_token_snapshot_locked(retire);
		return 0;
	}

	while (jd_token_count >= SV2_JD_MAX_TOKENS_GLOBAL &&
	       free_oldest_unused_global_locked(parent))
		;
	if (jd_token_count >= SV2_JD_MAX_TOKENS_GLOBAL) {
		LOGNOTICE("SV2 JD declare token table full client %"PRId64
			  " — not replacing declared material", pend->client_id);
		return 2;
	}
	if (!source_room_locked(parent->client_id, parent)) {
		LOGNOTICE("SV2 JD declare tokens full for client %"PRId64"'s address"
			  " — not replacing declared material", pend->client_id);
		return 2;
	}

	source_snapshot_make_room_locked(pend->client_id, snapshot_bytes, retire);
	tok = ckzalloc(sizeof(*tok));
	token_fill_unique_locked(tok);
	tok->client_id = parent->client_id;
	snprintf(tok->user_identifier, sizeof(tok->user_identifier), "%s",
		 parent->user_identifier);
	tok->has_payout = parent->has_payout;
	if (parent->payout_script && parent->payout_script_len) {
		tok->payout_script_len = parent->payout_script_len;
		tok->payout_script = ckalloc(parent->payout_script_len);
		memcpy(tok->payout_script, parent->payout_script,
		       parent->payout_script_len);
	}
	token_steal_declare_locked(tok, pend, enonce_used, snapshot_bytes, cm);
	token_hash_locked(tok);
	note_snapshot_locked(tok);
	if (retire)
		free_token_snapshot_locked(retire);
	pend->token_len = tok->token_len;
	memcpy(pend->token, tok->token, tok->token_len);
	LOGINFO("SV2 JD declare minted new token client %"PRId64" (prior declared)",
		pend->client_id);
	return 0;
}

/*
 * Caller holds jd_lock and owns pend. Like token_accept_declare_locked(), but
 * if a commitment is needed, it's built after releasing jd_lock, which is then
 * taken again. So the caller must not rely on anything it found under jd_lock
 * before this.
 */
static int token_accept_declare_relock(struct sv2_jd_pending *pend, uint8_t enonce_used)
{
	struct sv2_jd_commit cm;
	int rc;

	rc = token_accept_declare_locked(pend, enonce_used, NULL);
	if (rc != TOKEN_NEEDS_COMMIT)
		return rc;
	mutex_unlock(&jd_lock);
	pending_commit_custom(pend, enonce_used, &cm);
	mutex_lock(&jd_lock);
	return token_accept_declare_locked(pend, enonce_used, &cm);
}

static const char *token_accept_error(int rc)
{
	if (rc == 2)
		return "busy";
	if (rc == 3)
		return "invalid-template";
	return "invalid-mining-job-token";
}

static uint8_t *success_declare(struct sv2_jd_pending *pend, size_t *replylen)
{
	struct sv2_declare_mining_job_success ok;
	uint8_t pbuf[512];
	size_t plen = 0;

	memset(&ok, 0, sizeof(ok));
	ok.request_id = pend->request_id;
	/* Bound reconstruction token for this generation (may be newly minted). */
	ok.new_mining_job_token_len = pend->token_len;
	memcpy(ok.new_mining_job_token, pend->token, pend->token_len);
	if (!sv2_encode_declare_mining_job_success(pbuf, sizeof(pbuf), &plen, &ok))
		return error_declare(pend->request_id, "internal-error", replylen);
	return reply_frame(SV2_MSG_DECLARE_MINING_JOB_SUCCESS, pbuf, plen, replylen);
}

static void free_jd_pending_fields(struct sv2_jd_pending *p)
{
	if (!p)
		return;
	dealloc(p->coinbase_tx_prefix);
	dealloc(p->coinbase_tx_suffix);
	free_tx_snapshot(p->tx_raws, p->tx_lens, p->wtxid_count);
	dealloc(p->wtxid_list);
	dealloc(p->missing);
	p->coinbase_tx_prefix = NULL;
	p->coinbase_tx_suffix = NULL;
	p->wtxid_list = NULL;
	p->tx_raws = NULL;
	p->tx_lens = NULL;
	p->tx_bytes = 0;
	p->missing = NULL;
}

static void free_jd_pending(struct sv2_jd_pending *p)
{
	if (!p)
		return;
	free_jd_pending_fields(p);
	dealloc(p);
}

/* Caller holds jd_lock. Drop one pending declare (e.g. after encode fail). */
static void remove_pending_declare_locked(int64_t client_id, uint32_t request_id)
{
	int i;

	for (i = 0; i < pending_n; i++) {
		if (pending_declares[i].client_id != client_id ||
		    pending_declares[i].request_id != request_id)
			continue;
		free_jd_pending_fields(&pending_declares[i]);
		memmove(&pending_declares[i], &pending_declares[i + 1],
			(pending_n - i - 1) * sizeof(*pending_declares));
		pending_n--;
		pending_shrink_locked();
		return;
	}
}

/*
 * Fast path: identical tip-scoped template recently validated — no IPC.
 * Returns Success/Error frame, or NULL if full checkBlock is required.
 */
static uint8_t *try_coalesce_declare(struct sv2_jd_pending *pend, size_t *replylen)
{
	uint8_t thash[32], prev[32], prev2[32];
	uint8_t enonce_used = SV2_JD_DEFAULT_ENONCE_LEN, checked;
	struct sv2_jd_commit cm;
	time_t now = time(NULL);
	bool hit = false;
	int rc;

	jd_tip_prev(prev);
	template_hash(pend, prev, thash);
	/* The tip may have moved while hashing */
	jd_tip_prev(prev2);
	if (memcmp(prev, prev2, 32))
		return NULL;

	ensure_lock();
	mutex_lock(&jd_lock);
	if (!coalesce_lookup_locked(thash, &enonce_used, now)) {
		mutex_unlock(&jd_lock);
		return NULL;
	}
	mutex_unlock(&jd_lock);
	/* The cached length was checked against whoever declared it first,
	 * so check it funds this declare's own payout */
	checked = enonce_used;
	if (!pending_funds_payout(pend, checked, NULL))
		return NULL;
	mutex_lock(&jd_lock);
	/* Only still a hit with the length just checked */
	if (!coalesce_lookup_locked(thash, &enonce_used, now) || enonce_used != checked) {
		mutex_unlock(&jd_lock);
		return NULL;
	}
	rc = token_accept_declare_locked(pend, enonce_used, NULL);
	if (rc == TOKEN_NEEDS_COMMIT) {
		mutex_unlock(&jd_lock);
		pending_commit_custom(pend, enonce_used, &cm);
		mutex_lock(&jd_lock);
		/* Only still a hit if the tip hasn't changed, clearing the cache */
		if (coalesce_lookup_locked(thash, &enonce_used, now) &&
		    enonce_used == cm.enonce_len)
			rc = token_accept_declare_locked(pend, enonce_used, &cm);
		else {
			mutex_unlock(&jd_lock);
			return NULL;
		}
	}
	if (rc) {
		mutex_unlock(&jd_lock);
		return error_declare(pend->request_id, token_accept_error(rc), replylen);
	}
	hit = true;
	mutex_unlock(&jd_lock);

	if (!hit)
		return NULL;

	JD_STAT_INC(coalesce_hit);
	JD_STAT_INC(declare_ok);
	LOGINFO("SV2 JD DeclareMiningJob coalesced client %"PRId64" req=%u "
		"(ok=%"PRIu64" coalesce=%"PRIu64")",
		pend->client_id, pend->request_id,
		JD_STAT_GET(declare_ok), JD_STAT_GET(coalesce_hit));
	return success_declare(pend, replylen);
}

/*
 * Run checkBlock on assembled candidate. Caller already reserved an inflight
 * slot via checkblock_try_begin(); this always calls checkblock_end().
 * Blocks the calling worker thread on IPC — never the creceiver.
 */
static uint8_t *finalize_declare_check(struct sv2_jd_pending *pend, size_t *replylen)
{
	uint8_t *block = NULL;
	size_t blen = 0;
	uint8_t enonce_try[SV2_JD_ENONCE_MAX_TRIES];
	unsigned enonce_ntry = 0;
	uint8_t enonce_used = SV2_JD_DEFAULT_ENONCE_LEN;
	uint8_t thash[32], prev[32];
	unsigned ti;
	int valid = 0;
	char reason[256] = "", debug[512] = "";
	bool any_ipc = false, unfunded = false;
	time_t now = time(NULL);

	/* Tip identity for this validation; only coalesce-note if still same after. */
	jd_tip_prev(prev);
	template_hash(pend, prev, thash);

	/*
	 * Extranonce length: prefer coinbase-derived (SRI JDC = full en1+en2),
	 * then conf en1+en2 if different. Cap at SV2_JD_ENONCE_MAX_TRIES — do
	 * not walk a long fallback list (each try is a full ConnectBlock).
	 */
	{
		uint8_t derived = 0;
		uint8_t conf_sum = 0;

		if (derive_coinbase_enonce_len(pend->coinbase_tx_prefix,
					       pend->coinbase_tx_prefix_len,
					       &derived)) {
			enonce_try[enonce_ntry++] = derived;
			LOGDEBUG("SV2 JD declare enonce_len derived=%u from coinbase",
				 derived);
		}
		if (ckpool.nonce1length > 0 && ckpool.nonce2length > 0 &&
		    ckpool.nonce1length + ckpool.nonce2length <= 255)
			conf_sum = (uint8_t)(ckpool.nonce1length + ckpool.nonce2length);
		if (conf_sum && enonce_ntry < SV2_JD_ENONCE_MAX_TRIES) {
			unsigned u;
			bool seen = false;

			for (u = 0; u < enonce_ntry; u++) {
				if (enonce_try[u] == conf_sum) {
					seen = true;
					break;
				}
			}
			if (!seen)
				enonce_try[enonce_ntry++] = conf_sum;
		}
		if (!enonce_ntry)
			enonce_try[enonce_ntry++] = SV2_JD_DEFAULT_ENONCE_LEN;
	}

	for (ti = 0; ti < enonce_ntry; ti++) {
		dealloc(block);
		block = NULL;
		/* The payout was only checked with the derived length, and a
		 * different length moves where the outputs start, so the
		 * coinbase checkBlock might accept could pay someone else */
		if (!pending_funds_payout(pend, enonce_try[ti], NULL)) {
			unfunded = true;
			LOGNOTICE("SV2 JD declare client %"PRId64" req=%u coinbase does "
				  "not fund payout with enonce=%u", pend->client_id,
				  pend->request_id, enonce_try[ti]);
			continue;
		}
		block = assemble_candidate_block(pend, enonce_try[ti], &blen);
		if (!block)
			continue;
		enonce_used = enonce_try[ti];
#ifdef HAVE_CAPNP
		if (ckpool.btc_validation_svc &&
		    mining_ipc_service_ready(ckpool.btc_validation_svc)) {
			mining_block_check_options opts = mining_check_opts_template();

			if (mining_ipc_check_block(ckpool.btc_validation_svc,
						   block, blen, &opts, &valid,
						   reason, sizeof(reason),
						   debug, sizeof(debug)) == 0) {
				any_ipc = true;
				if (valid)
					break;
				LOGINFO("SV2 JD checkBlock reject enonce=%u: %s (%s)",
					enonce_try[ti], reason, debug);
				if (reason_is_stale_tip(reason))
					break;
			} else {
				LOGWARNING("SV2 JD checkBlock IPC call failed "
					   "enonce=%u block_len=%zu — trying next",
					   enonce_try[ti], blen);
				JD_STAT_INC(checkblock_fail);
				valid = 0;
			}
		} else
#endif
		{
			/*
			 * No validation IPC: fail closed.
			 * Structural assembly is not consensus-valid proof —
			 * never DeclareMiningJob.Success without checkBlock.
			 * any_ipc stays false → error "validation-unavailable".
			 */
			LOGWARNING("SV2 JD checkBlock skipped (no validation svc) — "
				   "rejecting declare (validation-unavailable)");
			valid = 0;
			break;
		}
	}

	if (!block) {
		checkblock_end();
		return error_declare(pend->request_id, unfunded ? "invalid-coinbase-tx" :
				     "block-assemble-failed", replylen);
	}
	if (!valid) {
		const char *code;

		dealloc(block);
		checkblock_end();
		if (!any_ipc)
			code = "validation-unavailable";
		else if (reason[0])
			code = reason;
		else
			code = "invalid-template";
		return error_declare(pend->request_id, code, replylen);
	}

	/* checkBlock has passed; the candidate itself is of no further use. */
	dealloc(block);

	/*
	 * Only coalesce-note if tip identity is unchanged since pre-IPC hash.
	 * If the tip moved during checkBlock, still accept the token but do not
	 * cache under the new tip (that would skip validation on the new tip).
	 */
	{
		uint8_t prev_post[32];
		bool tip_stable;
		int rc;

		ensure_lock();
		mutex_lock(&jd_lock);
		rc = token_accept_declare_relock(pend, enonce_used);
		mutex_unlock(&jd_lock);
		if (rc) {
			checkblock_end();
			return error_declare(pend->request_id, token_accept_error(rc),
					     replylen);
		}
		/* Not under jd_lock, as reading the tip takes stratifier locks */
		jd_tip_prev(prev_post);
		tip_stable = !memcmp(prev, prev_post, 32);
		if (tip_stable) {
			mutex_lock(&jd_lock);
			coalesce_note_locked(thash, enonce_used, now);
			mutex_unlock(&jd_lock);
		}
	}
	checkblock_end();

	JD_STAT_INC(declare_ok);
	/* Session self-tested; later declares skip checkBlock (shared + solo). */
	{
		struct sv2_jd_client *c;

		ensure_lock();
		mutex_lock(&jd_lock);
		HASH_FIND_I64(jd_clients, &pend->client_id, c);
		if (c)
			c->checkblock_ok = true;
		mutex_unlock(&jd_lock);
	}
	LOGNOTICE("SV2 JD DeclareMiningJob checkBlock OK client %"PRId64
		  " req=%u wtxids=%u block=%zu enonce=%u (ok=%"PRIu64" fail=%"PRIu64
		  " busy=%"PRIu64") (session validated)",
		  pend->client_id, pend->request_id, pend->wtxid_count, blen, enonce_used,
		  JD_STAT_GET(declare_ok), JD_STAT_GET(checkblock_fail),
		  JD_STAT_GET(checkblock_busy));
	return success_declare(pend, replylen);
}

/* Worker: run checkBlock off the creceiver and send the reply async. */
static void jd_validate_process(struct sv2_jd_pending *pend)
{
	size_t replylen = 0;
	uint8_t *reply;

	if (!pend)
		return;
	reply = finalize_declare_check(pend, &replylen);
	if (reply && replylen)
		connector_sv2_send_plain(pend->client_id, reply, replylen);
	else
		dealloc(reply);
	free_jd_pending(pend);
}

static void jd_validate_q_init(void)
{
	/* Primary queue + N worker threads (shared lock) = max inflight. */
	jd_validate_q = create_ckmsgqs("jdval", (const void *)jd_validate_process,
				       SV2_JD_CHECKBLOCK_MAX_INFLIGHT);
}

/* Worker: submit a solved block off the creceiver. Single thread, so two
 * solutions arriving together stay serialised as they were when inline. */
static void jd_submit_process(struct jd_submit_job *job)
{
	process_push_solution(job);
}

static void jd_submit_q_init(void)
{
	jd_submit_q = create_ckmsgq("jdsubmit", (const void *)jd_submit_process);
}

/*
 * Session already passed one checkBlock — accept declare without IPC.
 * Local prechecks (token, payout rule, caps) already ran. Derive enonce for
 * PushSolution rebuild; submit path still fails closed at the node.
 */
static uint8_t *session_accept_declare_skip_check(struct sv2_jd_pending *pend,
						  size_t *replylen)
{
	uint8_t enonce_used = SV2_JD_DEFAULT_ENONCE_LEN;
	int rc;

	if (!derive_coinbase_enonce_len(pend->coinbase_tx_prefix,
					pend->coinbase_tx_prefix_len,
					&enonce_used))
		enonce_used = SV2_JD_DEFAULT_ENONCE_LEN;
	/* Exactly as the reconstructed coinbase will be */
	if (!pending_funds_payout(pend, enonce_used, NULL))
		return error_declare(pend->request_id, "invalid-coinbase-tx", replylen);

	ensure_lock();
	mutex_lock(&jd_lock);
	rc = token_accept_declare_relock(pend, enonce_used);
	if (rc) {
		mutex_unlock(&jd_lock);
		return error_declare(pend->request_id, token_accept_error(rc),
				     replylen);
	}
	mutex_unlock(&jd_lock);

	JD_STAT_INC(declare_ok);
	LOGINFO("SV2 JD DeclareMiningJob skip-check client %"PRId64
		" req=%u enonce=%u (session already validated)",
		pend->client_id, pend->request_id, enonce_used);
	return success_declare(pend, replylen);
}

/*
 * Start validation for a declare that has all txs.
 *
 * Solo:
 *   First successful checkBlock on this JD TCP session self-tests the client's
 *   JDC/template stack. Further declares on the same session skip checkBlock;
 *   every declare still enforces our local payout rule (miner script funded,
 *   other outs OK). Amount/fees are not re-checked at the node.
 *   Invalid later templates only waste the miner's own hashrate; submit
 *   fails closed. Reconnect → new session → one new full check. Tip change
 *   does not clear the session flag (coalesce cache is tip-scoped separately).
 *
 * Shared pool:
 *   Every template not already validated on this tip passes checkBlock, as
 *   shares on it are credited whether or not it could ever make a valid
 *   block, so the pool would pay for work that can't earn anything.
 *
 * Coalesce may complete synchronously. Otherwise checkBlock is queued and
 * *replylen stays 0 (reply later via connector_sv2_send_plain). On queue
 * success, steals buffer ownership from *pend_src.
 */
static uint8_t *start_declare_validation(struct sv2_jd_pending *pend_src,
					 size_t *replylen)
{
	struct sv2_jd_pending *pend;
	struct sv2_jd_client *c;
	uint8_t *coalesced;
	bool session_skip = false;

	*replylen = 0;
	/* Checked first, as it saves hashing the whole template to coalesce */
	ensure_lock();
	mutex_lock(&jd_lock);
	HASH_FIND_I64(jd_clients, &pend_src->client_id, c);
	if (ckpool.btcsolo && c && c->checkblock_ok)
		session_skip = true;
	mutex_unlock(&jd_lock);
	if (session_skip)
		return session_accept_declare_skip_check(pend_src, replylen);

	coalesced = try_coalesce_declare(pend_src, replylen);
	if (coalesced)
		return coalesced;

	if (!checkblock_try_begin()) {
		LOGNOTICE("SV2 JD checkBlock busy (inflight cap %d) client %"PRId64
			  " busy_total=%"PRIu64" (first-session check)",
			  SV2_JD_CHECKBLOCK_MAX_INFLIGHT, pend_src->client_id,
			  JD_STAT_GET(checkblock_busy) + 1);
		return error_declare(pend_src->request_id, "busy", replylen);
	}

	/* Heap-copy pending for worker lifetime. */
	pend = ckzalloc(sizeof(*pend));
	*pend = *pend_src;
	/*
	 * Validation does not need the ProvideMissing index list. Free it
	 * here — both pend and pend_src must drop the pointer or we leak
	 * once per declare that went through ProvideMissing.
	 */
	dealloc(pend->missing);
	pend->missing = NULL;
	pend->missing_count = 0;
	pend->awaiting_missing = false;
	/* Steal buffers from source so caller does not free them. */
	pend_src->coinbase_tx_prefix = NULL;
	pend_src->coinbase_tx_suffix = NULL;
	pend_src->wtxid_list = NULL;
	pend_src->tx_raws = NULL;
	pend_src->tx_lens = NULL;
	pend_src->missing = NULL;

	pthread_once(&jd_validate_once, jd_validate_q_init);
	if (!jd_validate_q || !ckmsgq_add(jd_validate_q, pend)) {
		checkblock_end();
		free_jd_pending(pend);
		return error_declare(pend_src->request_id, "busy", replylen);
	}
	LOGDEBUG("SV2 JD checkBlock queued client %"PRId64" req=%u (first-session)",
		 pend_src->client_id, pend_src->request_id);
	return NULL;
}

static uint8_t *handle_setup(struct sv2_jd_client *c, const uint8_t *payload,
			     uint32_t len, size_t *replylen)
{
	struct sv2_setup_connection sc;
	struct sv2_setup_connection_success ok;
	struct sv2_setup_connection_error err;
	uint8_t pbuf[64];
	size_t plen = 0;

	/* SetupConnection MUST be the first message (spec §3.6.1), so ignore any
	 * repeat. Once set, setup_ok and full_template never change, so queued
	 * allocations can read them without racing this. */
	if (c->setup_ok) {
		LOGINFO("SV2 JD client %"PRId64" ignoring repeated SetupConnection",
			c->client_id);
		return NULL;
	}
	if (!sv2_decode_setup_connection(payload, len, &sc))
		return NULL;
	if (sc.protocol != SV2_PROTOCOL_JOB_DECLARATION) {
		memset(&err, 0, sizeof(err));
		snprintf(err.error_code, sizeof(err.error_code), "unsupported-protocol");
		if (!sv2_encode_setup_connection_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_SETUP_CONNECTION_ERROR, pbuf, plen, replylen);
	}
	if (sc.min_version > 2 || sc.max_version < 2) {
		memset(&err, 0, sizeof(err));
		snprintf(err.error_code, sizeof(err.error_code), "protocol-version-mismatch");
		if (!sv2_encode_setup_connection_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_SETUP_CONNECTION_ERROR, pbuf, plen, replylen);
	}
	/* Spec §3.6.3: Error.flags lists only flags we do not support. */
	if (sc.flags & ~SV2_JD_FLAG_DECLARE_TX_DATA) {
		memset(&err, 0, sizeof(err));
		err.flags = sc.flags & ~SV2_JD_FLAG_DECLARE_TX_DATA;
		snprintf(err.error_code, sizeof(err.error_code), "unsupported-feature-flags");
		if (!sv2_encode_setup_connection_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_SETUP_CONNECTION_ERROR, pbuf, plen, replylen);
	}
	/* DECLARE_TX_DATA is required, not unsupported: Coinbase-only mode is
	 * not served, so refuse with flags = 0 (a non-flag condition). */
	if (!(sc.flags & SV2_JD_FLAG_DECLARE_TX_DATA)) {
		memset(&err, 0, sizeof(err));
		snprintf(err.error_code, sizeof(err.error_code), "full-template-mode-required");
		if (!sv2_encode_setup_connection_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_SETUP_CONNECTION_ERROR, pbuf, plen, replylen);
	}

	c->setup_ok = true;
	c->full_template = true;
	memset(&ok, 0, sizeof(ok));
	ok.used_version = 2;
	if (!sv2_encode_setup_connection_success(pbuf, sizeof(pbuf), &plen, &ok))
		return NULL;
	LOGNOTICE("SV2 JD SetupConnection ok client %"PRId64" vendor=%s full-template",
		  c->client_id, sc.vendor);
	return reply_frame(SV2_MSG_SETUP_CONNECTION_SUCCESS, pbuf, plen, replylen);
}

/*
 * Spec §6.4.3: pool payout is the first Allocate output's scriptPubKey.
 * Extract it from CompactSize-prefixed outputs blob (count + outputs).
 */
static bool extract_first_output_script(const uint8_t *outputs, uint16_t olen,
					uint8_t **script_out, uint8_t *script_len_out)
{
	const uint8_t *script;
	uint8_t slen;

	*script_out = NULL;
	*script_len_out = 0;
	/* Shared parse (sv2_cb.c) is zero-copy; tokens outlive the blob it points
	 * into, so keep our own copy. */
	if (!sv2_cb_first_output_script(outputs, olen, &script, &slen))
		return false;
	*script_out = ckalloc(slen);
	memcpy(*script_out, script, slen);
	*script_len_out = slen;
	return true;
}

/*
 * Spendable-output accounting:
 *   value == 0 → not spendable reward (commitment OK under any script)
 *   value > 0 on payout_script → payout_value
 *   value > 0 elsewhere → other_value (diverted / fee / etc.)
 */
/* Most satoshis any output, or all of them together, can hold */
#define SV2_JD_MAX_MONEY (21000000ULL * 100000000ULL)

/* False if value, or the total so far, is more than can exist, which would
 * otherwise let other outputs wrap their total round to look like nothing. */
static bool account_spendable_out(const uint8_t *payout, uint8_t payout_len,
				  const uint8_t *out_script, uint64_t out_len,
				  uint64_t value,
				  uint64_t *payout_value, uint64_t *other_value)
{
	if (value > SV2_JD_MAX_MONEY)
		return false;
	if (value == 0)
		return true;
	if (out_len == payout_len && !memcmp(out_script, payout, payout_len))
		*payout_value += value;
	else
		*other_value += value;
	return *payout_value <= SV2_JD_MAX_MONEY && *other_value <= SV2_JD_MAX_MONEY &&
	       *payout_value + *other_value <= SV2_JD_MAX_MONEY;
}

/*
 * Minimum pool payout accepted in shared mode: the block subsidy.
 *
 * Spec §6.4.3 pins the payout *destination* but not the amount ("JDC MUST
 * allocate sats into the pool payout output", no figure given), and a coinbase
 * that claims less than it is entitled to is valid to consensus — so a template
 * paying the pool one satoshi and forfeiting the rest passes checkBlock, is
 * accepted by the network, and does NOT fail closed on submit. Per-template
 * fees cannot be known here, but the subsidy is deterministic from height, so
 * floor on that and let fee variance alone. Catches gross underpayment,
 * whether a broken JDC fee calculation or a deliberate burn.
 *
 * Uses the subsidy one block *ahead* of our own tip: subsidy is non-increasing
 * with height, so if a block arrives between our tip and the client's declare
 * we can never floor above the true subsidy for the height they built on. The
 * cost is accepting the post-halving amount for the one block before a halving.
 *
 * Returns 0 (no floor) in solo mode, or before we have a workbase to ask.
 */
static uint64_t pool_min_payout(void)
{
	/* Regtest halves every 150 blocks, everything else every 210000. */
	const int interval = ckpool.regtest ? 150 : 210000;
	int height = stratifier_sv2_tip_height();
	int halvings;

	if (ckpool.btcsolo || height < 1)
		return 0;
	halvings = (height + 1) / interval;
	if (halvings >= 64)
		return 0;
	return (uint64_t)5000000000ULL >> halvings;
}

/*
 * Accept payout result for mode:
 *   shared pool — 100% of spendable value to pool script (other_value == 0),
 *                 and at least the block subsidy (see pool_min_payout)
 *   solo — miner payout script funded with value > 0; other outs (fee) OK
 *
 * Spec §6.4.3 requires of the client only that the pool payout output be funded
 * at all. The shared rule here is stricter than that, and deliberately so: the
 * spec's own remedy for a client that diverts reward is for the pool to "pay
 * proportionally smaller rewards for this job", which a share-accounted pool
 * has no means to do — there is no per-job reward knob to turn down. Refusing
 * the declare is the only lever we have, at the cost that the SV2 Job
 * Declaration rules only require the payout output be funded and do not
 * require 100% of spendable value to the pool — so what we refuse is stricter
 * than the protocol alone. DeclareMiningJob.Error also invites the client to
 * fall back to another pool. Solo pays the miner, so it needs no such rule.
 */
static bool payout_rule_ok(uint64_t payout_value, uint64_t other_value)
{
	uint64_t min_payout;

	if (payout_value == 0)
		return false;
	if (ckpool.btcsolo)
		return true;
	if (other_value)
		return false;
	min_payout = pool_min_payout();
	if (unlikely(payout_value < min_payout)) {
		LOGWARNING("SV2 JD coinbase pays pool %"PRIu64" sats, below subsidy floor "
			   "%"PRIu64" — refusing", payout_value, min_payout);
		return false;
	}
	return true;
}

/*
 * Walk CompactSize-prefixed output list (Allocate / SetCustomMiningJob shape).
 */
static bool outputs_blob_funds_payout(const uint8_t *blob, uint16_t blob_len,
				      const uint8_t *script, uint8_t script_len)
{
	const uint8_t *p, *end;
	uint64_t nout, i, slen, value;
	uint64_t payout_value = 0, other_value = 0;

	if (!blob || !blob_len || !script || !script_len)
		return false;
	p = blob;
	end = blob + blob_len;
	if (!sv2_read_compact_size(&p, end, &nout) || nout > 10000)
		return false;
	for (i = 0; i < nout; i++) {
		if (!sv2_have_bytes(p, end, 8))
			return false;
		/* value LE */
		value = (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
			((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
			((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
			((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
		p += 8;
		if (!sv2_read_compact_size(&p, end, &slen) || !sv2_have_bytes(p, end, slen))
			return false;
		if (!account_spendable_out(script, script_len, p, slen, value,
					   &payout_value, &other_value))
			return false;
		p += slen;
	}
	if (p != end)
		return false;
	return payout_rule_ok(payout_value, other_value);
}

/*
 * Full coinbase (prefix||enonce||suffix), possibly BIP141 witness form.
 */
static bool coinbase_tx_funds_payout(const uint8_t *tx, size_t len,
				     const uint8_t *script, uint8_t script_len,
				     bool *parse_ok)
{
	const uint8_t *p, *end;
	uint64_t i, nin, nout, n, value;
	uint64_t payout_value = 0, other_value = 0;
	bool witness = false;

	/* Lets the caller tell a structurally bad coinbase apart from a well
	 * formed one that breaks the payout rule — they need different advice. */
	if (parse_ok)
		*parse_ok = false;
	if (!tx || len < 10 || !script || !script_len)
		return false;
	p = tx;
	end = tx + len;
	p += 4; /* version */
	if (sv2_have_bytes(p, end, 2) && p[0] == 0x00 && p[1] == 0x01) {
		witness = true;
		p += 2;
	}
	/* A coinbase has exactly one input */
	if (!sv2_read_compact_size(&p, end, &nin) || nin != 1)
		return false;
	if (!sv2_have_bytes(p, end, 36))
		return false;
	p += 36;
	if (!sv2_read_compact_size(&p, end, &n) || n > UINT64_MAX - 4 ||
	    !sv2_have_bytes(p, end, n + 4))
		return false;
	p += n + 4;
	if (!sv2_read_compact_size(&p, end, &nout) || nout < 1 || nout > 100000)
		return false;
	for (i = 0; i < nout; i++) {
		if (!sv2_have_bytes(p, end, 8))
			return false;
		value = (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
			((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
			((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
			((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
		p += 8;
		if (!sv2_read_compact_size(&p, end, &n) || !sv2_have_bytes(p, end, n))
			return false;
		if (!account_spendable_out(script, script_len, p, n, value,
					   &payout_value, &other_value))
			return false;
		p += n;
	}
	/* The whole transaction must be accounted for, so bytes this parse
	 * skips can't be read differently by another, such as with a
	 * different extranonce length */
	if (witness) {
		uint64_t nitems;

		/* The flag with no witness is invalid, as tx_walk() has it */
		if (!sv2_read_compact_size(&p, end, &nitems) || !nitems || nitems > 100000)
			return false;
		for (i = 0; i < nitems; i++) {
			if (!sv2_read_compact_size(&p, end, &n) || !sv2_have_bytes(p, end, n))
				return false;
			p += n;
		}
	}
	if (!sv2_have_bytes(p, end, 4) || p + 4 != end)
		return false;
	if (parse_ok)
		*parse_ok = true;
	return payout_rule_ok(payout_value, other_value);
}

/*
 * Does the coinbase this declare would have with an extranonce of enonce_len
 * zero bytes fund its payout script? True if it has none to fund.
 */
static bool pending_funds_payout(const struct sv2_jd_pending *pend, uint8_t enonce_len,
				 bool *parse_ok)
{
	size_t cb_len;
	uint8_t *cb;
	bool funded;

	if (parse_ok)
		*parse_ok = true;
	if (!pend->payout_script_len)
		return true;
	cb_len = (size_t)pend->coinbase_tx_prefix_len + enonce_len + pend->coinbase_tx_suffix_len;
	cb = ckzalloc(cb_len);
	memcpy(cb, pend->coinbase_tx_prefix, pend->coinbase_tx_prefix_len);
	memcpy(cb + pend->coinbase_tx_prefix_len + enonce_len, pend->coinbase_tx_suffix,
	       pend->coinbase_tx_suffix_len);
	funded = coinbase_tx_funds_payout(cb, cb_len, pend->payout_script,
					  pend->payout_script_len, parse_ok);
	dealloc(cb);
	return funded;
}

/* Store Allocate first-output script on token (caller holds jd_lock). */
static void token_set_payout_from_outputs_locked(struct sv2_jd_token *tok,
						 const uint8_t *outputs,
						 uint16_t outputs_len)
{
	uint8_t *script = NULL;
	uint8_t slen = 0;

	if (!tok)
		return;
	dealloc(tok->payout_script);
	tok->payout_script = NULL;
	tok->payout_script_len = 0;
	tok->has_payout = false;
	if (!outputs_len)
		return;
	if (!extract_first_output_script(outputs, outputs_len, &script, &slen))
		return;
	tok->payout_script = script;
	tok->payout_script_len = slen;
	tok->has_payout = true;
}

/* Serialise one zero value output paying script. Returns its length. */
static uint16_t payout_output(uint8_t *out, size_t outsz, const uint8_t *script,
			      size_t script_len)
{
	uint8_t *p = out;

	/* count(1) + value(8)=0 + script_len(1) + script */
	if (outsz < 1 + 8 + 1 + script_len)
		return 0;
	*p++ = 0x01; /* output count */
	memset(p, 0, 8); /* 0 sats */
	p += 8;
	*p++ = (uint8_t)script_len;
	memcpy(p, script, script_len);
	p += script_len;
	return (uint16_t)(p - out);
}

/*
 * Build coinbase_tx_outputs for AllocateMiningJobToken.Success:
 * CompactSize-prefixed array of consensus outputs. First output is the pool
 * (or solo user) payout script with 0 sats (spec 6.4.3).
 *
 * Solo has no pool payout, so the JD user identity is the only address we will
 * ever constrain the coinbase to. No identity, one bitcoind rejects, or no
 * bitcoind to ask means no constraint at all, leaving the payout to the JDC's
 * own config: falling back to btcaddress there would hand the miner a
 * constraint funding the pool, which in solo with no btcaddress configured is
 * the donation address (see server_alive()). Solo passes an unconstrained token
 * by design. why, when non-NULL, takes the reason no constraint was built.
 *
 * A solo pool's donation is not taken from JD work. The JDC builds its own
 * coinbase and decides every amount in it: spec 6.4.3 only lets the JDS add
 * zero valued outputs and require sats in the first, so a percentage of a
 * reward whose fees vary by template can't be asked for here. Nor can it be
 * required when validating the declare, as nothing tells a JDC to fund a
 * donation output, so every standard JDC would be refused. Blocks found on JD
 * work pay the solo user in full, until the spec has a way to do otherwise.
 */
static uint16_t build_allocate_outputs(uint8_t *out, size_t outsz,
				       const char *user_identifier,
				       const char **why)
{
	char script[64], account[128];
	int script_len = 0;
	const char *addr = NULL;
	bool script_flag = false, segwit = false;

	if (outsz < 2)
		return 0;

	if (ckpool.btcsolo) {
		bool scr = false, seg = false;
		size_t n;

		if (!user_identifier || !user_identifier[0]) {
			if (why)
				*why = "no user identity sent";
			return 0;
		}
		/*
		 * The account is everything before the first '.' or '_', which is
		 * what generate_user() takes from a workername on the mining
		 * connection. A JD client is asked to send the same identity there
		 * as it authorises with, and that string
		 * usually names a worker, so without this normalisation a perfectly
		 * good address arrives here as "address.worker" and is rejected —
		 * silently paying whatever the fallback is. No address encoding
		 * contains either character, so a bare address passes untouched.
		 */
		n = strcspn(user_identifier, "._");
		if (!n || n >= sizeof(account)) {
			if (why)
				*why = "identity has no usable account name";
			return 0;
		}
		memcpy(account, user_identifier, n);
		account[n] = '\0';
		if (!stratifier_user_address(account, &scr, &seg) &&
		    !generator_checkaddr(account, &scr, &seg)) {
			if (why) {
				*why = generator_alive() ?
					"identity is not an address bitcoind accepts" :
					"no live bitcoind to validate identity";
			}
			return 0;
		}
		if (n != strlen(user_identifier)) {
			LOGINFO("SV2 JD identity %s pays its account %s",
				user_identifier, account);
		}
		addr = account;
		script_flag = scr;
		segwit = seg;
	} else if (ckpool.btcaddress) {
		addr = ckpool.btcaddress;
		script_flag = ckpool.script;
		segwit = ckpool.segwit;
	}
	if (!addr)
		return 0; /* empty outputs — JDC may still declare */

	script_len = address_to_txn(script, addr, script_flag, segwit);
	if (script_len < 1 || script_len > 42) {
		if (why)
			*why = "identity has no usable output script";
		return 0;
	}
	return payout_output(out, outsz, (uint8_t *)script, script_len);
}

/* Caller holds jd_lock. Is c still connected? */
static bool client_live_locked(const struct sv2_jd_client *c)
{
	struct sv2_jd_client *live;

	HASH_FIND_I64(jd_clients, &c->client_id, live);
	return live == c;
}

static uint8_t *handle_allocate(struct sv2_jd_client *c, const uint8_t *payload,
				uint32_t len, size_t *replylen)
{
	struct sv2_allocate_mining_job_token req;
	struct sv2_allocate_mining_job_token_success ok;
	struct sv2_jd_token *tok = NULL;
	uint8_t pbuf[512];
	uint8_t outputs[64];
	uint16_t outputs_len = 0;
	size_t plen = 0;
	time_t now;
	bool limited = false;
	bool reused = false;
	bool log_user;
	bool per_min_hit, global_full, source_full, live;
	struct jd_source *src;
	const char *reuse_note = NULL;
	const char *no_payout = NULL;

	if (!c->setup_ok || !c->full_template)
		return NULL;
	if (!sv2_decode_allocate_mining_job_token(payload, len, &req))
		return NULL;

	ensure_lock();
	mutex_lock(&jd_lock);
	now = time(NULL);
	if (!c->alloc_window_start || now >= c->alloc_window_start + 60) {
		c->alloc_window_start = now;
		c->alloc_count = 0;
	}
	/* Counts every request, as each may ask bitcoind about an address. One
	 * over the limit only ever gets a token the client has already. */
	per_min_hit = (c->alloc_count >= SV2_JD_MAX_TOKENS_PER_MIN);
	if (!per_min_hit)
		c->alloc_count++;
	log_user = !per_min_hit && !c->user_logged;
	if (log_user)
		c->user_logged = true;
	live = client_live_locked(c);
	mutex_unlock(&jd_lock);
	if (!live)
		return NULL;

	if (!per_min_hit) {
		outputs_len = build_allocate_outputs(outputs, sizeof(outputs),
						     req.user_identifier, &no_payout);
	}
	if (log_user) {
		LOGNOTICE("SV2 JD client %"PRId64" user identity %s%s%s", c->client_id,
			  req.user_identifier[0] ? req.user_identifier : "(none)",
			  no_payout ? ", no payout constraint: " : "",
			  no_payout ? no_payout : "");
	}

	/*
	 * Spec has AllocateMiningJobToken.Success only (no .Error). Never
	 * silent-drop on limits — JDC waits on request_id for a Success.
	 *
	 * Under pressure: re-issue this client's own token (prefer undeclared;
	 * else oldest declared/undeclared). Never mint past the per-min cap
	 * and preserve retained snapshots and mining pins.
	 */
	ensure_lock();
	mutex_lock(&jd_lock);
	/* Building the outputs may have blocked on bitcoind for long enough for
	 * the client to have left. Nothing would free a token created now. */
	if (!client_live_locked(c)) {
		mutex_unlock(&jd_lock);
		return NULL;
	}
	now = time(NULL);
	expire_tokens_due_locked(now);

	global_full = (jd_token_count >= SV2_JD_MAX_TOKENS_GLOBAL);
	src = client_source_locked(c->client_id, false);
	source_full = src && src->address[0] && src->tokens >= SV2_JD_MAX_SOURCE_TOKENS;

	if (per_min_hit || global_full || source_full) {
		struct sv2_jd_token *t, *oldest_any = NULL;

		limited = true;
		/* 1) Newest undeclared for this client+user */
		tok = find_client_undeclared_token_locked(c->client_id,
							 req.user_identifier);
		if (tok) {
			reused = true;
			reuse_note = "reissued undeclared token";
		} else {
			/* 2) Own oldest matching user (declared OK) */
			tok = find_client_oldest_token_locked(c->client_id,
							     req.user_identifier);
			if (tok) {
				reused = true;
				reuse_note = tok->declared ?
					"reissued own declared token" :
					"reissued own token";
			}
		}
		if (!reused) {
			/* 3) Any own token (user_identifier changed mid-session) */
			DL_FOREACH2(client_tokens_locked(c->client_id), t, client_next) {
				if (!oldest_any || t->created < oldest_any->created)
					oldest_any = t;
			}
			if (oldest_any) {
				tok = oldest_any;
				reused = true;
				reuse_note = "reissued own token (user fallback)";
			}
		}
		if (reused) {
			/* Refresh TTL so re-handout is not near expiry. */
			tok->created = now;
			/* Outputs always match the token's bound user. They
			 * come from the token as looking the user up can block
			 * on bitcoind, which must never happen under jd_lock. */
			if (per_min_hit || !token_user_match(tok, req.user_identifier)) {
				outputs_len = tok->has_payout ?
					payout_output(outputs, sizeof(outputs),
						      tok->payout_script,
						      tok->payout_script_len) : 0;
			}
			memset(&ok, 0, sizeof(ok));
			ok.request_id = req.request_id;
			ok.mining_job_token_len = tok->token_len;
			memcpy(ok.mining_job_token, tok->token, tok->token_len);
			ok.coinbase_tx_outputs = outputs_len ? outputs : NULL;
			ok.coinbase_tx_outputs_len = outputs_len;
		}
	}

	if (!reused) {
		/*
		 * Mint only under per-min budget; reclaim only unused metadata.
		 */
		if (per_min_hit) {
			/* No own token under per-min — cannot mint past cap. */
			mutex_unlock(&jd_lock);
			JD_STAT_INC(allocate_rate_limited);
			LOGWARNING("SV2 JD AllocateMiningJobToken per-min limit client %"PRId64
				   " with no token to reissue", c->client_id);
			return NULL;
		}
		while (jd_token_count >= SV2_JD_MAX_TOKENS_GLOBAL &&
		       free_oldest_unused_global_locked(NULL))
			;
		if (jd_token_count >= SV2_JD_MAX_TOKENS_GLOBAL) {
			mutex_unlock(&jd_lock);
			JD_STAT_INC(allocate_rate_limited);
			LOGWARNING("SV2 JD AllocateMiningJobToken table full client %"PRId64
				   " — no unused token slot",
				   c->client_id);
			return NULL;
		}
		if (!source_room_locked(c->client_id, NULL)) {
			mutex_unlock(&jd_lock);
			JD_STAT_INC(allocate_rate_limited);
			LOGWARNING("SV2 JD AllocateMiningJobToken client %"PRId64" from %s "
				   "— its address holds %d tokens", c->client_id, c->address,
				   SV2_JD_MAX_SOURCE_TOKENS);
			return NULL;
		}
		tok = ckzalloc(sizeof(*tok));
		token_fill_unique_locked(tok);
		tok->client_id = c->client_id;
		snprintf(tok->user_identifier, sizeof(tok->user_identifier), "%s",
			 req.user_identifier);
		tok->created = now;
		token_set_payout_from_outputs_locked(tok, outputs, outputs_len);
		token_hash_locked(tok);

		memset(&ok, 0, sizeof(ok));
		ok.request_id = req.request_id;
		ok.mining_job_token_len = tok->token_len;
		memcpy(ok.mining_job_token, tok->token, tok->token_len);
		ok.coinbase_tx_outputs = outputs_len ? outputs : NULL;
		ok.coinbase_tx_outputs_len = outputs_len;
	}
	mutex_unlock(&jd_lock);

	if (limited) {
		JD_STAT_INC(allocate_rate_limited);
		LOGNOTICE("SV2 JD AllocateMiningJobToken limited client %"PRId64
			  " req=%u %s",
			  c->client_id, req.request_id,
			  reuse_note ? reuse_note : "handled");
	}
	if (!sv2_encode_allocate_mining_job_token_success(pbuf, sizeof(pbuf), &plen, &ok))
		return NULL;
	JD_STAT_INC(allocate_ok);
	LOGINFO("SV2 JD allocated token client %"PRId64" user=%s req=%u outputs=%u%s",
		c->client_id, req.user_identifier, req.request_id, outputs_len,
		reused ? " (reused)" : "");
	return reply_frame(SV2_MSG_ALLOCATE_MINING_JOB_TOKEN_SUCCESS, pbuf, plen, replylen);
}

/* An allocation that has to wait for bitcoind to validate its address */
struct jd_deferred_alloc {
	struct sv2_jd_client *c; /* Holds a ref */
	uint32_t len;
	uint8_t payload[];
};

static void deferred_alloc_process(struct jd_deferred_alloc *d)
{
	struct sv2_jd_client *c = d->c;
	uint8_t *reply = NULL;
	size_t replylen = 0;
	bool live;

	mutex_lock(&jd_lock);
	live = client_live_locked(c);
	mutex_unlock(&jd_lock);
	if (live)
		reply = handle_allocate(c, d->payload, d->len, &replylen);
	if (reply && replylen)
		connector_sv2_send_plain(c->client_id, reply, replylen);
	else
		dealloc(reply);

	mutex_lock(&jd_lock);
	jd_deferred_allocs--;
	c->deferred_allocs--;
	client_unref_locked(c);
	mutex_unlock(&jd_lock);
	dealloc(d);
}

/* Separate from the mining protocol's queue so neither can fill the other's */
static void jd_allocq_init(void)
{
	jd_allocq = create_ckmsgq("jdalloc", (const void *)deferred_alloc_process);
}

/*
 * As with opening a mining channel, see defer_open() in sv2_strat.c, only
 * allocate on the thread that received the request if it can't block on
 * bitcoind. Returns false if it can't, so doesn't need to wait.
 */
static bool defer_allocate(struct sv2_jd_client *c, const uint8_t *payload, uint32_t len)
{
	struct sv2_allocate_mining_job_token req;
	struct jd_deferred_alloc *d;
	bool full;

	/* Only solo mode pays whoever the client says it is */
	if (!ckpool.btcsolo || !c->setup_ok || !c->full_template ||
	    !sv2_decode_allocate_mining_job_token(payload, len, &req) ||
	    stratifier_sv2_identity_resolved(req.user_identifier))
		return false;

	/* It has been decoded so anything past the largest message is junk */
	if (len > SV2_JD_MAX_ALLOCATE_PAYLOAD)
		len = SV2_JD_MAX_ALLOCATE_PAYLOAD;
	pthread_once(&jd_allocq_once, jd_allocq_init);

	mutex_lock(&jd_lock);
	full = c->deferred_allocs >= SV2_JD_MAX_DEFERRED_CLIENT ||
	       jd_deferred_allocs >= SV2_JD_MAX_DEFERRED_GLOBAL;
	if (!full) {
		c->deferred_allocs++;
		jd_deferred_allocs++;
		c->refs++;
	}
	mutex_unlock(&jd_lock);

	if (unlikely(full)) {
		/* There's no error response to send for this */
		JD_STAT_INC(allocate_rate_limited);
		LOGWARNING("SV2 JD AllocateMiningJobToken client %"PRId64
			   " dropped, too many waiting on address checks", c->client_id);
		return true;
	}

	d = ckalloc(sizeof(*d) + len);
	d->c = c;
	d->len = len;
	memcpy(d->payload, payload, len);
	ckmsgq_add(jd_allocq, d);
	return true;
}

/* Blocks must be at least version 4, whichever of the bits that can be rolled
 * a miner changes. A custom job's version only differs from its declare's in
 * those. */
static bool valid_block_version(uint32_t version)
{
	return (int32_t)(version & ~SV2_BIP323_VERSION_MASK) >= 4;
}

static uint8_t *handle_declare(struct sv2_jd_client *c, const uint8_t *payload,
			       uint32_t len, size_t *replylen)
{
	struct sv2_declare_mining_job decl;
	struct sv2_jd_token *tok;
	struct sv2_jd_pending pend_local;
	uint16_t missing[SV2_MAX_JD_TXNS];
	uint16_t nmiss = 0;
	uint32_t req_id = 0;
	uint8_t pbuf[65536];
	uint8_t payout_script[255];
	uint8_t payout_script_len = 0;
	size_t plen = 0;

	memset(&decl, 0, sizeof(decl));
	if (!c->setup_ok || !c->full_template)
		return NULL;
	if (!sv2_decode_declare_mining_job(payload, len, &decl))
		return NULL;
	req_id = decl.request_id;

	if (!decl.mining_job_token_len) {
		sv2_declare_mining_job_free(&decl);
		return error_declare(req_id, "invalid-mining-job-token", replylen);
	}
	if (!decl.coinbase_tx_prefix_len || !decl.coinbase_tx_suffix_len) {
		sv2_declare_mining_job_free(&decl);
		return error_declare(req_id, "invalid-coinbase", replylen);
	}
	if (decl.wtxid_count > SV2_MAX_JD_TXNS) {
		sv2_declare_mining_job_free(&decl);
		return error_declare(req_id, "too-many-transactions", replylen);
	}
	if (!valid_block_version(decl.version)) {
		LOGNOTICE("SV2 JD DeclareMiningJob invalid version %08x client %"PRId64" req=%u",
			  decl.version, c->client_id, req_id);
		sv2_declare_mining_job_free(&decl);
		return error_declare(req_id, "invalid-template", replylen);
	}

	/* Per-client declare rate limit */
	{
		time_t now = time(NULL);
		bool limited = false;

		ensure_lock();
		mutex_lock(&jd_lock);
		if (!c->declare_window_start || now >= c->declare_window_start + 60) {
			c->declare_window_start = now;
			c->declare_count = 0;
		}
		if (c->declare_count >= SV2_JD_MAX_DECLARES_PER_MIN)
			limited = true;
		else
			c->declare_count++;
		mutex_unlock(&jd_lock);
		if (limited) {
			sv2_declare_mining_job_free(&decl);
			LOGNOTICE("SV2 JD DeclareMiningJob rate-limited client %"PRId64,
				  c->client_id);
			return error_declare(req_id, "rate-limited", replylen);
		}
	}

	ensure_lock();
	mutex_lock(&jd_lock);
	/* Expire only when allocating; do not drop tokens mid-declare path. */
	tok = find_token_locked(decl.mining_job_token, decl.mining_job_token_len);
	if (!tok || tok->client_id != c->client_id) {
		char hex[33];
		unsigned n = decl.mining_job_token_len;

		if (n > 16)
			n = 16;
		__bin2hex(hex, decl.mining_job_token, n);
		LOGNOTICE("SV2 JD DeclareMiningJob invalid token client %"PRId64
			  " req=%u tok_len=%u tok0=%s pool_tokens=%d%s",
			  c->client_id, req_id, decl.mining_job_token_len, hex,
			  jd_token_count,
			  tok ? " (client_id mismatch)" : " (not found — expired or never issued)");
		mutex_unlock(&jd_lock);
		sv2_declare_mining_job_free(&decl);
		return error_declare(req_id, "invalid-mining-job-token", replylen);
	}
	/* Our rule: shared = 100% spendable to pool; solo = miner script funded. */
	if (tok->has_payout && tok->payout_script && tok->payout_script_len) {
		bool derived = false, parse_ok = false;
		uint8_t en_len = 0;
		uint8_t *cb = NULL;
		size_t cb_len = 0;
		bool funded = false;
		uint8_t *script = payout_script;
		uint8_t script_len = tok->payout_script_len;

		/* Copy payout script so we can unlock before parsing coinbase,
		 * and check it again for any other extranonce length tried. */
		memcpy(script, tok->payout_script, script_len);
		payout_script_len = script_len;
		mutex_unlock(&jd_lock);

		if (!derive_coinbase_enonce_len(decl.coinbase_tx_prefix,
						decl.coinbase_tx_prefix_len, &en_len)) {
			LOGNOTICE("SV2 JD DeclareMiningJob coinbase prefix unparseable "
				  "(enonce gap) client %"PRId64" req=%u prefix_len=%u",
				  c->client_id, req_id, decl.coinbase_tx_prefix_len);
		} else {
			derived = true;
			cb_len = (size_t)decl.coinbase_tx_prefix_len + en_len +
				 decl.coinbase_tx_suffix_len;
			cb = ckalloc(cb_len);
			memcpy(cb, decl.coinbase_tx_prefix, decl.coinbase_tx_prefix_len);
			if (en_len)
				memset(cb + decl.coinbase_tx_prefix_len, 0, en_len);
			memcpy(cb + decl.coinbase_tx_prefix_len + en_len,
			       decl.coinbase_tx_suffix, decl.coinbase_tx_suffix_len);
			funded = coinbase_tx_funds_payout(cb, cb_len, script, script_len,
							  &parse_ok);
			dealloc(cb);
		}
		if (!funded) {
			if (derived && !parse_ok) {
				/*
				 * The gap was derived but the assembled coinbase did
				 * not parse. derive_coinbase_enonce_len takes the
				 * entire scriptSig tail as the extranonce, so a JDC
				 * that leaves scriptSig bytes *after* the extranonce
				 * over-derives the gap and misaligns everything past
				 * it. Say that rather than blaming the payout rule,
				 * which otherwise reads as a 100% rejection rate for
				 * no visible reason.
				 */
				LOGNOTICE("SV2 JD DeclareMiningJob coinbase unparseable at "
					  "derived enonce len %u client %"PRId64" req=%u — "
					  "extranonce must be the final bytes of the "
					  "coinbase scriptSig", en_len, c->client_id, req_id);
			} else if (derived) {
				LOGNOTICE("SV2 JD DeclareMiningJob %s client %"PRId64" req=%u",
					  ckpool.btcsolo ? "missing/unfunded miner payout"
							 : "spendable payout not 100% to pool script",
					  c->client_id, req_id);
			}
			/* !derived already logged the prefix-unparseable case above. */
			sv2_declare_mining_job_free(&decl);
			/* Standard DeclareMiningJob.Error code (SRI invalid-coinbase-tx) */
			return error_declare(req_id, "invalid-coinbase-tx", replylen);
		}
	} else {
		bool no_payout = !ckpool.btcsolo;

		mutex_unlock(&jd_lock);
		/*
		 * No payout constraint was advertised at Allocate, so the payout
		 * rule has nothing to enforce. Solo miners own their own risk,
		 * but for a shared pool this is the only thing standing between
		 * a declared coinbase and reward redirection — fail closed rather
		 * than open.
		 * Only reachable if build_allocate_outputs() produced no script,
		 * which needs a btcaddress that startup already validated.
		 */
		if (unlikely(no_payout)) {
			LOGWARNING("SV2 JD DeclareMiningJob no pool payout script on token "
				   "client %"PRId64" req=%u, refusing declare", c->client_id,
				   req_id);
			sv2_declare_mining_job_free(&decl);
			return error_declare(req_id, "invalid-coinbase-tx", replylen);
		}
	}

	/* Steal owned buffers from decl into pending */
	memset(&pend_local, 0, sizeof(pend_local));
	pend_local.request_id = req_id;
	pend_local.client_id = c->client_id;
	pend_local.created = time(NULL);
	pend_local.token_len = decl.mining_job_token_len;
	memcpy(pend_local.token, decl.mining_job_token, decl.mining_job_token_len);
	pend_local.version = decl.version;
	pend_local.coinbase_tx_prefix = decl.coinbase_tx_prefix;
	pend_local.coinbase_tx_prefix_len = decl.coinbase_tx_prefix_len;
	pend_local.coinbase_tx_suffix = decl.coinbase_tx_suffix;
	pend_local.coinbase_tx_suffix_len = decl.coinbase_tx_suffix_len;
	pend_local.wtxid_list = decl.wtxid_list;
	pend_local.wtxid_count = decl.wtxid_count;
	memcpy(pend_local.payout_script, payout_script, payout_script_len);
	pend_local.payout_script_len = payout_script_len;
	decl.coinbase_tx_prefix = NULL;
	decl.coinbase_tx_suffix = NULL;
	decl.wtxid_list = NULL;
	sv2_declare_mining_job_free(&decl); /* free excess only */
	pending_alloc_tx_slots(&pend_local);

	/*
	 * No getrawtransaction prefetch: declare lists *wtxids*, but Core's
	 * getrawtransaction is keyed by *txid*. For segwit they differ, so
	 * almost every RPC misses and spams -5 "No such mempool transaction".
	 * Full-Template path: ProvideMissingTransactions from the JDC, which
	 * already has the raw txs from the template provider. Cache hits still
	 * come from prior ProvideMissing on this tip.
	 */
	ensure_lock();
	mutex_lock(&jd_lock);
	if (!pending_fill_from_cache_locked(&pend_local)) {
		mutex_unlock(&jd_lock);
		free_jd_pending_fields(&pend_local);
		LOGNOTICE("SV2 JD DeclareMiningJob transaction bytes exceed policy "
			  "client %"PRId64" req=%u", c->client_id, req_id);
		return error_declare(req_id, "invalid-template", replylen);
	}
	nmiss = pending_collect_missing(&pend_local, missing, SV2_MAX_JD_TXNS);

	if (nmiss > 0) {
		struct sv2_provide_missing_transactions pm;

		if (unlikely(!client_live_locked(c))) {
			mutex_unlock(&jd_lock);
			free_jd_pending_fields(&pend_local);
			return NULL;
		}
		if (!pending_may_add_locked(c->client_id)) {
			mutex_unlock(&jd_lock);
			free_jd_pending_fields(&pend_local);
			LOGNOTICE("SV2 JD pending declare cap client %"PRId64
				  " (global=%d per_address=%d per_client max=%d)",
				  c->client_id, SV2_JD_MAX_PENDING_GLOBAL,
				  SV2_JD_MAX_PENDING_PER_SOURCE,
				  SV2_JD_MAX_PENDING_PER_CLIENT);
			return error_declare(req_id, "busy", replylen);
		}

		pend_local.missing = ckalloc(sizeof(uint16_t) * nmiss);
		memcpy(pend_local.missing, missing, sizeof(uint16_t) * nmiss);
		pend_local.missing_count = nmiss;
		pend_local.missing_rounds = 1;
		pend_local.awaiting_missing = true;

		pending_declares = ckrealloc(pending_declares,
					     (pending_n + 1) * sizeof(*pending_declares));
		pending_declares[pending_n++] = pend_local;
		mutex_unlock(&jd_lock);

		memset(&pm, 0, sizeof(pm));
		pm.request_id = req_id;
		pm.unknown_count = nmiss;
		pm.unknown_tx_position_list = missing;
		if (!sv2_encode_provide_missing_transactions(pbuf, sizeof(pbuf), &plen, &pm)) {
			/* Do not leave orphan pending until TTL. */
			ensure_lock();
			mutex_lock(&jd_lock);
			remove_pending_declare_locked(c->client_id, req_id);
			mutex_unlock(&jd_lock);
			return error_declare(req_id, "internal-error", replylen);
		}
		JD_STAT_INC(provide_missing);
		LOGINFO("SV2 JD ProvideMissingTransactions client %"PRId64
			" req=%u missing=%u (rounds=%"PRIu64")",
			c->client_id, req_id, nmiss, JD_STAT_GET(provide_missing));
		return reply_frame(SV2_MSG_PROVIDE_MISSING_TRANSACTIONS, pbuf, plen, replylen);
	}
	mutex_unlock(&jd_lock);

	/* All txs on the pending (or coinbase-only) — checkBlock off creceiver */
	{
		uint8_t *ret = start_declare_validation(&pend_local, replylen);

		free_jd_pending_fields(&pend_local);
		return ret;
	}
}

static uint8_t *handle_provide_missing_success(struct sv2_jd_client *c,
					       const uint8_t *payload, uint32_t len,
					       size_t *replylen)
{
	struct sv2_provide_missing_transactions_success ok;
	struct sv2_jd_pending pend_copy;
	bool found = false, stored;
	uint16_t nstill, i;
	uint16_t still[SV2_MAX_JD_TXNS];
	uint8_t *hashes, **copies;
	bool *matched;
	int pi;

	if (!c->setup_ok)
		return NULL;
	if (!sv2_decode_provide_missing_transactions_success(payload, len, &ok))
		return NULL;

	memset(&pend_copy, 0, sizeof(pend_copy));
	ensure_lock();
	mutex_lock(&jd_lock);
	/* Correlate first: unsolicited success must not mutate the cache. */
	for (pi = 0; pi < pending_n; pi++) {
		if (pending_declares[pi].client_id == c->client_id &&
		    pending_declares[pi].request_id == ok.request_id &&
		    pending_declares[pi].awaiting_missing) {
			pend_copy = pending_declares[pi];
			/* remove from list (shallow — we own copy of pointers) */
			memmove(&pending_declares[pi], &pending_declares[pi + 1],
				(pending_n - pi - 1) * sizeof(*pending_declares));
			pending_n--;
			pending_shrink_locked();
			found = true;
			break;
		}
	}
	mutex_unlock(&jd_lock);
	if (!found) {
		LOGINFO("SV2 JD ProvideMissing success with no pending declare client %"PRId64
			" req=%u", c->client_id, ok.request_id);
		sv2_provide_missing_tx_success_free(&ok);
		return NULL;
	}

	/* The pending is ours now, so up to 4 MiB of transactions can be hashed,
	 * matched and copied for the cache without holding jd_lock */
	hashes = ckzalloc((size_t)(ok.tx_count ? ok.tx_count : 1) * 32);
	matched = ckzalloc((size_t)(ok.tx_count ? ok.tx_count : 1) * sizeof(*matched));
	copies = ckzalloc((size_t)(ok.tx_count ? ok.tx_count : 1) * sizeof(*copies));
	for (i = 0; i < ok.tx_count; i++) {
		if (ok.transactions[i] && ok.tx_lens[i])
			gen_hash((uchar *)ok.transactions[i], hashes + (size_t)i * 32,
				 (int)ok.tx_lens[i]);
	}
	stored = pending_store_matching_txs(&pend_copy, ok.transactions, ok.tx_lens,
					    hashes, matched, ok.tx_count);
	if (stored) {
		for (i = 0; i < ok.tx_count; i++) {
			if (!matched[i])
				continue;
			copies[i] = ckalloc(ok.tx_lens[i]);
			memcpy(copies[i], ok.transactions[i], ok.tx_lens[i]);
		}
		/* Cache them for later declares */
		mutex_lock(&jd_lock);
		for (i = 0; i < ok.tx_count; i++) {
			if (copies[i] && cache_put_tx_locked(copies[i], ok.tx_lens[i],
							     hashes + (size_t)i * 32))
				copies[i] = NULL;
		}
		mutex_unlock(&jd_lock);
		/* Those the cache didn't take */
		for (i = 0; i < ok.tx_count; i++)
			dealloc(copies[i]);
	}
	dealloc(copies);
	dealloc(matched);
	dealloc(hashes);
	sv2_provide_missing_tx_success_free(&ok);
	if (!stored) {
		free_jd_pending_fields(&pend_copy);
		LOGNOTICE("SV2 JD ProvideMissing transaction bytes exceed policy "
			  "client %"PRId64" req=%u", c->client_id,
			  pend_copy.request_id);
		return error_declare(pend_copy.request_id, "invalid-template", replylen);
	}
	nstill = pending_collect_missing(&pend_copy, still, SV2_MAX_JD_TXNS);

	if (nstill > 0) {
		struct sv2_provide_missing_transactions pm;
		uint8_t pbuf[65536];
		size_t plen = 0;

		/* Each round can hash megabytes of transactions, so a client
		 * that doesn't provide what it's asked for can't go on */
		if (nstill >= pend_copy.missing_count ||
		    pend_copy.missing_rounds >= SV2_JD_MAX_MISSING_ROUNDS) {
			LOGNOTICE("SV2 JD ProvideMissing round %u left %u of %u missing "
				  "client %"PRId64" req=%u", pend_copy.missing_rounds,
				  nstill, pend_copy.missing_count, c->client_id,
				  pend_copy.request_id);
			free_jd_pending_fields(&pend_copy);
			return error_declare(pend_copy.request_id, "invalid-template",
					     replylen);
		}
		dealloc(pend_copy.missing);
		pend_copy.missing = ckalloc(sizeof(uint16_t) * nstill);
		memcpy(pend_copy.missing, still, sizeof(uint16_t) * nstill);
		pend_copy.missing_count = nstill;
		pend_copy.missing_rounds++;
		pend_copy.awaiting_missing = true;
		pend_copy.created = time(NULL);

		ensure_lock();
		mutex_lock(&jd_lock);
		/* Dropping the client while this was being hashed couldn't find
		 * it to free */
		if (unlikely(!client_live_locked(c))) {
			mutex_unlock(&jd_lock);
			free_jd_pending_fields(&pend_copy);
			return NULL;
		}
		/*
		 * Re-queue after providing more txs. Cap is soft here:
		 * this pending was already removed from the list, so
		 * allow re-insert even at the limit (same declare).
		 */
		pending_declares = ckrealloc(pending_declares,
					     (pending_n + 1) * sizeof(*pending_declares));
		pending_declares[pending_n++] = pend_copy;
		mutex_unlock(&jd_lock);

		memset(&pm, 0, sizeof(pm));
		pm.request_id = pend_copy.request_id;
		pm.unknown_count = nstill;
		pm.unknown_tx_position_list = still;
		if (!sv2_encode_provide_missing_transactions(pbuf, sizeof(pbuf),
							     &plen, &pm)) {
			ensure_lock();
			mutex_lock(&jd_lock);
			remove_pending_declare_locked(c->client_id,
						      pend_copy.request_id);
			mutex_unlock(&jd_lock);
			return error_declare(pend_copy.request_id, "internal-error",
					     replylen);
		}
		return reply_frame(SV2_MSG_PROVIDE_MISSING_TRANSACTIONS, pbuf, plen,
				   replylen);
	}

	{
		uint8_t *ret = start_declare_validation(&pend_copy, replylen);

		free_jd_pending_fields(&pend_copy);
		return ret;
	}
}

/*
 * Snapshot of declared-token material for solved-block rebuild. Copied under
 * jd_lock so merkle/hash work can run without holding the lock.
 */
struct rebuild_snap {
	uint32_t version;
	uint8_t enonce_len;
	uint8_t *coinbase_tx_prefix;
	uint16_t coinbase_tx_prefix_len;
	uint8_t *coinbase_tx_suffix;
	uint16_t coinbase_tx_suffix_len;
	uint16_t wtxid_count;
	uint8_t **tx_raws;
	uint32_t *tx_lens;
};

static void free_rebuild_snap(struct rebuild_snap *snap)
{
	if (!snap)
		return;
	dealloc(snap->coinbase_tx_prefix);
	dealloc(snap->coinbase_tx_suffix);
	free_tx_snapshot(snap->tx_raws, snap->tx_lens, snap->wtxid_count);
	memset(snap, 0, sizeof(*snap));
}

/* Caller holds jd_lock. On failure *snap is zeroed. */
static bool snapshot_token_for_rebuild_locked(struct sv2_jd_token *tok,
					      struct rebuild_snap *snap)
{
	uint16_t i;

	memset(snap, 0, sizeof(*snap));
	if (!tok || !tok->declared || !tok->coinbase_tx_prefix)
		return false;

	snap->version = tok->version;
	snap->enonce_len = tok->enonce_len;
	snap->coinbase_tx_prefix_len = tok->coinbase_tx_prefix_len;
	snap->coinbase_tx_prefix = ckalloc(tok->coinbase_tx_prefix_len ?
					   tok->coinbase_tx_prefix_len : 1);
	if (tok->coinbase_tx_prefix_len)
		memcpy(snap->coinbase_tx_prefix, tok->coinbase_tx_prefix,
		       tok->coinbase_tx_prefix_len);
	snap->coinbase_tx_suffix_len = tok->coinbase_tx_suffix_len;
	if (tok->coinbase_tx_suffix_len) {
		snap->coinbase_tx_suffix = ckalloc(tok->coinbase_tx_suffix_len);
		memcpy(snap->coinbase_tx_suffix, tok->coinbase_tx_suffix,
		       tok->coinbase_tx_suffix_len);
	}
	snap->wtxid_count = tok->wtxid_count;
	if (!tok->wtxid_count)
		return true;
	if (!tok->tx_raws || !tok->tx_lens) {
		free_rebuild_snap(snap);
		return false;
	}

	snap->tx_raws = ckzalloc(sizeof(uint8_t *) * tok->wtxid_count);
	snap->tx_lens = ckzalloc(sizeof(uint32_t) * tok->wtxid_count);
	for (i = 0; i < tok->wtxid_count; i++) {
		if (!tok->tx_raws[i] || !tok->tx_lens[i]) {
			free_rebuild_snap(snap);
			return false;
		}
		snap->tx_lens[i] = tok->tx_lens[i];
		snap->tx_raws[i] = ckalloc(tok->tx_lens[i]);
		memcpy(snap->tx_raws[i], tok->tx_raws[i], tok->tx_lens[i]);
	}
	return true;
}

/* Assemble solved block from snap (no jd_lock). Returns ckalloc'd block. */
static uint8_t *assemble_solved_from_snap(const struct rebuild_snap *snap,
					  const uint8_t *extranonce, uint8_t extranonce_len,
					  uint32_t version, uint32_t ntime, uint32_t nonce,
					  uint32_t nbits, const uint8_t prev_hash[32],
					  size_t *out_len)
{
	uint8_t *coinbase, *block, *p;
	size_t coinbase_len, body_len, total;
	uint16_t i;
	int ntx_i;
	uint8_t (*txids)[32];
	uint8_t merkle[32];
	uint32_t le;
	uint8_t enonce_len;

	*out_len = 0;
	if (!snap || !snap->coinbase_tx_prefix)
		return NULL;

	/*
	 * Declare coinbase gap is snap->enonce_len (full en1+en2). Callers must
	 * pass that many bytes (mining path: enonce1||submit_en; PushSolution:
	 * full channel extranonce). Do not silently zero-fill a shorter buffer —
	 * that builds a block that cannot match the share.
	 */
	if (!extranonce || !extranonce_len ||
	    (snap->enonce_len && extranonce_len != snap->enonce_len)) {
		LOGDEBUG("SV2 JD assemble_solved: enonce len %u need %u",
			 extranonce_len, snap->enonce_len);
		return NULL;
	}
	enonce_len = extranonce_len;

	coinbase_len = snap->coinbase_tx_prefix_len + enonce_len +
		       snap->coinbase_tx_suffix_len;
	coinbase = ckalloc(coinbase_len);
	memcpy(coinbase, snap->coinbase_tx_prefix, snap->coinbase_tx_prefix_len);
	if (enonce_len) {
		if (extranonce)
			memcpy(coinbase + snap->coinbase_tx_prefix_len, extranonce,
			       enonce_len);
		else
			memset(coinbase + snap->coinbase_tx_prefix_len, 0, enonce_len);
	}
	memcpy(coinbase + snap->coinbase_tx_prefix_len + enonce_len,
	       snap->coinbase_tx_suffix, snap->coinbase_tx_suffix_len);

	ntx_i = 1 + (int)snap->wtxid_count;
	txids = ckalloc(sizeof(*txids) * (size_t)ntx_i);
	if (!sv2_bitcoin_txid(coinbase, coinbase_len, txids[0])) {
		dealloc(coinbase);
		dealloc(txids);
		return NULL;
	}
	body_len = coinbase_len;
	for (i = 0; i < snap->wtxid_count; i++) {
		if (!sv2_bitcoin_txid(snap->tx_raws[i], snap->tx_lens[i], txids[1 + i])) {
			dealloc(coinbase);
			dealloc(txids);
			return NULL;
		}
		body_len += snap->tx_lens[i];
	}
	sv2_merkle_root_from_txids(txids, ntx_i, merkle);
	dealloc(txids);

	total = 80 + sv2_compact_size_len((uint64_t)ntx_i) + body_len;
	if (total > SV2_JD_MAX_BLOCK_BYTES) {
		dealloc(coinbase);
		return NULL;
	}
	block = ckalloc(total);
	p = block;
	le = htole32(version ? version : snap->version);
	memcpy(p, &le, 4);
	p += 4;
	memcpy(p, prev_hash, 32);
	p += 32;
	memcpy(p, merkle, 32);
	p += 32;
	le = htole32(ntime);
	memcpy(p, &le, 4);
	p += 4;
	le = htole32(nbits);
	memcpy(p, &le, 4);
	p += 4;
	le = htole32(nonce);
	memcpy(p, &le, 4);
	p += 4;
	sv2_write_compact_size(&p, (uint64_t)ntx_i);
	memcpy(p, coinbase, coinbase_len);
	p += coinbase_len;
	dealloc(coinbase);
	for (i = 0; i < snap->wtxid_count; i++) {
		memcpy(p, snap->tx_raws[i], snap->tx_lens[i]);
		p += snap->tx_lens[i];
	}
	*out_len = (size_t)(p - block);
	return block;
}

bool sv2_jd_rebuild_solved_block(const uint8_t *token, uint8_t token_len,
				 const uint8_t *extranonce, uint8_t extranonce_len,
				 uint32_t version, uint32_t ntime, uint32_t nonce,
				 uint32_t nbits, const uint8_t prev_hash[32],
				 uint8_t **block_out, size_t *block_len)
{
	struct sv2_jd_token *tok;
	struct rebuild_snap snap;
	uint8_t *block = NULL;
	size_t blen = 0;
	bool have = false;

	if (!token || !token_len || !block_out || !block_len || !prev_hash)
		return false;
	*block_out = NULL;
	*block_len = 0;

	ensure_lock();
	mutex_lock(&jd_lock);
	tok = find_token_locked(token, token_len);
	if (tok)
		have = snapshot_token_for_rebuild_locked(tok, &snap);
	mutex_unlock(&jd_lock);

	if (!have)
		return false;

	block = assemble_solved_from_snap(&snap, extranonce, extranonce_len,
					  version, ntime, nonce, nbits, prev_hash,
					  &blen);
	free_rebuild_snap(&snap);
	if (!block)
		return false;
	*block_out = block;
	*block_len = blen;
	return true;
}

/*
 * True if wire header meets nbits compact target (wrong-template rebuilds fail).
 * nbits is the uint32 compact value as used on the SV2 wire / assemble path.
 */
static bool header_meets_nbits(const uint8_t *header80, uint32_t nbits)
{
	uint8_t hash[32];
	uint8_t compact[4];
	double sdiff, ndiff;

	if (!header80)
		return false;
	gen_hash((uchar *)header80, hash, 80);
	sdiff = diff_from_target(hash);
	/* diff_from_nbits wants BE compact bytes: size | mantissa */
	compact[0] = (uint8_t)((nbits >> 24) & 0xff);
	compact[1] = (uint8_t)((nbits >> 16) & 0xff);
	compact[2] = (uint8_t)((nbits >> 8) & 0xff);
	compact[3] = (uint8_t)(nbits & 0xff);
	ndiff = diff_from_nbits((char *)compact);
	return sdiff + 1e-9 >= ndiff;
}

/* tok is immutable and pinned by the caller. No transaction snapshot copy. */
static bool solution_header(const struct sv2_jd_token *tok,
			    const struct sv2_push_solution *sol, uint8_t header[80])
{
	uint8_t *cb, pair[64];
	size_t len;
	uint32_t le;
	unsigned int i;

	if (!tok->have_custom_commitment || sol->extranonce_len != tok->enonce_len)
		return false;
	len = tok->coinbase_tx_prefix_len + tok->enonce_len + tok->coinbase_tx_suffix_len;
	cb = ckalloc(len);
	memcpy(cb, tok->coinbase_tx_prefix, tok->coinbase_tx_prefix_len);
	memcpy(cb + tok->coinbase_tx_prefix_len, sol->extranonce, tok->enonce_len);
	memcpy(cb + tok->coinbase_tx_prefix_len + tok->enonce_len,
	       tok->coinbase_tx_suffix, tok->coinbase_tx_suffix_len);
	if (!sv2_bitcoin_txid(cb, len, pair)) {
		free(cb);
		return false;
	}
	free(cb);
	for (i = 0; i < tok->coinbase_path_len; i++) {
		memcpy(pair + 32, tok->coinbase_path[i], 32);
		gen_hash(pair, pair, 64);
	}
	le = htole32(sol->version ? sol->version : tok->version);
	memcpy(header, &le, 4);
	memcpy(header + 4, sol->prev_hash, 32);
	memcpy(header + 36, pair, 32);
	le = htole32(sol->ntime);
	memcpy(header + 68, &le, 4);
	le = htole32(sol->nbits);
	memcpy(header + 72, &le, 4);
	le = htole32(sol->nonce);
	memcpy(header + 76, &le, 4);
	return true;
}

/* Caller holds jd_lock. Bound both queued requests and repeated cheap failures. */
static bool reserve_push_locked(struct sv2_jd_client *c, time_t now)
{
	if (c->push_pending || jd_push_inflight >= SV2_JD_PUSH_MAX_INFLIGHT)
		return false;
	if (c->push_window != now) {
		c->push_window = now;
		c->push_count = 0;
	}
	if (c->push_count >= SV2_JD_PUSH_RATE)
		return false;
	c->push_count++;
	c->push_pending = true;
	c->refs++;
	jd_push_inflight++;
	return true;
}

static void release_push(struct sv2_jd_client *c)
{
	mutex_lock(&jd_lock);
	c->push_pending = false;
	jd_push_inflight--;
	client_unref_locked(c);
	mutex_unlock(&jd_lock);
}

static void process_push_solution(struct jd_submit_job *job)
{
	struct sv2_jd_client *c = job->client;
	struct sv2_push_solution *sol = &job->sol;
	struct sv2_jd_token **cands, *tok;
	uint32_t version, ntime, nbits;
	uint8_t prev[32], header[80];
	unsigned int n = 0, i;

	/* Never trust a client's easy target when the pool has no template. */
	if (!stratifier_sv2_tip_for_jd(&version, &ntime, &nbits, prev))
		goto out;
	mutex_lock(&jd_lock);
	cands = ckalloc(sizeof(*cands) * (jd_token_count + 1));
	DL_FOREACH2(client_tokens_locked(c->client_id), tok, client_next) {
		if (tok->have_custom_commitment && tok->coinbase_tx_prefix) {
			tok->job_refs++;
			cands[n++] = tok;
		}
	}
	mutex_unlock(&jd_lock);
	for (i = 0; i < n; i++) {
		struct rebuild_snap snap;
		uint8_t *block;
		size_t blen;
		bool have, accepted;

		tok = cands[i];
		if (!solution_header(tok, sol, header) || !header_meets_nbits(header, nbits))
			continue;
		mutex_lock(&jd_lock);
		have = snapshot_token_for_rebuild_locked(tok, &snap);
		mutex_unlock(&jd_lock);
		if (!have)
			continue;
		block = assemble_solved_from_snap(&snap, sol->extranonce, sol->extranonce_len,
						 sol->version, sol->ntime, sol->nonce, sol->nbits,
						 sol->prev_hash, &blen);
		free_rebuild_snap(&snap);
		if (!block)
			continue;
		accepted = stratifier_sv2_submit_block_bin(block, blen, 0,
							 tok->user_identifier);
		LOGWARNING("SV2 JD PushSolution client %"PRId64" block %zu bytes %s",
			   c->client_id, blen, accepted ? "ACCEPTED" : "rejected/error");
		free(block);
		break;
	}
	for (i = 0; i < n; i++)
		sv2_jd_unpin_token(cands[i]->token, cands[i]->token_len);
	free(cands);
out:
	release_push(c);
	free(job);
}

static uint8_t *handle_push_solution(struct sv2_jd_client *c, const uint8_t *payload,
				     uint32_t len, size_t *replylen)
{
	struct sv2_push_solution sol;
	struct jd_submit_job *job;
	bool reserved;

	*replylen = 0;
	if (!c->setup_ok || !sv2_decode_push_solution(payload, len, &sol))
		return NULL;
	JD_STAT_INC(push_solution);
	mutex_lock(&jd_lock);
	reserved = reserve_push_locked(c, time(NULL));
	mutex_unlock(&jd_lock);
	if (!reserved)
		return NULL;
	pthread_once(&jd_submit_once, jd_submit_q_init);
	if (!jd_submit_q) {
		release_push(c);
		return NULL;
	}
	job = ckalloc(sizeof(*job));
	job->client = c;
	job->sol = sol;
	ckmsgq_add(jd_submit_q, job);
	return NULL; /* no response message in protocol */
}

bool sv2_jd_enabled(void)
{
	return ckpool.sv2jdurls > 0;
}

int sv2_jd_client_count(void)
{
	int n;

	ensure_lock();
	mutex_lock(&jd_lock);
	n = (int)HASH_COUNT(jd_clients);
	mutex_unlock(&jd_lock);
	return n;
}

void sv2_jd_get_stats(struct sv2_jd_stats *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->allocate_ok = JD_STAT_GET(allocate_ok);
	out->allocate_rate_limited = JD_STAT_GET(allocate_rate_limited);
	out->declare_ok = JD_STAT_GET(declare_ok);
	out->declare_error = JD_STAT_GET(declare_error);
	out->declare_rate_limited = JD_STAT_GET(declare_rate_limited);
	out->checkblock_busy = JD_STAT_GET(checkblock_busy);
	out->checkblock_fail = JD_STAT_GET(checkblock_fail);
	out->coalesce_hit = JD_STAT_GET(coalesce_hit);
	out->provide_missing = JD_STAT_GET(provide_missing);
	out->push_solution = JD_STAT_GET(push_solution);

	ensure_lock();
	mutex_lock(&jd_lock);
	out->tokens = jd_token_count;
	out->tx_cache = tx_cache_count;
	out->tx_cache_bytes = tx_cache_bytes;
	out->token_snapshot_bytes = jd_token_snapshot_bytes;
	out->pending_declares = pending_n;
	mutex_unlock(&jd_lock);
	mutex_lock(&jd_cb_lock);
	out->checkblock_inflight = jd_checkblock_inflight;
	mutex_unlock(&jd_cb_lock);
}

char *sv2_jd_stats_json(void)
{
	struct sv2_jd_stats st;
	char *s;

	if (!sv2_jd_enabled())
		return NULL;
	sv2_jd_get_stats(&st);
	/* Single JSON object line for pool.status */
	ASPRINTF(&s,
		 "{\"sv2jd\":true,"
		 "\"allocate_ok\":%"PRIu64",\"allocate_rate_limited\":%"PRIu64","
		 "\"declare_ok\":%"PRIu64",\"declare_error\":%"PRIu64","
		 "\"declare_rate_limited\":%"PRIu64","
		 "\"checkblock_busy\":%"PRIu64",\"checkblock_fail\":%"PRIu64","
		 "\"checkblock_inflight\":%d,"
		 "\"coalesce_hit\":%"PRIu64",\"provide_missing\":%"PRIu64","
		 "\"push_solution\":%"PRIu64","
		 "\"tokens\":%d,\"tx_cache\":%d,\"tx_cache_bytes\":%"PRIu64","
		 "\"token_snapshot_bytes\":%"PRIu64","
		 "\"pending_declares\":%d}",
		 st.allocate_ok, st.allocate_rate_limited,
		 st.declare_ok, st.declare_error, st.declare_rate_limited,
		 st.checkblock_busy, st.checkblock_fail, st.checkblock_inflight,
		 st.coalesce_hit, st.provide_missing, st.push_solution,
		 st.tokens, st.tx_cache, st.tx_cache_bytes, st.token_snapshot_bytes,
		 st.pending_declares);
	return s;
}

bool sv2_jd_pin_token(const uint8_t *token, uint8_t len)
{
	struct sv2_jd_token *tok;
	bool ok = false;

	ensure_lock();
	mutex_lock(&jd_lock);
	tok = find_token_locked(token, len);
	if (tok && tok->declared && tok->snapshot_order && tok->coinbase_tx_prefix &&
	    tok->job_refs < UINT_MAX) {
		tok->job_refs++;
		ok = true;
	}
	mutex_unlock(&jd_lock);
	return ok;
}

void sv2_jd_unpin_token(const uint8_t *token, uint8_t len)
{
	struct sv2_jd_token *tok, *t;
	int64_t client_id;
	unsigned int unused = 0;

	ensure_lock();
	mutex_lock(&jd_lock);
	tok = find_token_locked(token, len);
	if (!tok || !tok->job_refs)
		goto out;
	client_id = tok->client_id;
	if (--tok->job_refs)
		goto out;
	if (tok->orphaned) {
		free_token_locked(tok);
		goto out;
	}
	/* Pinning may temporarily extend history, within the byte budgets.
	 * Once released, retain only the usual recent unused snapshots. */
	DL_FOREACH2(client_tokens_locked(client_id), t, client_next) {
		if (t->snapshot_order && !t->job_refs)
			unused++;
	}
	while (unused > SV2_JD_PUSH_TOKEN_CANDIDATES) {
		t = snapshot_to_retire_locked(client_id);
		if (!t)
			break;
		free_token_snapshot_locked(t);
		unused--;
	}
out:
	mutex_unlock(&jd_lock);
}

bool sv2_jd_token_is_declared(const uint8_t *token, uint8_t token_len)
{
	struct sv2_jd_token *tok;
	bool ok = false;

	if (!token || !token_len)
		return false;
	ensure_lock();
	mutex_lock(&jd_lock);
	tok = find_token_locked(token, token_len);
	if (tok && tok->declared)
		ok = true;
	mutex_unlock(&jd_lock);
	return ok;
}

bool sv2_jd_token_outputs_fund_payout(const uint8_t *token, uint8_t token_len,
				      const uint8_t *outputs, uint16_t outputs_len)
{
	struct sv2_jd_token *tok;
	uint8_t *script = NULL;
	uint8_t script_len = 0;
	bool ok;

	if (!token || !token_len)
		return false;
	ensure_lock();
	mutex_lock(&jd_lock);
	tok = find_token_locked(token, token_len);
	if (!tok || !tok->declared) {
		mutex_unlock(&jd_lock);
		return false;
	}
	if (!tok->has_payout || !tok->payout_script || !tok->payout_script_len) {
		/*
		 * No pool payout constraint advertised at Allocate. Solo miners
		 * own their own payout risk, but a shared pool has nothing left
		 * to stop these outputs paying somebody else — fail closed.
		 */
		mutex_unlock(&jd_lock);
		if (unlikely(!ckpool.btcsolo)) {
			LOGWARNING("SV2 JD SetCustomMiningJob no pool payout script on "
				   "token, refusing custom job");
			return false;
		}
		return true;
	}
	script_len = tok->payout_script_len;
	script = ckalloc(script_len);
	memcpy(script, tok->payout_script, script_len);
	mutex_unlock(&jd_lock);

	ok = outputs_blob_funds_payout(outputs, outputs_len, script, script_len);
	dealloc(script);
	return ok;
}

uint8_t *sv2_jd_handle_frame(int64_t client_id, const uint8_t *frame,
			     size_t framelen, size_t *replylen)
{
	struct sv2_frame fr;
	struct sv2_jd_client *c;
	const uint8_t *payload;
	uint32_t plen;
	uint8_t *ret = NULL;

	*replylen = 0;
	if (!frame || framelen < SV2_FRAME_HEADER_LEN)
		return NULL;
	if (!sv2_decode_header(frame, framelen, &fr))
		return NULL;
	if (framelen < SV2_FRAME_HEADER_LEN + fr.msg_length)
		return NULL;
	/* Spec §3.4: unknown extension_type MUST be discarded and ignored */
	if (fr.extension_type & SV2_EXTENSION_MASK) {
		LOGDEBUG("SV2 JD client %"PRId64" ignoring extension 0x%04x msg 0x%02x",
			 client_id, fr.extension_type, fr.msg_type);
		return NULL;
	}
	/* Policy cap below U24 max — large frames pin 2× payload on the conn. */
	if (fr.msg_length > SV2_MAX_JD_PAYLOAD) {
		LOGNOTICE("SV2 JD client %"PRId64" frame type 0x%02x payload %u > "
			  "JD cap %u — dropping frame",
			  client_id, fr.msg_type, fr.msg_length, SV2_MAX_JD_PAYLOAD);
		return NULL;
	}
	payload = frame + SV2_FRAME_HEADER_LEN;
	plen = fr.msg_length;

	/* Ref held for entire handler so sender-thread drop cannot free c. */
	c = client_get(client_id, true);
	if (!c)
		return NULL;

	switch (fr.msg_type) {
	case SV2_MSG_SETUP_CONNECTION:
		ret = handle_setup(c, payload, plen, replylen);
		break;
	case SV2_MSG_ALLOCATE_MINING_JOB_TOKEN:
		if (!defer_allocate(c, payload, plen))
			ret = handle_allocate(c, payload, plen, replylen);
		break;
	case SV2_MSG_DECLARE_MINING_JOB:
		ret = handle_declare(c, payload, plen, replylen);
		break;
	case SV2_MSG_PROVIDE_MISSING_TRANSACTIONS_SUCCESS:
		ret = handle_provide_missing_success(c, payload, plen, replylen);
		break;
	case SV2_MSG_PUSH_SOLUTION:
		ret = handle_push_solution(c, payload, plen, replylen);
		break;
	default:
		LOGDEBUG("SV2 JD client %"PRId64" msg 0x%02x", client_id, fr.msg_type);
		break;
	}
	client_put(c);
	return ret;
}

/* The header's time and tip are checked by the mining server. Match the
 * remaining job material to the immutable declaration, allowing BIP323 bits. */
bool sv2_jd_custom_matches(const struct sv2_set_custom_mining_job *req, uint8_t hole)
{
	uint32_t rolling = ckpool.version_mask ? SV2_BIP323_VERSION_MASK : 0;
	struct sv2_jd_token *tok;
	uint8_t zeros[32] = {0}, cbhash[32], root[32], *cb;
	size_t cap = (size_t)req->coinbase_tx_outputs_len + 151, len;
	bool ok = false;

	if (!hole || hole > sizeof(zeros))
		return false;
	cb = ckalloc(cap);
	len = sv2_cb_assemble(cb, cap, req->coinbase_tx_version,
			      req->coinbase_tx_input_nSequence, req->coinbase_tx_locktime,
			      req->coinbase_prefix, req->coinbase_prefix_len,
			      zeros, hole, NULL, 0, req->coinbase_tx_outputs,
			      req->coinbase_tx_outputs_len);
	if (!len || !sv2_bitcoin_txid(cb, len, cbhash))
		goto out;
	sv2_merkle_root_from_path(zeros, req->merkle_path, req->merkle_count, root);
	ensure_lock();
	mutex_lock(&jd_lock);
	tok = find_token_locked(req->mining_job_token, req->mining_job_token_len);
	if (tok && tok->declared && tok->have_custom_commitment && tok->enonce_len == hole &&
	    !((req->version ^ tok->version) & ~rolling) &&
	    !memcmp(cbhash, tok->coinbase_zero_txid, 32) &&
	    !memcmp(root, tok->merkle_zero_root, 32))
		ok = true;
	mutex_unlock(&jd_lock);
out:
	free(cb);
	return ok;
}

#endif /* HAVE_SV2 */
