/*
 * Copyright 2026 Con Kolivas
 *
 * Phase 1 SV2 stratifier path: SetupConnection, open standard channels,
 * pool jobs, shares via real stratum instances (stats + block solve).
 */

#include "config.h"

#ifdef HAVE_SV2

#include <math.h>
#include <string.h>

#include "ckpool.h"
#include "libckpool.h"
#include "sha2.h"
#include "connector.h"
#include "stratifier.h"
#include "uthash.h"
#include "utlist.h"
#include "sv2_cb.h"
#include "sv2_codec.h"
#include "sv2_jd.h"
#include "sv2_strat.h"
#include "sv2_types.h"
#include "sv2_work.h"

/* Nonce lengths are fixed at startup. Standard channels share nonce1length;
 * extended channels share nonce1length + nonce2length (the full pool space).
 * Spec 5.2.3 requires separate groups for these unequal full extranonce sizes,
 * and reserves their IDs in the same namespace as mining channel IDs. */
#define SV2_STANDARD_GROUP_ID	0
#define SV2_EXTENDED_GROUP_ID	1
#define SV2_FIRST_CHANNEL_ID	2
/* Post-handshake admission limits, independent of socket send queues. */
#define SV2_MAX_CHANNELS_CLIENT	256
#define SV2_MAX_CHANNELS_GLOBAL	4096	/* Default for sv2_max_channels */
/* Channel opens waiting for bitcoind to validate an address. A source can have
 * as many as a connection can have channels, so a proxy can open all of its
 * channels at once. */
#define SV2_MAX_DEFERRED_SOURCE	SV2_MAX_CHANNELS_CLIENT
#define SV2_MAX_DEFERRED_GLOBAL	4096
/* More than the largest open message, whose identity is at most 255 bytes */
#define SV2_MAX_OPEN_PAYLOAD	512
#define SV2_MAX_SHARES_CLIENT	256
#define SV2_MAX_SHARES_GLOBAL	8192
#define SV2_MAX_SHARE_BYTES_CLIENT (4u << 20)
#define SV2_MAX_SHARE_BYTES_GLOBAL (64u << 20)

/* What one source address, see address_source(), is using across all of its
 * connections. Only exists while it is using something. */
struct sv2_source {
	UT_hash_handle hh;
	char addr[INET6_ADDRSTRLEN];
	unsigned int channels;
	unsigned int deferred;
};

struct sv2_client {
	UT_hash_handle hh;
	int64_t client_id;
	unsigned int channels; /* Open and being opened */
	struct sv2_channel *open_channels; /* Only those that are open */
	unsigned int queued_shares;
	size_t queued_share_bytes;
	bool setup_ok;
	uint32_t flags;
	uint32_t next_channel_id;
	char address[INET6_ADDRSTRLEN];
	int server;
	/* refs: 1 while hashed; +1 per outstanding user outside the lock */
	int refs;
};

enum sv2_work_src {
	SV2_WORK_POOL = 0,
	SV2_WORK_CUSTOM = 1,
};

/* Batch successful shares into fewer SubmitShares.Success messages (spec
 * 5.3.13). Errors remain immediate. Flush on count, age, job change, or close. */
#define SV2_SUCCESS_BATCH_MAX		10
#define SV2_SUCCESS_BATCH_SECS		1.0

/* Recent jobs still accepted after tip update (parity with multi-workbase SV1). */
#define SV2_JOB_RING			8

/* The most custom work remembered per channel on one tip, hours of it at the
 * rate templates are replaced. */
#define SV2_CUSTOM_DIFFS		4096

/* Ceiling on channel difficulty, see clamp_channel_diff(). */
#define SV2_MAX_CHANNEL_DIFF		1e15

/* Snapshot of an accepted custom job for share reconstruction */
struct sv2_custom_job {
	/* Group slots and queued shares share this immutable material. Changed
	 * atomically so the last reference can be dropped without sv2_lock, as
	 * freeing unpins the token, which takes jd_lock. */
	unsigned int refs;
	struct sv2_custom_job *dead_next;	/* Freed after unlocking */
	bool token_pinned;
	uint32_t job_id;
	uint64_t work_id;	/* see header_work_id() */
	uint32_t version;
	uint8_t prev_hash[32];	/* as on wire (U256 LE / header-internal) */
	uint32_t min_ntime;
	uint32_t nbits;
	uint32_t coinbase_tx_version;
	uint8_t coinbase_prefix[SV2_MAX_B0_255];
	uint8_t coinbase_prefix_len;
	uint32_t coinbase_tx_input_nSequence;
	uint8_t *coinbase_tx_outputs;
	uint16_t coinbase_tx_outputs_len;
	uint32_t coinbase_tx_locktime;
	uint8_t merkle_count;
	uint8_t merkle_path[SV2_MAX_MERKLE_PATH][32];
	uint8_t token[SV2_MAX_JOB_TOKEN];
	uint8_t token_len;
};

/*
 * Share work for sshareq (same workers as SV1 mining.submit). Event thread
 * only decodes/looks up job and enqueues; hashing runs on sprocessor.
 */
struct sv2_share_job {
	struct sv2_client *owner;
	size_t charged_bytes;
	int64_t connector_id;
	int64_t instance_id;
	int64_t workbase_id;
	uint32_t channel_id;
	uint32_t sequence_number;
	uint32_t ntime;
	uint32_t nonce;
	uint32_t version;
	double ch_diff;
	bool is_custom;
	bool is_standard;
	uint8_t extranonce[32];
	uint8_t extranonce_len;
	uint8_t en1[16];
	uint8_t en1_len;
	struct sv2_custom_job *custom;	/* a reference to the shared job if is_custom */
};

struct sv2_job_slot {
	double diff;	/* immutable once this job is activated */
	uint32_t job_id;
	int64_t workbase_id;
	bool used;
	bool custom;	/* SetCustomMiningJob job (not pool template) */
	/* Job nVersion as advertised (New*MiningJob / SetCustom). Used to
	 * enforce §5.3.16 version_rolling_allowed on SubmitShares. */
	uint32_t version;
	bool version_rolling;	/* BIP320 / pool mask bits may differ */
	/* Owned copy of custom job material while this slot is live (custom).
	 * JDC replaces custom jobs every few seconds; shares for the previous
	 * job_id must still validate until the ring slot is overwritten. */
	struct sv2_custom_job *custom_job;
};

/* The diff custom work was first given on a channel */
struct sv2_custom_diff {
	uint64_t work_id;	/* see header_work_id() */
	double diff;
};

/* Full client_id (int64) + channel_id — no 32-bit truncation (collision risk). */
struct sv2_chan_key {
	int64_t client_id;
	uint32_t channel_id;
};

struct sv2_channel {
	UT_hash_handle hh;
	UT_hash_handle inst_hh;		/* sv2_instances, while instance_id is set */
	struct sv2_channel *client_prev, *client_next;	/* Client's open_channels */
	struct sv2_channel *batch_prev, *batch_next;	/* sv2_batches, or NULL */
	struct sv2_chan_key key;	/* HASH key (memset padding when set) */
	int64_t client_id;
	uint32_t channel_id;
	struct sv2_source *source;	/* charged for this, NULL once unhashed */
	int64_t instance_id;	/* stratum_instance for accounting */
	bool standard;
	char user_identity[SV2_MAX_STR_LEN + 1];
	double diff;
	double advertised_diff;	/* last target queued on the wire */
	mutex_t publish_lock;	/* order target and job publication */
	double min_diff;	/* highdiff-port floor (0 = none), see server_diff_floor() */
	uint8_t enonce1[16];
	uint8_t enonce1_len;
	uint16_t extranonce_size;	/* client-rolled bytes (extended only) */
	/* Downstream max_target (LE): SetTarget must not be easier than this */
	uint8_t max_target[32];
	bool has_max_target;
	uint32_t active_job_id;
	int64_t workbase_id;
	uint32_t job_seq;
	struct sv2_job_slot jobs[SV2_JOB_RING];
	int job_ring_pos;
	enum sv2_work_src work_src;
	struct sv2_custom_job *custom;	/* latest custom (alias; owned by a slot) */
	/* Diffs of the custom work this channel has had on one tip */
	struct sv2_custom_diff *custom_diffs;
	unsigned int ncustom_diffs;
	uint8_t custom_diffs_prev[32];
	/* refs: 1 while hashed; +1 per outstanding user outside the lock */
	int refs;
	/* Pending success batch (reset after each Success) */
	uint32_t batch_count;
	uint32_t batch_last_seq;
	uint64_t batch_shares_sum;
	tv_t batch_start;
};

static unsigned int sv2_queued_shares;
static size_t sv2_queued_share_bytes;
static struct sv2_client *sv2_clients;

/* How many clients each passthrough carries, as SV2 clients of passthroughs
 * are counted against maxsubclients like their SV1 ones */
struct sv2_parent {
	UT_hash_handle hh;
	int64_t parent_id;
	unsigned int clients;
};
static struct sv2_parent *sv2_parents;
static struct sv2_source *sv2_sources;
/* Channels open and being opened, and opens waiting on bitcoind */
static unsigned int sv2_channel_slots;
static unsigned int sv2_deferred_opens;
/* Every open channel is in sv2_channels and its client's open_channels, and
 * also in sv2_instances by instance_id if it has one. Use these instead of
 * looking through every channel for the ones wanted, as that holds sv2_lock
 * for longer the more channels there are. Only channel_hash_locked() and
 * channel_unhash_locked() add and remove channels, keeping them consistent. */
static struct sv2_channel *sv2_channels;
static struct sv2_channel *sv2_instances;
/* Open channels with a success batch waiting to be sent */
static struct sv2_channel *sv2_batches;
static unsigned int sv2_batch_count;
static mutex_t sv2_lock;
static pthread_once_t sv2_lock_once = PTHREAD_ONCE_INIT;

static void sv2_lock_init_once(void)
{
	mutex_init(&sv2_lock);
}

static void ensure_lock(void)
{
	pthread_once(&sv2_lock_once, sv2_lock_init_once);
}

static void flush_success_batch(struct sv2_channel *ch);
static void note_share_success(struct sv2_channel *ch, uint32_t sequence_number,
			       uint64_t share_diff);
static void channel_release_custom(struct sv2_channel *ch);

static void chan_key_init(struct sv2_chan_key *k, int64_t client_id,
			  uint32_t channel_id)
{
	/* Zero padding so HASH key bytes are stable across platforms. */
	memset(k, 0, sizeof(*k));
	k->client_id = client_id;
	k->channel_id = channel_id;
}

/* Flush pending success batch for channel (no-op if empty). Takes sv2_lock
 * itself, which is not recursive — callers must NOT hold it. */
static void flush_success_batch(struct sv2_channel *ch);

/*
 * Caller holds sv2_lock. Drop one ref. Channel must already be unhashed when
 * the last ref drops. Returns ch for deferred free when refs hit zero (caller
 * must NOT free under lock / mid-HASH_ITER); NULL if still live.
 * Never unlocks sv2_lock (avoids uthash iteration UAF on drop paths).
 */
static struct sv2_channel *channel_unref_locked(struct sv2_channel *ch)
{
	if (!ch)
		return NULL;
	if (--ch->refs > 0)
		return NULL;
	return ch;
}

/* Flush any success batch then free channel (call outside sv2_lock). */
static void channel_finish_free(struct sv2_channel *ch)
{
	if (!ch)
		return;
	flush_success_batch(ch);
	/* Nothing else can reach it now, so its jobs can go without sv2_lock */
	channel_release_custom(ch);
	dealloc(ch->custom_diffs);
	mutex_destroy(&ch->publish_lock);
	dealloc(ch);
}

/* Snapshot a live channel pointer for use outside the lock. */
static struct sv2_channel *channel_find_ref(int64_t client_id, uint32_t channel_id)
{
	struct sv2_channel *ch;
	struct sv2_chan_key key;

	chan_key_init(&key, client_id, channel_id);
	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND(hh, sv2_channels, &key, sizeof(key), ch);
	if (ch)
		ch->refs++;
	mutex_unlock(&sv2_lock);
	return ch;
}

static void channel_put(struct sv2_channel *ch)
{
	struct sv2_channel *dead;

	if (!ch)
		return;
	ensure_lock();
	mutex_lock(&sv2_lock);
	dead = channel_unref_locked(ch);
	mutex_unlock(&sv2_lock);
	if (dead)
		channel_finish_free(dead);
}

static void destroy_custom_job(struct sv2_custom_job *cj)
{
	if (cj->token_pinned)
		sv2_jd_unpin_token(cj->token, cj->token_len);
	dealloc(cj->coinbase_tx_outputs);
	dealloc(cj);
}

/* Drop a reference. Never call with sv2_lock held, as the last one unpins the
 * token under jd_lock: use custom_job_drop_locked() instead. */
static void free_custom_job(struct sv2_custom_job *cj)
{
	if (cj && !__atomic_sub_fetch(&cj->refs, 1, __ATOMIC_ACQ_REL))
		destroy_custom_job(cj);
}

/* Caller holds sv2_lock. Drop a reference, and if it was the last, add the job
 * to *dead for free_dead_custom_jobs() to free once sv2_lock is released. */
static void custom_job_drop_locked(struct sv2_custom_job *cj, struct sv2_custom_job **dead)
{
	if (cj && !__atomic_sub_fetch(&cj->refs, 1, __ATOMIC_ACQ_REL)) {
		cj->dead_next = *dead;
		*dead = cj;
	}
}

/* Call without sv2_lock, after collecting jobs with custom_job_drop_locked() */
static void free_dead_custom_jobs(struct sv2_custom_job *dead)
{
	struct sv2_custom_job *next;

	for (; dead; dead = next) {
		next = dead->dead_next;
		destroy_custom_job(dead);
	}
}

/* Coinbase txid then merkle path — natural SHA256d order = wire merkle */
static void coinbase_merkle_root(const uint8_t *coinbase, size_t cblen,
				 const uint8_t (*path)[32], int count,
				 uint8_t merkle_root[32])
{
	uint8_t merkle_sha[64];
	int i;

	gen_hash((uchar *)coinbase, merkle_root, (int)cblen);
	memcpy(merkle_sha, merkle_root, 32);
	for (i = 0; i < count; i++) {
		memcpy(merkle_sha + 32, path[i], 32);
		gen_hash(merkle_sha, merkle_root, 64);
		memcpy(merkle_sha, merkle_root, 32);
	}
}

/* Identifies work by the parts of its block header that miners don't vary,
 * with the merkle root being that of an all zero extranonce. */
static uint64_t header_work_id(const uint8_t merkle_root[32], uint32_t version)
{
	uint8_t work[36], hash[32];
	uint64_t work_id;

	if (ckpool.version_mask)
		version &= ~SV2_BIP323_VERSION_MASK;
	version = htole32(version);
	memcpy(work, merkle_root, 32);
	memcpy(work + 32, &version, 4);
	sha256(work, sizeof(work), hash);
	memcpy(&work_id, hash, sizeof(work_id));
	return work_id;
}

/* The diff for a channel's custom work, call with sv2_lock held. The same work
 * keeps the diff it was first given for as long as the tip lasts. */
static double channel_custom_diff_locked(struct sv2_channel *ch, uint64_t work_id,
					 const uint8_t prev_hash[32])
{
	unsigned int i;

	if (memcmp(ch->custom_diffs_prev, prev_hash, 32)) {
		memcpy(ch->custom_diffs_prev, prev_hash, 32);
		ch->ncustom_diffs = 0;
	}
	/* The most likely to be repeated is the latest */
	for (i = ch->ncustom_diffs; i > 0; i--) {
		if (ch->custom_diffs[i - 1].work_id == work_id)
			return ch->custom_diffs[i - 1].diff;
	}
	/* Once full, any more all have the diff of the last remembered */
	if (unlikely(ch->ncustom_diffs == SV2_CUSTOM_DIFFS))
		return ch->custom_diffs[SV2_CUSTOM_DIFFS - 1].diff;
	/* Doubles in size from 8 each time it fills */
	i = ch->ncustom_diffs;
	if (!i || (i >= 8 && !(i & (i - 1))))
		ch->custom_diffs = ckrealloc(ch->custom_diffs, (i ? i * 2 : 8) * sizeof(*ch->custom_diffs));
	ch->custom_diffs[i].work_id = work_id;
	ch->custom_diffs[i].diff = ch->advertised_diff;
	ch->ncustom_diffs++;
	return ch->advertised_diff;
}

/* Record job_id → workbase_id (call with sv2_lock held).
 * For custom jobs, takes ownership of custom_job (may be NULL for pool jobs).
 * Any custom job it releases is added to *dead. */
static void channel_note_job_locked(struct sv2_channel *ch, uint32_t job_id,
				    int64_t workbase_id, bool custom,
				    struct sv2_custom_job *custom_job,
				    uint32_t version, bool version_rolling,
				    struct sv2_custom_job **dead)
{
	struct sv2_job_slot *slot;

	ch->active_job_id = job_id;
	ch->workbase_id = workbase_id;
	slot = &ch->jobs[ch->job_ring_pos % SV2_JOB_RING];
	/* Overwriting a slot: free any previous custom material */
	if (slot->custom_job) {
		if (ch->custom == slot->custom_job)
			ch->custom = NULL;
		custom_job_drop_locked(slot->custom_job, dead);
		slot->custom_job = NULL;
	}
	slot->job_id = job_id;
	slot->workbase_id = workbase_id;
	slot->diff = custom && custom_job ?
		channel_custom_diff_locked(ch, custom_job->work_id, custom_job->prev_hash) :
		ch->advertised_diff;
	slot->used = true;
	slot->custom = custom;
	slot->version = version;
	slot->version_rolling = version_rolling;
	slot->custom_job = custom ? custom_job : NULL;
	if (custom && custom_job)
		ch->custom = custom_job;
	if (!custom)
		custom_job_drop_locked(custom_job, dead);
	ch->job_ring_pos = (ch->job_ring_pos + 1) % SV2_JOB_RING;
}

/* Resolve job_id to workbase / custom material (call with sv2_lock held). */
static bool channel_lookup_job_locked(struct sv2_channel *ch, uint32_t job_id,
				      int64_t *wb_out, bool *custom_out,
				      struct sv2_custom_job **cj_out,
				      uint32_t *version_out, bool *rolling_out, double *diff_out)
{
	int i;

	if (cj_out)
		*cj_out = NULL;
	if (version_out)
		*version_out = 0;
	if (rolling_out)
		*rolling_out = false;
	for (i = 0; i < SV2_JOB_RING; i++) {
		if (ch->jobs[i].used && ch->jobs[i].job_id == job_id) {
			*wb_out = ch->jobs[i].workbase_id;
			if (diff_out)
				*diff_out = ch->jobs[i].diff;
			if (custom_out)
				*custom_out = ch->jobs[i].custom;
			if (cj_out && ch->jobs[i].custom)
				*cj_out = ch->jobs[i].custom_job;
			if (version_out)
				*version_out = ch->jobs[i].version;
			if (rolling_out)
				*rolling_out = ch->jobs[i].version_rolling;
			return true;
		}
	}
	return false;
}

/*
 * Spec §5.3.16 / §5.3.15 / §5.3.18: SubmitShares carries full nVersion.
 * When version_rolling is false the client MUST use the job version as-is.
 * When true, any BIP323 general purpose bit may differ from the job version.
 * SV2 cannot advertise a narrower mask the way SV1 mining.configure does, so
 * ckpool.version_mask only decides whether rolling is allowed at all.
 */
static bool sv2_submit_version_ok(uint32_t submitted, uint32_t job_version,
				  bool version_rolling)
{
	if (!version_rolling)
		return submitted == job_version;
	return ((submitted ^ job_version) & ~SV2_BIP323_VERSION_MASK) == 0;
}

/* Drop all custom jobs (tip change), adding any released to *dead.
 * Pool-template slots stay. */
static void channel_clear_custom_locked(struct sv2_channel *ch,
					struct sv2_custom_job **dead)
{
	int i;

	ch->custom = NULL;
	ch->work_src = SV2_WORK_POOL;
	for (i = 0; i < SV2_JOB_RING; i++) {
		if (ch->jobs[i].custom_job) {
			custom_job_drop_locked(ch->jobs[i].custom_job, dead);
			ch->jobs[i].custom_job = NULL;
		}
		if (ch->jobs[i].used && ch->jobs[i].custom)
			ch->jobs[i].used = false;
	}
}

/* Release the custom jobs of a channel nothing else can reach, without
 * sv2_lock. */
static void channel_release_custom(struct sv2_channel *ch)
{
	int i;

	ch->custom = NULL;
	for (i = 0; i < SV2_JOB_RING; i++) {
		free_custom_job(ch->jobs[i].custom_job);
		ch->jobs[i].custom_job = NULL;
	}
}

/* Caller holds sv2_lock. Free client when last ref drops (must be unhashed). */
static void client_unref_locked(struct sv2_client *c)
{
	if (!c)
		return;
	if (--c->refs > 0)
		return;
	dealloc(c);
}

/*
 * Look up or create a client and take a ref for use outside sv2_lock.
 * Caller must client_put() when done.
 */
/* Caller holds sv2_lock. Count a new client against its passthrough, if it
 * has one, unless that already carries as many as it may. */
static bool parent_add_locked(int64_t client_id)
{
	int64_t parent_id = client_id >> 32;
	struct sv2_parent *p;

	if (!parent_id)
		return true;
	HASH_FIND_I64(sv2_parents, &parent_id, p);
	if (p && ckpool.maxsubclients && p->clients >= (unsigned int)ckpool.maxsubclients)
		return false;
	if (!p) {
		p = ckzalloc(sizeof(*p));
		p->parent_id = parent_id;
		HASH_ADD_I64(sv2_parents, parent_id, p);
	}
	p->clients++;
	return true;
}

/* Caller holds sv2_lock, and is unhashing client_id */
static void parent_del_locked(int64_t client_id)
{
	int64_t parent_id = client_id >> 32;
	struct sv2_parent *p;

	if (!parent_id)
		return;
	HASH_FIND_I64(sv2_parents, &parent_id, p);
	if (p && !--p->clients) {
		HASH_DEL(sv2_parents, p);
		dealloc(p);
	}
}

static struct sv2_client *client_get(int64_t client_id, bool create)
{
	struct sv2_client *c;

	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND_I64(sv2_clients, &client_id, c);
	if (!c && create && parent_add_locked(client_id)) {
		c = ckzalloc(sizeof(*c));
		c->client_id = client_id;
		c->next_channel_id = SV2_FIRST_CHANNEL_ID;
		c->refs = 1; /* hashed */
		HASH_ADD_I64(sv2_clients, client_id, c);
	}
	if (c)
		c->refs++;
	mutex_unlock(&sv2_lock);
	return c;
}

static void client_put(struct sv2_client *c)
{
	if (!c)
		return;
	ensure_lock();
	mutex_lock(&sv2_lock);
	client_unref_locked(c);
	mutex_unlock(&sv2_lock);
}

static unsigned int max_channels(void)
{
	return ckpool.sv2_max_channels > 0 ? ckpool.sv2_max_channels : SV2_MAX_CHANNELS_GLOBAL;
}

/* Without this, a handful of connections from one source could use every
 * channel. There's deliberately no limit per account as nothing proves who an
 * account belongs to, so anyone could use up someone else's. By default, at
 * least one connection can have all of its channels. */
static unsigned int max_source_channels(void)
{
	unsigned int share = max_channels() / 8;

	if (ckpool.sv2_max_source_channels > 0)
		return ckpool.sv2_max_source_channels;
	return share > SV2_MAX_CHANNELS_CLIENT ? share : SV2_MAX_CHANNELS_CLIENT;
}

/* Caller holds sv2_lock. Follow with source_put_locked() once anything taken
 * from it has been given back, or if nothing was taken. */
static struct sv2_source *source_get_locked(const struct sv2_client *c)
{
	char addr[INET6_ADDRSTRLEN];
	struct sv2_source *source;

	address_source(addr, c->address);
	HASH_FIND_STR(sv2_sources, addr, source);
	if (!source) {
		source = ckzalloc(sizeof(*source));
		snprintf(source->addr, sizeof(source->addr), "%s", addr);
		HASH_ADD_STR(sv2_sources, addr, source);
	}
	return source;
}

/* Caller holds sv2_lock. Forget a source that is no longer using anything. */
static void source_put_locked(struct sv2_source *source)
{
	if (source->channels || source->deferred)
		return;
	HASH_DEL(sv2_sources, source);
	dealloc(source);
}

/*
 * Reserve a channel and return its ID. This has to happen before opening its
 * session, which can take a long time, or opens in progress at the same time
 * could exceed the limits between them. The reservation belongs to the channel
 * once it is hashed, until then undo it with release_channel().
 * Zero marks exhaustion: never wrap into group IDs or reuse channel IDs.
 */
static uint32_t reserve_channel(struct sv2_client *c, struct sv2_source **sourcep)
{
	struct sv2_source *source;
	const char *limit = NULL;
	uint32_t id = 0;

	ensure_lock();
	mutex_lock(&sv2_lock);
	source = source_get_locked(c);
	if (c->channels >= SV2_MAX_CHANNELS_CLIENT)
		limit = "connection";
	else if (source->channels >= max_source_channels())
		limit = "source";
	else if (sv2_channel_slots >= max_channels())
		limit = "pool";
	else if ((id = c->next_channel_id)) {
		c->next_channel_id++;
		c->channels++;
		source->channels++;
		sv2_channel_slots++;
		*sourcep = source;
	}
	source_put_locked(source);
	mutex_unlock(&sv2_lock);

	if (unlikely(limit)) {
		LOGINFO("SV2 client %"PRId64" %s refused a channel by the %s limit",
			c->client_id, c->address, limit);
	}
	return id;
}

/* Caller holds sv2_lock */
static void release_channel_locked(struct sv2_client *c, struct sv2_source *source)
{
	c->channels--;
	sv2_channel_slots--;
	source->channels--;
	source_put_locked(source);
}

static void release_channel(struct sv2_client *c, struct sv2_source *source)
{
	mutex_lock(&sv2_lock);
	release_channel_locked(c, source);
	mutex_unlock(&sv2_lock);
}

/*
 * Caller holds sv2_lock. A channel that is no longer open must not be in
 * sv2_batches: something else may still be using it, but flushing takes a ref
 * on those it finds, and the last one could already have been dropped.
 */
static void batch_add_locked(struct sv2_channel *ch)
{
	if (ch->batch_prev || !ch->source)
		return;
	DL_APPEND2(sv2_batches, ch, batch_prev, batch_next);
	sv2_batch_count++;
}

static void batch_del_locked(struct sv2_channel *ch)
{
	/* The list is circular backwards so this is always set while in it */
	if (!ch->batch_prev)
		return;
	DL_DELETE2(sv2_batches, ch, batch_prev, batch_next);
	ch->batch_prev = ch->batch_next = NULL;
	sv2_batch_count--;
}

/* Caller holds sv2_lock, has checked c is still connected, and gives the
 * table a ref. The channel takes over the reservation made for it. */
static void channel_hash_locked(struct sv2_client *c, struct sv2_channel *ch)
{
	HASH_ADD(hh, sv2_channels, key, sizeof(ch->key), ch);
	HASH_ADD(inst_hh, sv2_instances, instance_id, sizeof(ch->instance_id), ch);
	DL_APPEND2(c->open_channels, ch, client_prev, client_next);
}

/* Caller holds sv2_lock and still has to drop the table's ref. Channels are
 * only ever hashed while their client is, so this has to be done before
 * unhashing the client. */
static void channel_unhash_locked(struct sv2_channel *ch)
{
	struct sv2_client *c;

	HASH_DEL(sv2_channels, ch);
	if (ch->instance_id)
		HASH_DELETE(inst_hh, sv2_instances, ch);
	HASH_FIND_I64(sv2_clients, &ch->client_id, c);
	DL_DELETE2(c->open_channels, ch, client_prev, client_next);
	batch_del_locked(ch);
	release_channel_locked(c, ch->source);
	ch->source = NULL;
}

bool sv2_strat_drop_client(int64_t client_id)
{
	struct sv2_client *c;
	struct sv2_channel *ch, *tmp, *dead;
	struct sv2_channel **to_free = NULL;
	int nfree = 0, i;
	int64_t *iids = NULL;
	int niids = 0;

	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND_I64(sv2_clients, &client_id, c);
	if (!c) {
		mutex_unlock(&sv2_lock);
		return false;
	}
	/*
	 * Two-phase free: under lock only unhash + unref. Last-ref channels
	 * are collected and freed after unlock so unref never unlocks mid-loop.
	 */
	DL_FOREACH_SAFE2(c->open_channels, ch, tmp, client_next) {
		if (ch->instance_id) {
			iids = ckrealloc(iids, (niids + 1) * sizeof(*iids));
			iids[niids++] = ch->instance_id;
		}
		channel_unhash_locked(ch);
		dead = channel_unref_locked(ch);
		if (dead) {
			to_free = ckrealloc(to_free,
					    (nfree + 1) * sizeof(*to_free));
			to_free[nfree++] = dead;
		}
	}
	/* Drop the table ref; handlers may still hold refs. */
	HASH_DEL(sv2_clients, c);
	parent_del_locked(client_id);
	client_unref_locked(c);
	mutex_unlock(&sv2_lock);
	for (i = 0; i < nfree; i++)
		channel_finish_free(to_free[i]);
	dealloc(to_free);
	for (i = 0; i < niids; i++)
		stratifier_sv2_close_session(iids[i]);
	dealloc(iids);
	return true;
}

/* Drop every SV2 client carried by passthrough parent_id, whose subclient
 * ids hold the parent id in their upper 32 bits. */
void sv2_strat_drop_passthrough(int64_t parent_id)
{
	struct sv2_client *c, *ctmp;
	int64_t *ids = NULL;
	int n = 0, i;

	if (parent_id < 1)
		return;
	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_ITER(hh, sv2_clients, c, ctmp) {
		if ((c->client_id >> 32) != parent_id)
			continue;
		ids = ckrealloc(ids, (n + 1) * sizeof(*ids));
		ids[n++] = c->client_id;
	}
	mutex_unlock(&sv2_lock);
	for (i = 0; i < n; i++)
		sv2_strat_drop_client(ids[i]);
	dealloc(ids);
	if (n)
		LOGNOTICE("SV2 dropped %d client(s) of passthrough %"PRId64, n, parent_id);
}

void sv2_strat_drop_all(void)
{
	struct sv2_client *c, *ctmp;
	struct sv2_channel *ch, *chtmp, *dead;
	struct sv2_channel **to_free = NULL;
	int nfree = 0, i;
	int64_t *iids = NULL;
	int niids = 0;

	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_ITER(hh, sv2_channels, ch, chtmp) {
		if (ch->instance_id) {
			iids = ckrealloc(iids, (niids + 1) * sizeof(*iids));
			iids[niids++] = ch->instance_id;
		}
		channel_unhash_locked(ch);
		dead = channel_unref_locked(ch);
		if (dead) {
			to_free = ckrealloc(to_free, (nfree + 1) * sizeof(*to_free));
			to_free[nfree++] = dead;
		}
	}
	HASH_ITER(hh, sv2_clients, c, ctmp) {
		HASH_DEL(sv2_clients, c);
		parent_del_locked(c->client_id);
		client_unref_locked(c);
	}
	mutex_unlock(&sv2_lock);
	for (i = 0; i < nfree; i++)
		channel_finish_free(to_free[i]);
	dealloc(to_free);
	for (i = 0; i < niids; i++)
		stratifier_sv2_close_session(iids[i]);
	dealloc(iids);
	if (niids)
		LOGNOTICE("SV2 drop_all: closed %d virtual session(s)", niids);
}

static uint8_t *reply_frame(uint8_t msg_type, bool channel_msg,
			    const uint8_t *payload, size_t payload_len,
			    size_t *replylen)
{
	uint16_t ext = channel_msg ? SV2_CHANNEL_MSG_BIT : 0;
	uint8_t *frame = NULL;

	if (!sv2_build_frame(ext, msg_type, payload, (uint32_t)payload_len, &frame, replylen))
		return NULL;
	return frame;
}

static void queue_frame(int64_t client_id, uint8_t msg_type, bool channel_msg,
			const uint8_t *payload, size_t payload_len)
{
	size_t flen = 0;
	uint8_t *frame = reply_frame(msg_type, channel_msg, payload, payload_len, &flen);

	if (frame)
		connector_sv2_send_plain(client_id, frame, flen);
}

/* Flush pending success batch for channel (no-op if empty). Takes sv2_lock
 * itself, which is not recursive — callers must NOT hold it. */
static void flush_success_batch(struct sv2_channel *ch)
{
	struct sv2_submit_shares_success ok;
	uint8_t pbuf[64];
	size_t plen = 0;
	int64_t client_id;
	uint32_t channel_id, last_seq, count;
	uint64_t shares_sum;

	if (!ch)
		return;
	ensure_lock();
	mutex_lock(&sv2_lock);
	if (!ch->batch_count) {
		mutex_unlock(&sv2_lock);
		return;
	}
	client_id = ch->client_id;
	channel_id = ch->channel_id;
	last_seq = ch->batch_last_seq;
	count = ch->batch_count;
	shares_sum = ch->batch_shares_sum;
	ch->batch_count = 0;
	ch->batch_last_seq = 0;
	ch->batch_shares_sum = 0;
	memset(&ch->batch_start, 0, sizeof(ch->batch_start));
	batch_del_locked(ch);
	mutex_unlock(&sv2_lock);

	memset(&ok, 0, sizeof(ok));
	ok.channel_id = channel_id;
	ok.last_sequence_number = last_seq;
	ok.new_submits_accepted_count = count;
	ok.new_shares_sum = shares_sum;
	if (sv2_encode_submit_shares_success(pbuf, sizeof(pbuf), &plen, &ok))
		queue_frame(client_id, SV2_MSG_SUBMIT_SHARES_SUCCESS, true, pbuf, plen);
}

/* Record an accepted share; may send SubmitShares.Success when batch is full
 * or aged out. share_diff is the difficulty credited for this share. */
static void note_share_success(struct sv2_channel *ch, uint32_t sequence_number,
			       uint64_t share_diff)
{
	tv_t now;
	double age;
	bool do_flush = false;

	if (!ch)
		return;
	tv_time(&now);
	ensure_lock();
	mutex_lock(&sv2_lock);
	if (!ch->batch_count) {
		copy_tv(&ch->batch_start, &now);
		batch_add_locked(ch);
	}
	ch->batch_count++;
	/* Most recently accepted submission in this batch, including wraparound. */
	ch->batch_last_seq = sequence_number;
	ch->batch_shares_sum += share_diff ? share_diff : 1;
	age = tvdiff(&now, &ch->batch_start);
	if (ch->batch_count >= SV2_SUCCESS_BATCH_MAX || age >= SV2_SUCCESS_BATCH_SECS)
		do_flush = true;
	mutex_unlock(&sv2_lock);
	if (do_flush)
		flush_success_batch(ch);
}

/* Called on the connector's one-second tick, independent of new shares/jobs. */
void sv2_strat_flush_aged_shares(void)
{
	struct sv2_channel *ch, **list = NULL;
	unsigned int n = 0, i;
	tv_t now;

	tv_time(&now);
	ensure_lock();
	mutex_lock(&sv2_lock);
	DL_FOREACH2(sv2_batches, ch, batch_next) {
		if (tvdiff(&now, &ch->batch_start) < SV2_SUCCESS_BATCH_SECS)
			continue;
		if (!list)
			list = ckalloc(sv2_batch_count * sizeof(*list));
		ch->refs++;
		list[n++] = ch;
	}
	mutex_unlock(&sv2_lock);
	for (i = 0; i < n; i++) {
		flush_success_batch(list[i]);
		channel_put(list[i]);
	}
	free(list);
}

/* Compare LE U256 targets: >0 if a is easier (larger) than b. */
static int target_cmp_le(const uint8_t a[32], const uint8_t b[32])
{
	int i;

	for (i = 31; i >= 0; i--) {
		if (a[i] != b[i])
			return (int)a[i] - (int)b[i];
	}
	return 0;
}

/*
 * True if a wire hashrate is finite and nonnegative (excluding negative zero). Screened by bit pattern deliberately: ckpool
 * unmasks FE_INVALID, and on x86-64 both (double)f and isfinite(f) compile to
 * SSE ops that raise #IA — and so SIGFPE — when f is a *signalling* NaN. A
 * guard written as isfinite(f) faults on exactly the input it exists to
 * reject, so an untrusted f32 must never reach the FPU until it is known
 * finite. Test the sign bit too, since negative zero is forbidden by spec 3.2.
 */
static bool wire_f32_hashrate_valid(float f)
{
	uint32_t bits;

	memcpy(&bits, &f, sizeof(bits));
	return !(bits & 0x80000000u) && (bits & 0x7f800000u) != 0x7f800000u;
}

/*
 * Bound a channel difficulty. Difficulty derived from a client supplied
 * max_target is unbounded above: diff_from_target() floors a zero target at
 * difficulty 1, so an all zero maximum_target yields ~2.7e67, and the
 * stratifier carries client difficulty as an int64_t where an out of range
 * double conversion raises FE_INVALID (fatal). A ceiling this far above
 * network difficulty only ever engages on a target no miner could hit.
 */
static double clamp_channel_diff(double diff)
{
	if (!isfinite(diff) || diff < 1.0)
		return 1.0;
	if (diff > SV2_MAX_CHANNEL_DIFF)
		return SV2_MAX_CHANNEL_DIFF;
	/* Whole numbers only, rounded up the same way the stratifier rounds
	 * its int64 client diff. Vardiff only runs on shares whose job diff
	 * equals the client diff exactly, so a fractional channel diff would
	 * disable vardiff for the life of the channel. */
	return floor(diff + 0.999999);
}

/* Target for diff, never easier than max_target. Raising diff to the
 * max_target difficulty keeps it whole; the float round trip may still
 * overshoot max_target by an epsilon, in which case max_target is sent. */
static double channel_target(uint8_t target[32], double diff,
			     const uint8_t max_target[32])
{
	target_from_diff(target, diff);
	if (target_cmp_le(target, max_target) <= 0)
		return diff;
	diff = clamp_channel_diff(diff_from_target((uchar *)max_target));
	target_from_diff(target, diff);
	if (target_cmp_le(target, max_target) > 0)
		memcpy(target, max_target, 32);
	return diff;
}

/*
 * A server (listen port) above 4000 is a highdiff port: like SV1, sessions on
 * it float no lower than ckpool.highdiff. Returns the floor (0 if not highdiff).
 */
static double server_diff_floor(int server)
{
	if (ckpool.server_highdiff && server >= 0 && server < ckpool.serverurls &&
	    ckpool.server_highdiff[server])
		return (double)ckpool.highdiff;
	return 0.0;
}

static void choose_channel_diff(float nominal_hr, const uint8_t max_target[32],
				double floor, double *diff_out)
{
	double diff = (double)ckpool.startdiff;
	double mindiff = (double)ckpool.mindiff;
	double hr;
	double max_diff;

	/* Highdiff port raises the effective minimum (never below ckpool.mindiff). */
	if (floor > mindiff)
		mindiff = floor;

	/* Wire f32 is untrusted — reject non-finite / negative before math. */
	if (wire_f32_hashrate_valid(nominal_hr) && nominal_hr > 0.0f)
		hr = (double)nominal_hr;
	else
		hr = 0.0;

	if (hr > 0) {
		/* ~6 shares/min: want = hr / 2^32 * 10 */
		double shares_per_sec = hr / 4294967296.0;
		double want = shares_per_sec * 10.0;

		if (isfinite(want) && want > 1.0)
			diff = want;
	}
	if (diff < mindiff)
		diff = mindiff;
	if (ckpool.maxdiff && diff > (double)ckpool.maxdiff)
		diff = (double)ckpool.maxdiff;
	/*
	 * max_target is the easiest allowed target (largest U256) → minimum
	 * allowed difficulty. Harder (higher diff / smaller target) is always
	 * fine; never go easier than max_target.
	 */
	max_diff = diff_from_target((uchar *)max_target);
	if (isfinite(max_diff) && max_diff > 0 && diff < max_diff)
		diff = max_diff;
	*diff_out = clamp_channel_diff(diff);
}

static void assign_enonce1(struct sv2_channel *ch, int64_t client_id, uint32_t ch_id)
{
	uint32_t mixed;

	ch->enonce1_len = (uint8_t)ckpool.nonce1length;
	if (ch->enonce1_len < 2 || ch->enonce1_len > 8)
		ch->enonce1_len = 4;
	memset(ch->enonce1, 0, sizeof(ch->enonce1));
	/*
	 * Spec §5.1 / §5.2: each channel must receive a unique extranonce
	 * subset. Allocate from the same global counter SV1 new_enonce1 uses
	 * so no two SV1 clients or SV2 channels can ever share a prefix on
	 * the same workbase.
	 */
	if (stratifier_sv2_alloc_enonce1(ch->enonce1, ch->enonce1_len))
		return;
	/* Stratifier not up yet — fall back to client/channel mix. Distinct
	 * channels on one connection always differ: d ^ (d << 16) != 0. */
	mixed = (uint32_t)client_id ^ ch_id ^ (ch_id << 16);
	ch->enonce1[0] = (uint8_t)(mixed & 0xff);
	ch->enonce1[1] = (uint8_t)((mixed >> 8) & 0xff);
	if (ch->enonce1_len > 2) {
		ch->enonce1[2] = (uint8_t)((mixed >> 16) & 0xff);
		if (ch->enonce1_len > 3)
			ch->enonce1[3] = (uint8_t)((mixed >> 24) & 0xff);
	}
	if (ch->enonce1_len > 4) {
		/* Extra room: raw channel_id for stronger separation */
		ch->enonce1[4] = (uint8_t)(ch_id & 0xff);
		ch->enonce1[5] = (uint8_t)((ch_id >> 8) & 0xff);
		ch->enonce1[6] = (uint8_t)((ch_id >> 16) & 0xff);
		ch->enonce1[7] = (uint8_t)((ch_id >> 24) & 0xff);
	}
}

/* The caller reads instance_id under sv2_lock, since sv2_strat_clear_instance()
 * can zero ch->instance_id at any time. */
/* base and wbref are from stratifier_sv2_get_base() when sending work to many
 * channels, or NULL to take a snapshot of the current work just for this one */
static void push_pool_job_standard(struct sv2_channel *ch, const int64_t instance_id,
				   bool future_first, const struct sv2_work_snap *base,
				   void *wbref)
{
	struct sv2_new_mining_job job;
	struct sv2_set_new_prev_hash ph;
	struct sv2_custom_job *dead = NULL;
	uint8_t pbuf[256];
	size_t plen = 0;
	uint32_t job_id, version, ntime, nbits;
	int64_t wb_id;

	memset(&job, 0, sizeof(job));
	memset(&ph, 0, sizeof(ph));
	if (base) {
		struct sv2_work_snap snap = *base;

		if (!stratifier_sv2_user_work(wbref, instance_id, &snap, job.merkle_root)) {
			LOGINFO("SV2 no work for ch %u client %"PRId64, ch->channel_id,
				ch->client_id);
			return;
		}
		wb_id = snap.wb_id;
		version = snap.version;
		ntime = snap.ntime;
		nbits = snap.nbits;
		memcpy(ph.prev_hash, snap.prevhash, 32);
	} else if (!stratifier_sv2_merkle_root(instance_id, job.merkle_root, &wb_id,
					       &version, &ntime, &nbits, ph.prev_hash)) {
		LOGINFO("SV2 no work for ch %u client %"PRId64, ch->channel_id, ch->client_id);
		return;
	}

	ensure_lock();
	mutex_lock(&sv2_lock);
	job_id = ++ch->job_seq;
	if (!job_id)
		job_id = ++ch->job_seq;
	/* NewMiningJob: BIP320 bits may be rolled (mask is pool policy). */
	channel_note_job_locked(ch, job_id, wb_id, false, NULL, version,
				ckpool.version_mask != 0, &dead);
	mutex_unlock(&sv2_lock);
	free_dead_custom_jobs(dead);

	job.channel_id = ch->channel_id;
	job.job_id = job_id;
	job.min_ntime_present = !future_first;
	job.min_ntime = ntime;
	job.version = version;

	if (!sv2_encode_new_mining_job(pbuf, sizeof(pbuf), &plen, &job))
		return;
	queue_frame(ch->client_id, SV2_MSG_NEW_MINING_JOB, true, pbuf, plen);

	if (future_first) {
		ph.channel_id = ch->channel_id;
		ph.job_id = job_id;
		ph.min_ntime = ntime;
		ph.nbits = nbits;
		if (!sv2_encode_set_new_prev_hash(pbuf, sizeof(pbuf), &plen, &ph))
			return;
		queue_frame(ch->client_id, SV2_MSG_SET_NEW_PREV_HASH, true, pbuf, plen);
	}

	LOGDEBUG("SV2 standard job %u wb %"PRId64" client %"PRId64" ch %u future=%d",
		 job_id, wb_id, ch->client_id, ch->channel_id, future_first);
}

/* Caller holds sv2_lock. A client selecting its own work can also be given the
 * pool's, which then counts among the custom work it has had. */
static void note_pool_work_locked(struct sv2_channel *ch, const struct sv2_work_snap *snap)
{
	const int enlen = ch->enonce1_len + ch->extranonce_size;
	uint8_t coinbase[sizeof(snap->coinb1) + sizeof(snap->coinb2) + 64], merkle_root[32];
	struct sv2_client *c;
	int pos;

	HASH_FIND_I64(sv2_clients, &ch->client_id, c);
	if (!c || !(c->flags & SV2_FLAG_REQUIRES_WORK_SELECTION) || enlen > 64)
		return;
	memcpy(coinbase, snap->coinb1, snap->coinb1len);
	memset(coinbase + snap->coinb1len, 0, enlen);
	memcpy(coinbase + snap->coinb1len + enlen, snap->coinb2, snap->coinb2len);
	coinbase_merkle_root(coinbase, snap->coinb1len + enlen + snap->coinb2len,
			     snap->merklebin, snap->merkles, merkle_root);
	/* The slot just used by channel_note_job_locked() */
	pos = (ch->job_ring_pos + SV2_JOB_RING - 1) % SV2_JOB_RING;
	ch->jobs[pos].diff = channel_custom_diff_locked(ch, header_work_id(merkle_root, snap->version),
							snap->prevhash);
}

/* Extended: NewExtendedMiningJob carries coinbase prefix/suffix + merkle path */
static void push_pool_job_extended(struct sv2_channel *ch, const int64_t instance_id,
				   bool future_first, const struct sv2_work_snap *base,
				   void *wbref)
{
	struct sv2_work_snap snap;
	struct sv2_new_extended_mining_job ej;
	struct sv2_set_new_prev_hash ph;
	struct sv2_custom_job *dead = NULL;
	uint8_t *pbuf = NULL;
	size_t plen = 0, bufsz;
	uint32_t job_id;
	bool rolling;
	bool ok;
	int i;

	if (base) {
		snap = *base;
		ok = stratifier_sv2_user_work(wbref, instance_id, &snap, NULL);
	} else
		ok = stratifier_sv2_snapshot_work(&snap, instance_id);
	if (!ok) {
		LOGINFO("SV2 no work for extended ch %u client %"PRId64,
			ch->channel_id, ch->client_id);
		return;
	}

	rolling = (ckpool.version_mask != 0);

	ensure_lock();
	mutex_lock(&sv2_lock);
	job_id = ++ch->job_seq;
	if (!job_id)
		job_id = ++ch->job_seq;
	channel_note_job_locked(ch, job_id, snap.wb_id, false, NULL,
				snap.version, rolling, &dead);
	note_pool_work_locked(ch, &snap);
	mutex_unlock(&sv2_lock);
	free_dead_custom_jobs(dead);

	memset(&ej, 0, sizeof(ej));
	ej.channel_id = ch->channel_id;
	ej.job_id = job_id;
	ej.min_ntime_present = !future_first;
	ej.min_ntime = snap.ntime;
	ej.version = snap.version;
	ej.version_rolling_allowed = rolling;
	/* Clamp: snap.merkles can exceed SV2_MAX_MERKLE_PATH in theory */
	ej.merkle_count = (uint8_t)(snap.merkles < SV2_MAX_MERKLE_PATH ?
				    snap.merkles : SV2_MAX_MERKLE_PATH);
	for (i = 0; i < ej.merkle_count; i++)
		memcpy(ej.merkle_path[i], snap.merklebin[i], 32);
	ej.coinbase_tx_prefix = snap.coinb1;
	ej.coinbase_tx_prefix_len = (uint16_t)snap.coinb1len;
	ej.coinbase_tx_suffix = snap.coinb2;
	ej.coinbase_tx_suffix_len = (uint16_t)snap.coinb2len;

	bufsz = 64 + snap.coinb1len + snap.coinb2len + snap.merkles * 32 + 64;
	pbuf = ckalloc(bufsz);
	if (!sv2_encode_new_extended_mining_job(pbuf, bufsz, &plen, &ej)) {
		dealloc(pbuf);
		return;
	}
	queue_frame(ch->client_id, SV2_MSG_NEW_EXTENDED_MINING_JOB, true, pbuf, plen);
	dealloc(pbuf);

	/*
	 * SetNewPrevHash only activates future jobs (min_ntime absent). For an
	 * immediate job it must not be sent — clients reject SNPH when job_id
	 * is not in future_jobs (e.g. tProxy JobIdNotFound).
	 */
	if (future_first) {
		memset(&ph, 0, sizeof(ph));
		ph.channel_id = ch->channel_id;
		ph.job_id = job_id;
		memcpy(ph.prev_hash, snap.prevhash, 32);
		ph.min_ntime = snap.ntime;
		ph.nbits = snap.nbits;
		{
			uint8_t phbuf[80];
			size_t phlen = 0;

			if (sv2_encode_set_new_prev_hash(phbuf, sizeof(phbuf), &phlen, &ph))
				queue_frame(ch->client_id, SV2_MSG_SET_NEW_PREV_HASH, true,
					    phbuf, phlen);
		}
	}

	LOGDEBUG("SV2 extended job %u wb %"PRId64" client %"PRId64" ch %u future=%d",
		 job_id, snap.wb_id, ch->client_id, ch->channel_id, future_first);
}

static void push_pool_job(struct sv2_channel *ch, const int64_t instance_id,
			  bool future_first, const struct sv2_work_snap *base, void *wbref)
{
	mutex_lock(&ch->publish_lock);
	/* New job invalidates old work; flush any pending success batch first
	 * so sequence numbers stay meaningful to the client. */
	flush_success_batch(ch);
	if (ch->standard)
		push_pool_job_standard(ch, instance_id, future_first, base, wbref);
	else
		push_pool_job_extended(ch, instance_id, future_first, base, wbref);
	mutex_unlock(&ch->publish_lock);
}

/* Build SetTarget from channel state under sv2_lock (diff / max_target races). */
static void push_set_target(struct sv2_channel *ch)
{
	struct sv2_set_target st;
	uint8_t pbuf[64];
	uint8_t wire_target[32];
	uint8_t max_target[32];
	size_t plen = 0;
	double diff;
	bool has_max;
	uint32_t channel_id;
	int64_t client_id;

	if (!ch)
		return;
	mutex_lock(&ch->publish_lock);
	ensure_lock();
	mutex_lock(&sv2_lock);
	diff = ch->diff;
	has_max = ch->has_max_target;
	if (has_max)
		memcpy(max_target, ch->max_target, 32);
	channel_id = ch->channel_id;
	client_id = ch->client_id;
	/*
	 * Never return a target easier than the downstream max_target
	 * (tProxy rejects SetTarget if target > UpdateChannel.maximum_target).
	 * target_from_diff float round-trip can slightly overshoot.
	 */
	if (has_max)
		diff = ch->diff = channel_target(wire_target, diff, max_target);
	else
		target_from_diff(wire_target, diff);
	ch->advertised_diff = diff;
	mutex_unlock(&sv2_lock);

	memset(&st, 0, sizeof(st));
	st.channel_id = channel_id;
	memcpy(st.maximum_target, wire_target, 32);
	if (sv2_encode_set_target(pbuf, sizeof(pbuf), &plen, &st))
		queue_frame(client_id, SV2_MSG_SET_TARGET, true, pbuf, plen);
	mutex_unlock(&ch->publish_lock);
}

static uint8_t *handle_setup(struct sv2_client *c, const uint8_t *payload,
			     uint32_t len, size_t *replylen)
{
	struct sv2_setup_connection sc;
	struct sv2_setup_connection_success ok;
	struct sv2_setup_connection_error err;
	uint8_t pbuf[64];
	size_t plen = 0;

	/* SetupConnection MUST be the first message (spec §3.6.1), so ignore any
	 * repeat. Keeping setup_ok and flags fixed once set means a client
	 * can't change them under its open channels, and lets queued opens and
	 * the work broadcast read them without racing this. */
	if (c->setup_ok) {
		LOGINFO("SV2 client %"PRId64" ignoring repeated SetupConnection",
			c->client_id);
		return NULL;
	}
	if (!sv2_decode_setup_connection(payload, len, &sc))
		return NULL;
	if (sc.protocol != SV2_PROTOCOL_MINING) {
		memset(&err, 0, sizeof(err));
		snprintf(err.error_code, sizeof(err.error_code), "unsupported-protocol");
		if (!sv2_encode_setup_connection_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_SETUP_CONNECTION_ERROR, false, pbuf, plen, replylen);
	}
	if (sc.min_version > 2 || sc.max_version < 2) {
		/* Spec §3.6.3: flags = 0 signals a non-flag condition. */
		memset(&err, 0, sizeof(err));
		snprintf(err.error_code, sizeof(err.error_code), "protocol-version-mismatch");
		if (!sv2_encode_setup_connection_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_SETUP_CONNECTION_ERROR, false, pbuf, plen, replylen);
	}
	/*
	 * Spec §3.6.3: the Error MUST carry the full set of flags we do not
	 * support, not just the first one found, so clients probing with all
	 * flags set learn our capabilities in one round trip.
	 * Work selection (SetCustomMiningJob) only when JD listen is enabled;
	 * §5.3.1: MUST NOT send non-rolling jobs to a REQUIRES_VERSION_ROLLING
	 * client, so refuse it when no version mask is configured.
	 */
	{
		uint32_t bad_flags = sc.flags & ~(SV2_FLAG_REQUIRES_STANDARD_JOBS |
			SV2_FLAG_REQUIRES_WORK_SELECTION | SV2_FLAG_REQUIRES_VERSION_ROLLING);

		if ((sc.flags & SV2_FLAG_REQUIRES_WORK_SELECTION) && !sv2_jd_enabled())
			bad_flags |= SV2_FLAG_REQUIRES_WORK_SELECTION;
		if ((sc.flags & SV2_FLAG_REQUIRES_VERSION_ROLLING) && !ckpool.version_mask)
			bad_flags |= SV2_FLAG_REQUIRES_VERSION_ROLLING;
		if (bad_flags) {
			memset(&err, 0, sizeof(err));
			err.flags = bad_flags;
			snprintf(err.error_code, sizeof(err.error_code), "unsupported-feature-flags");
			if (!sv2_encode_setup_connection_error(pbuf, sizeof(pbuf), &plen, &err))
				return NULL;
			return reply_frame(SV2_MSG_SETUP_CONNECTION_ERROR, false, pbuf, plen, replylen);
		}
	}

	/* Read by other threads under sv2_lock */
	mutex_lock(&sv2_lock);
	c->setup_ok = true;
	c->flags = sc.flags;
	mutex_unlock(&sv2_lock);
	memset(&ok, 0, sizeof(ok));
	ok.used_version = 2;
	/* §5.3.1: NewMiningJob always permits rolling the BIP323 bits unless
	 * we say otherwise here. REQUIRES_VERSION_ROLLING clients were refused
	 * above when there is no mask, so this never contradicts their flags. */
	if (!ckpool.version_mask)
		ok.flags |= SV2_FLAG_REQUIRES_FIXED_VERSION;
	if (!sv2_encode_setup_connection_success(pbuf, sizeof(pbuf), &plen, &ok))
		return NULL;
	LOGNOTICE("SV2 SetupConnection ok client %"PRId64" vendor=%s%s",
		  c->client_id, sc.vendor,
		  (sc.flags & SV2_FLAG_REQUIRES_WORK_SELECTION) ? " work-selection" : "");
	return reply_frame(SV2_MSG_SETUP_CONNECTION_SUCCESS, false, pbuf, plen, replylen);
}

/* The authentication call runs without sv2_lock and may race a disconnect.
 * Revalidate the exact client object before publishing its new session. */
static bool client_live_locked(const struct sv2_client *c)
{
	struct sv2_client *live;

	HASH_FIND_I64(sv2_clients, &c->client_id, live);
	return live == c;
}

/* user_identity is a STR0_255, which may only hold printable ASCII (sv2-spec
 * 03). Other bytes would also give a worker name that is not valid UTF-8,
 * which the stats files cannot be written with. */
static const char *sv2_identity_error(const char *identity)
{
	const unsigned char *p;
	const char *err;

	err = workername_error(identity);
	if (err)
		return err;
	for (p = (const unsigned char *)identity; *p; p++) {
		if (*p < 0x20 || *p > 0x7e)
			return "Invalid character in username";
	}
	return NULL;
}

static uint8_t *handle_open_standard(struct sv2_client *c, const uint8_t *payload,
				     uint32_t len, size_t *replylen)
{
	struct sv2_open_standard_channel o;
	struct sv2_open_standard_channel_success ok;
	struct sv2_open_channel_error err;
	struct sv2_channel *ch;
	uint8_t pbuf[128];
	size_t plen = 0;
	uint32_t ch_id;
	double diff, floor, open_diff;
	struct sv2_source *source;
	int64_t instance_id = 0;

	if (!c->setup_ok)
		return NULL;
	if (!sv2_decode_open_standard_channel(payload, len, &o))
		return NULL;
	if (sv2_identity_error(o.user_identity)) {
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "invalid-username");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}
	if (!wire_f32_hashrate_valid(o.nominal_hash_rate)) {
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "invalid-nominal-hashrate");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}

	floor = server_diff_floor(c->server);
	choose_channel_diff(o.nominal_hash_rate, o.max_target, floor, &diff);
	ch_id = reserve_channel(c, &source);
	if (!ch_id) {
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "channel-limit-reached");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}

	ch = ckzalloc(sizeof(*ch));
	ch->client_id = c->client_id;
	ch->channel_id = ch_id;
	ch->source = source;
	ch->min_diff = floor;
	ch->standard = true;
	ch->diff = diff;
	memcpy(ch->max_target, o.max_target, 32);
	ch->has_max_target = true;
	assign_enonce1(ch, c->client_id, ch_id);
	ch->extranonce_size = 0;
	snprintf(ch->user_identity, sizeof(ch->user_identity), "%s", o.user_identity);
	chan_key_init(&ch->key, c->client_id, ch_id);

	if (!stratifier_sv2_open_session(c->client_id, ch_id, o.user_identity,
					 c->address, c->server, ch->enonce1,
					 ch->enonce1_len, diff, &instance_id)) {
		release_channel(c, source);
		dealloc(ch);
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code),
			 ckpool.btcsolo ? "invalid-username" : "unauthorized-worker");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}
	ch->instance_id = instance_id;
	mutex_init(&ch->publish_lock);

	/*
	 * refs = 2: table pin + open-handler pin. Drop can unhash the table
	 * pin without freeing while we still run push_pool_job / SetTarget.
	 */
	ensure_lock();
	mutex_lock(&sv2_lock);
	if (!client_live_locked(c)) {
		release_channel_locked(c, source);
		mutex_unlock(&sv2_lock);
		stratifier_sv2_close_session(instance_id);
		mutex_destroy(&ch->publish_lock);
		dealloc(ch);
		return NULL;
	}
	ch->refs = 2;
	channel_hash_locked(c, ch);
	memset(&ok, 0, sizeof(ok));
	ok.request_id = o.request_id;
	ok.channel_id = ch_id;
	ch->diff = channel_target(ok.target, ch->diff, ch->max_target);
	open_diff = ch->diff;
	ok.extranonce_prefix_len = ch->enonce1_len;
	memcpy(ok.extranonce_prefix, ch->enonce1, ch->enonce1_len);
	ch->advertised_diff = ch->diff;
	ok.group_channel_id = SV2_STANDARD_GROUP_ID;
	mutex_unlock(&sv2_lock);

	if (!sv2_encode_open_standard_channel_success(pbuf, sizeof(pbuf), &plen, &ok)) {
		struct sv2_channel *dead = NULL;

		ensure_lock();
		mutex_lock(&sv2_lock);
		/* Drop table + handler pins; free after unlock. The client
		 * may have left and dropped the table's already. */
		if (ch->source) {
			channel_unhash_locked(ch);
			(void)channel_unref_locked(ch);
		}
		dead = channel_unref_locked(ch);
		mutex_unlock(&sv2_lock);
		if (dead)
			channel_finish_free(dead);
		stratifier_sv2_close_session(instance_id);
		return NULL;
	}

	/* A max_target clamp raises diff above the session's opening diff;
	 * vardiff only runs while the stratifier's diff matches the jobs'. */
	if (open_diff != diff) {
		stratifier_sv2_set_diff(instance_id, open_diff);
		diff = open_diff;
	}

	LOGNOTICE("SV2 OpenStandard ch=%u client %"PRId64" inst %"PRId64" user=%s diff=%.1f",
		  ch_id, c->client_id, instance_id, o.user_identity, diff);

	/*
	 * Open*.Success must hit the wire before jobs/targets.
	 * queue_frame enqueues immediately; a returned reply is sent only after
	 * this handler returns — which reorders messages and breaks clients
	 * (e.g. official tProxy ChannelNotFound on early SetTarget).
	 *
	 * Spec §5.3.15: NewMiningJob MUST be the first message after the
	 * channel has been successfully opened. Order: Success → future job +
	 * SNPH. No SetTarget: Open.Success already carries the initial target,
	 * and any later change of difficulty sends its own.
	 */
	queue_frame(c->client_id, SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
		    false, pbuf, plen);
	push_pool_job(ch, instance_id, true, NULL, NULL);
	channel_put(ch); /* drop open-handler pin; table pin remains */
	*replylen = 0;
	return NULL;
}

/* Reserve before allocating/copying job material. Caller holds sv2_lock. */
static bool reserve_share_locked(struct sv2_client *c, size_t bytes)
{
	if (c->queued_shares >= SV2_MAX_SHARES_CLIENT ||
	    sv2_queued_shares >= SV2_MAX_SHARES_GLOBAL ||
	    bytes > SV2_MAX_SHARE_BYTES_CLIENT - c->queued_share_bytes ||
	    bytes > SV2_MAX_SHARE_BYTES_GLOBAL - sv2_queued_share_bytes)
		return false;
	c->queued_shares++;
	c->queued_share_bytes += bytes;
	sv2_queued_shares++;
	sv2_queued_share_bytes += bytes;
	c->refs++;
	return true;
}

static void release_share(struct sv2_client *c, size_t bytes)
{
	if (!c)
		return;
	mutex_lock(&sv2_lock);
	c->queued_shares--;
	c->queued_share_bytes -= bytes;
	sv2_queued_shares--;
	sv2_queued_share_bytes -= bytes;
	client_unref_locked(c);
	mutex_unlock(&sv2_lock);
}

static void free_share_job(struct sv2_share_job *job)
{
	if (!job)
		return;
	free_custom_job(job->custom);
	release_share(job->owner, job->charged_bytes);
	dealloc(job);
}

static bool validate_custom_share(const struct sv2_custom_job *cj,
				  const uint8_t *enonce1, uint8_t en1len,
				  const uint8_t *extranonce, uint16_t enlen,
				  uint32_t ntime, uint32_t nonce, uint32_t version,
				  uchar hash[32], double *sdiff_out,
				  char *err, size_t errsz);

/* Immediate SubmitShares.Error from the event thread (pre-hash rejects). */
static uint8_t *submit_error_reply(uint32_t channel_id, uint32_t seq,
				   const char *code, size_t *replylen)
{
	struct sv2_submit_shares_error err;
	uint8_t pbuf[64];
	size_t plen = 0;

	memset(&err, 0, sizeof(err));
	err.channel_id = channel_id;
	err.sequence_number = seq;
	snprintf(err.error_code, sizeof(err.error_code), "%s",
		 code ? code : "invalid-share");
	if (!sv2_encode_submit_shares_error(pbuf, sizeof(pbuf), &plen, &err))
		return NULL;
	return reply_frame(SV2_MSG_SUBMIT_SHARES_ERROR, true, pbuf, plen, replylen);
}

static bool enqueue_share_job(struct sv2_share_job *job)
{
	if (stratifier_queue_share_work(true, job))
		return true;
	free_share_job(job);
	return false;
}

/*
 * sshareq worker: PoW + account + reply. Same threads as SV1 mining.submit.
 */
void sv2_strat_process_share_job(void *jobp)
{
	struct sv2_share_job *job = jobp;
	struct sv2_channel *ch;
	char ebuf[64];
	double sdiff = 0;
	uint8_t pbuf[64];
	size_t plen = 0;

	if (!job)
		return;
	ebuf[0] = '\0';
	ch = channel_find_ref(job->connector_id, job->channel_id);

	if (job->is_custom) {
		uchar hash[32];
		bool netdiff = false;

		if (!job->custom) {
			snprintf(ebuf, sizeof(ebuf), "invalid-job-id");
			goto err;
		}
		if (!validate_custom_share(job->custom, job->en1, job->en1_len,
					   job->extranonce, job->extranonce_len,
					   job->ntime, job->nonce, job->version,
					   hash, &sdiff, ebuf, sizeof(ebuf)))
			goto err;
		if (!stratifier_sv2_account_share(job->instance_id, job->workbase_id,
						  hash, sdiff, job->ch_diff, ebuf, sizeof(ebuf),
						  &netdiff))
			goto err;
		if (netdiff && job->custom->token_len) {
			uint8_t *blk = NULL;
			size_t blen = 0;
			uint8_t full_en[32];
			uint8_t full_len;

			full_len = (uint8_t)(job->en1_len + job->extranonce_len);
			if (full_len <= sizeof(full_en) &&
			    (unsigned)job->en1_len + job->extranonce_len == full_len) {
				memcpy(full_en, job->en1, job->en1_len);
				memcpy(full_en + job->en1_len, job->extranonce,
				       job->extranonce_len);
				if (sv2_jd_rebuild_solved_block(job->custom->token,
								job->custom->token_len,
								full_en, full_len,
								job->version, job->ntime,
								job->nonce,
								job->custom->nbits,
								job->custom->prev_hash,
								&blk, &blen)) {
					bool acc = stratifier_sv2_submit_block_bin(
						blk, blen, job->instance_id, NULL);

					LOGWARNING("SV2 custom block solve client %"PRId64
						   " job %u %zu bytes enonce=%u %s",
						   job->connector_id, job->custom->job_id,
						   blen, full_len,
						   acc ? "ACCEPTED" : "rejected/error");
					dealloc(blk);
				} else {
					LOGWARNING("SV2 custom network-diff share but "
						   "block rebuild failed (token miss / "
						   "tx cache); PushSolution may still submit");
				}
			}
		}
		if (ch)
			note_share_success(ch, job->sequence_number,
					   (uint64_t)job->ch_diff);
		channel_put(ch);
		free_share_job(job);
		return;
	}

	{
		char nonce2hex[64];

		if (job->is_standard || !job->extranonce_len) {
			if (!stratifier_sv2_submit_share(job->instance_id, job->workbase_id,
							 job->ntime, job->nonce, job->version,
							 NULL, job->ch_diff, ebuf, sizeof(ebuf), &sdiff))
				goto err;
		} else {
			if (job->extranonce_len * 2 >= sizeof(nonce2hex)) {
				snprintf(ebuf, sizeof(ebuf), "invalid-extranonce-size");
				goto err;
			}
			__bin2hex(nonce2hex, job->extranonce, job->extranonce_len);
			if (!stratifier_sv2_submit_share(job->instance_id, job->workbase_id,
							 job->ntime, job->nonce, job->version,
							 nonce2hex, job->ch_diff, ebuf, sizeof(ebuf), &sdiff))
				goto err;
		}
		if (ch)
			note_share_success(ch, job->sequence_number,
					   (uint64_t)job->ch_diff);
		channel_put(ch);
		free_share_job(job);
		(void)sdiff;
		return;
	}

err:
	if (ch) {
		flush_success_batch(ch);
		channel_put(ch);
	}
	{
		struct sv2_submit_shares_error err;

		memset(&err, 0, sizeof(err));
		err.channel_id = job->channel_id;
		err.sequence_number = job->sequence_number;
		snprintf(err.error_code, sizeof(err.error_code), "%s",
			 ebuf[0] ? ebuf : "invalid-share");
		if (sv2_encode_submit_shares_error(pbuf, sizeof(pbuf), &plen, &err))
			queue_frame(job->connector_id, SV2_MSG_SUBMIT_SHARES_ERROR,
				    true, pbuf, plen);
	}
	free_share_job(job);
}

static uint8_t *handle_submit_standard(struct sv2_client *c, const uint8_t *payload,
				       uint32_t len, size_t *replylen)
{
	struct sv2_submit_shares_standard sub;
	struct sv2_channel *ch;
	struct sv2_share_job *job;
	int64_t instance_id = 0, workbase_id = 0;
	double ch_diff = 0;
	bool ok_job = false, reserved;
	uint32_t job_version = 0;
	bool version_rolling = false;

	*replylen = 0;
	if (!sv2_decode_submit_shares_standard(payload, len, &sub))
		return NULL;

	ch = channel_find_ref(c->client_id, sub.channel_id);
	if (!ch || !ch->standard) {
		channel_put(ch);
		return submit_error_reply(sub.channel_id, sub.sequence_number,
					  "invalid-channel-id", replylen);
	}

	/* Read under sv2_lock, as sv2_strat_clear_instance() can zero it */
	ensure_lock();
	mutex_lock(&sv2_lock);
	instance_id = ch->instance_id;
	if (instance_id)
		ok_job = channel_lookup_job_locked(ch, sub.job_id, &workbase_id, NULL, NULL,
						   &job_version, &version_rolling, &ch_diff);
	mutex_unlock(&sv2_lock);
	channel_put(ch);

	if (!instance_id)
		return submit_error_reply(sub.channel_id, sub.sequence_number,
					  "invalid-channel-id", replylen);
	if (!ok_job)
		return submit_error_reply(sub.channel_id, sub.sequence_number,
					  "invalid-job-id", replylen);
	if (!sv2_submit_version_ok(sub.version, job_version, version_rolling))
		return submit_error_reply(sub.channel_id, sub.sequence_number,
					  "invalid-share", replylen);

	mutex_lock(&sv2_lock);
	reserved = reserve_share_locked(c, sizeof(*job));
	mutex_unlock(&sv2_lock);
	if (!reserved)
		return submit_error_reply(sub.channel_id, sub.sequence_number,
					  "too-many-submissions", replylen);
	job = ckzalloc(sizeof(*job));
	job->owner = c;
	job->charged_bytes = sizeof(*job);
	job->connector_id = c->client_id;
	job->instance_id = instance_id;
	job->workbase_id = workbase_id;
	job->channel_id = sub.channel_id;
	job->sequence_number = sub.sequence_number;
	job->ntime = sub.ntime;
	job->nonce = sub.nonce;
	job->version = sub.version;
	job->ch_diff = ch_diff;
	job->is_standard = true;
	if (!enqueue_share_job(job))
		return submit_error_reply(sub.channel_id, sub.sequence_number,
					  "internal-error", replylen);
	return NULL; /* reply sent async from sshareq */
}

static uint8_t *handle_open_extended(struct sv2_client *c, const uint8_t *payload,
				     uint32_t len, size_t *replylen)
{
	struct sv2_open_extended_channel o;
	struct sv2_open_extended_channel_success ok;
	struct sv2_open_channel_error err;
	struct sv2_channel *ch;
	uint8_t pbuf[128];
	size_t plen = 0;
	uint32_t ch_id;
	double diff, floor, open_diff;
	struct sv2_source *source;
	int64_t instance_id = 0;
	uint16_t en2;

	if (!c->setup_ok)
		return NULL;
	/* Clients that required standard-only jobs cannot open extended */
	if (c->flags & SV2_FLAG_REQUIRES_STANDARD_JOBS) {
		memset(&err, 0, sizeof(err));
		if (!sv2_decode_open_extended_channel(payload, len, &o))
			return NULL;
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "unsupported-channel-flags");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}
	if (!sv2_decode_open_extended_channel(payload, len, &o))
		return NULL;
	if (sv2_identity_error(o.user_identity)) {
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "invalid-username");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}
	if (!wire_f32_hashrate_valid(o.nominal_hash_rate)) {
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "invalid-nominal-hashrate");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}

	floor = server_diff_floor(c->server);
	choose_channel_diff(o.nominal_hash_rate, o.max_target, floor, &diff);

	/* Negotiate extranonce_size: at least client min, at most pool enonce2 */
	en2 = (uint16_t)ckpool.nonce2length;
	if (en2 < 2)
		en2 = 8;
	if (o.min_extranonce_size > en2) {
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "unsupported-min-extranonce-size");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}
	/* Give full pool enonce2 space when client min is smaller (more headroom). */

	ch_id = reserve_channel(c, &source);
	if (!ch_id) {
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code), "channel-limit-reached");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}

	ch = ckzalloc(sizeof(*ch));
	ch->client_id = c->client_id;
	ch->channel_id = ch_id;
	ch->source = source;
	ch->min_diff = floor;
	ch->standard = false;
	ch->diff = diff;
	memcpy(ch->max_target, o.max_target, 32);
	ch->has_max_target = true;
	ch->extranonce_size = en2;
	assign_enonce1(ch, c->client_id, ch_id);
	snprintf(ch->user_identity, sizeof(ch->user_identity), "%s", o.user_identity);
	chan_key_init(&ch->key, c->client_id, ch_id);

	if (!stratifier_sv2_open_session(c->client_id, ch_id, o.user_identity,
					 c->address, c->server, ch->enonce1,
					 ch->enonce1_len, diff, &instance_id)) {
		release_channel(c, source);
		dealloc(ch);
		memset(&err, 0, sizeof(err));
		err.request_id = o.request_id;
		snprintf(err.error_code, sizeof(err.error_code),
			 ckpool.btcsolo ? "invalid-username" : "unauthorized-worker");
		if (!sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			return NULL;
		return reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false, pbuf, plen, replylen);
	}
	ch->instance_id = instance_id;
	mutex_init(&ch->publish_lock);

	/* refs = 2: table pin + open-handler pin (see handle_open_standard). */
	ensure_lock();
	mutex_lock(&sv2_lock);
	if (!client_live_locked(c)) {
		release_channel_locked(c, source);
		mutex_unlock(&sv2_lock);
		stratifier_sv2_close_session(instance_id);
		mutex_destroy(&ch->publish_lock);
		dealloc(ch);
		return NULL;
	}
	ch->refs = 2;
	channel_hash_locked(c, ch);
	memset(&ok, 0, sizeof(ok));
	ok.request_id = o.request_id;
	ok.channel_id = ch_id;
	ch->diff = channel_target(ok.target, ch->diff, ch->max_target);
	open_diff = ch->diff;
	ok.extranonce_size = ch->extranonce_size;
	ok.extranonce_prefix_len = ch->enonce1_len;
	memcpy(ok.extranonce_prefix, ch->enonce1, ch->enonce1_len);
	ch->advertised_diff = ch->diff;
	ok.group_channel_id = SV2_EXTENDED_GROUP_ID;
	mutex_unlock(&sv2_lock);

	if (!sv2_encode_open_extended_channel_success(pbuf, sizeof(pbuf), &plen, &ok)) {
		struct sv2_channel *dead = NULL;

		ensure_lock();
		mutex_lock(&sv2_lock);
		if (ch->source) {
			channel_unhash_locked(ch);
			(void)channel_unref_locked(ch);
		}
		dead = channel_unref_locked(ch);
		mutex_unlock(&sv2_lock);
		if (dead)
			channel_finish_free(dead);
		stratifier_sv2_close_session(instance_id);
		return NULL;
	}

	/* A max_target clamp raises diff above the session's opening diff;
	 * vardiff only runs while the stratifier's diff matches the jobs'. */
	if (open_diff != diff) {
		stratifier_sv2_set_diff(instance_id, open_diff);
		diff = open_diff;
	}

	LOGNOTICE("SV2 OpenExtended ch=%u client %"PRId64" inst %"PRId64" user=%s diff=%.1f en2=%u",
		  ch_id, c->client_id, instance_id, o.user_identity, diff, ch->extranonce_size);

	/*
	 * Open*.Success before jobs (see handle_open_standard).
	 * Spec: New*MiningJob first after open; Open.Success already has target.
	 */
	queue_frame(c->client_id, SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
		    false, pbuf, plen);
	/* Extended: first job future for SNPH activation consistency */
	push_pool_job(ch, instance_id, true, NULL, NULL);
	channel_put(ch); /* drop open-handler pin; table pin remains */
	*replylen = 0;
	return NULL;
}

/*
 * Build coinbase for a custom job: version || 1-in || null prevout ||
 * scriptSig(prefix||enonce1||extranonce) || nSequence || outputs || locktime.
 */
static size_t build_custom_coinbase(uint8_t *out, size_t outsz,
				    const struct sv2_custom_job *cj,
				    const uint8_t *enonce1, uint8_t en1len,
				    const uint8_t *enonce, uint16_t enlen)
{
	/* Shared with the JDC so the declared and custom shapes of one coinbase
	 * cannot drift (sv2_cb.c); it also computes the scriptSig length wide and
	 * enforces the 100-byte consensus scriptSig limit. */
	return sv2_cb_assemble(out, outsz, cj->coinbase_tx_version,
			       cj->coinbase_tx_input_nSequence, cj->coinbase_tx_locktime,
			       cj->coinbase_prefix, cj->coinbase_prefix_len,
			       enonce1, en1len, enonce, enlen,
			       cj->coinbase_tx_outputs, cj->coinbase_tx_outputs_len);
}

static bool custom_merkle_root(const struct sv2_custom_job *cj,
			       const uint8_t *enonce1, uint8_t en1len,
			       const uint8_t *extranonce, uint16_t enlen,
			       uint8_t merkle_root[32])
{
	size_t cblen, cbcap = (size_t)cj->coinbase_tx_outputs_len + 151;
	uint8_t *coinbase = ckalloc(cbcap);

	cblen = build_custom_coinbase(coinbase, cbcap, cj,
				      enonce1, en1len, extranonce, enlen);
	if (cblen)
		coinbase_merkle_root(coinbase, cblen, cj->merkle_path, cj->merkle_count,
				     merkle_root);
	free(coinbase);
	return cblen;
}

static uint8_t *handle_set_custom_mining_job(struct sv2_client *c, const uint8_t *payload,
					     uint32_t len, size_t *replylen)
{
	struct sv2_set_custom_mining_job req;
	struct sv2_set_custom_mining_job_success ok;
	struct sv2_set_custom_mining_job_error err;
	struct sv2_channel *ch, *members[SV2_MAX_CHANNELS_CLIENT];
	unsigned int nmembers = 0, n;
	struct sv2_custom_job *cj = NULL, *dead = NULL;
	uint8_t pbuf[128];
	size_t plen = 0;
	uint32_t job_id = 0;
	int64_t wb_id = 0;
	uint32_t tip_mintime, tip_nbits;
	int tip_height;
	uint8_t tip_prev[32], merkle_root[32];
	const uint8_t zeros[UINT8_MAX] = {0};
	uint32_t err_ch = 0, err_req = 0;
	int i;
	char ecode[64];

	memset(&req, 0, sizeof(req));
	ecode[0] = '\0';

	if (!c->setup_ok)
		return NULL;
	if (!sv2_decode_set_custom_mining_job(payload, len, &req))
		return NULL;
	err_ch = req.channel_id;
	err_req = req.request_id;

	if (!(c->flags & SV2_FLAG_REQUIRES_WORK_SELECTION) || !sv2_jd_enabled()) {
		snprintf(ecode, sizeof(ecode), "unsupported-feature-flags");
		goto err;
	}

	/* Group membership is fixed by channel kind and full extranonce size.
	 * Take all references together so an error never installs a partial group. */
	mutex_lock(&sv2_lock);
	DL_FOREACH2(c->open_channels, ch, client_next) {
		if (ch->standard || !ch->instance_id)
			continue;
		if (req.channel_id == ch->channel_id || req.channel_id == SV2_EXTENDED_GROUP_ID) {
			ch->refs++;
			members[nmembers++] = ch;
		}
	}
	mutex_unlock(&sv2_lock);
	if (!nmembers) {
		/* A group containing only standard channels is a no-op (5.3.18). */
		if (req.channel_id == SV2_STANDARD_GROUP_ID) {
			sv2_set_custom_mining_job_free(&req);
			return NULL;
		}
		snprintf(ecode, sizeof(ecode), "invalid-channel-id");
		goto err;
	}
	ch = members[0];

	if (!req.mining_job_token_len ||
	    !sv2_jd_token_is_declared(req.mining_job_token, req.mining_job_token_len)) {
		snprintf(ecode, sizeof(ecode), "invalid-mining-job-token");
		goto err;
	}
	/* Spec §6.4.3: coinbase outputs must fund Allocate payout script. */
	if (!sv2_jd_token_outputs_fund_payout(req.mining_job_token,
					      req.mining_job_token_len,
					      req.coinbase_tx_outputs,
					      req.coinbase_tx_outputs_len)) {
		snprintf(ecode, sizeof(ecode), "invalid-coinbase-tx-outputs");
		goto err;
	}

	/* Obtain one coherent tip context, including the chain's MTP floor. */
	if (!stratifier_sv2_custom_tip(tip_prev, &tip_nbits, &tip_mintime,
				      &tip_height, &wb_id)) {
		snprintf(ecode, sizeof(ecode), "validation-unavailable");
		goto err;
	}
	if (memcmp(req.prev_hash, tip_prev, 32)) {
		snprintf(ecode, sizeof(ecode), "stale-prev-hash");
		goto err;
	}
	if (req.min_ntime < tip_mintime || (uint64_t)req.min_ntime > (uint64_t)time(NULL) + 7200) {
		snprintf(ecode, sizeof(ecode), "invalid-ntime");
		goto err;
	}
	if (req.nbits != tip_nbits) {
		snprintf(ecode, sizeof(ecode), "invalid-nbits");
		goto err;
	}
	{
		uint8_t height[5];
		int hlen;

		if (tip_height >= 0 && tip_height <= 16) {
			height[0] = tip_height ? 0x50 + tip_height : 0;
			hlen = 1;
		} else
			hlen = ser_number(height, tip_height);
		if (tip_height < 1 || req.coinbase_prefix_len < hlen ||
		    memcmp(height, req.coinbase_prefix, hlen) ||
		    (size_t)req.coinbase_prefix_len + ch->enonce1_len + ch->extranonce_size > 100) {
			snprintf(ecode, sizeof(ecode), "invalid-coinbase-prefix");
			goto err;
		}
	}
	if (!sv2_jd_custom_matches(&req, ch->enonce1_len + ch->extranonce_size)) {
		snprintf(ecode, sizeof(ecode), "invalid-custom-job");
		goto err;
	}

	if (!sv2_jd_pin_token(req.mining_job_token, req.mining_job_token_len)) {
		snprintf(ecode, sizeof(ecode), "invalid-mining-job-token");
		goto err;
	}
	cj = ckzalloc(sizeof(*cj));
	cj->refs = 1;
	cj->token_pinned = true;
	cj->version = req.version;
	memcpy(cj->prev_hash, req.prev_hash, 32);
	cj->min_ntime = req.min_ntime;
	cj->nbits = req.nbits;
	cj->coinbase_tx_version = req.coinbase_tx_version;
	cj->coinbase_prefix_len = req.coinbase_prefix_len;
	memcpy(cj->coinbase_prefix, req.coinbase_prefix, req.coinbase_prefix_len);
	cj->coinbase_tx_input_nSequence = req.coinbase_tx_input_nSequence;
	if (req.coinbase_tx_outputs_len) {
		cj->coinbase_tx_outputs = ckalloc(req.coinbase_tx_outputs_len);
		memcpy(cj->coinbase_tx_outputs, req.coinbase_tx_outputs,
		       req.coinbase_tx_outputs_len);
		cj->coinbase_tx_outputs_len = req.coinbase_tx_outputs_len;
	}
	cj->coinbase_tx_locktime = req.coinbase_tx_locktime;
	cj->merkle_count = req.merkle_count;
	for (i = 0; i < req.merkle_count; i++)
		memcpy(cj->merkle_path[i], req.merkle_path[i], 32);
	cj->token_len = req.mining_job_token_len;
	memcpy(cj->token, req.mining_job_token, req.mining_job_token_len);
	/* Members of a group all have the same full extranonce size */
	if (!custom_merkle_root(cj, zeros, ch->enonce1_len, zeros, ch->extranonce_size,
				merkle_root)) {
		snprintf(ecode, sizeof(ecode), "invalid-custom-job");
		goto err;
	}
	cj->work_id = header_work_id(merkle_root, cj->version);

	for (n = 0; n < nmembers; n++)
		mutex_lock(&members[n]->publish_lock);
	mutex_lock(&sv2_lock);
	if (!client_live_locked(c)) {
		mutex_unlock(&sv2_lock);
		for (n = nmembers; n > 0; n--)
			mutex_unlock(&members[n - 1]->publish_lock);
		snprintf(ecode, sizeof(ecode), "invalid-channel-id");
		goto err;
	}
	/* One identifier applies to every extended member of a group. Advance
	 * beyond each member's allocator and avoid retained IDs on wraparound. */
	for (n = 0; n < nmembers; n++) {
		if (members[n]->job_seq > job_id)
			job_id = members[n]->job_seq;
	}
	while (42) {
		bool used = false;

		if (!++job_id)
			job_id++;
		for (n = 0; n < nmembers && !used; n++) {
			for (i = 0; i < SV2_JOB_RING; i++) {
				if (members[n]->jobs[i].used && members[n]->jobs[i].job_id == job_id) {
					used = true;
					break;
				}
			}
		}
		if (!used)
			break;
	}
	cj->job_id = job_id;
	cj->refs = nmembers;
	for (n = 0; n < nmembers; n++) {
		ch = members[n];
		ch->job_seq = job_id;
		ch->work_src = SV2_WORK_CUSTOM;
		channel_note_job_locked(ch, job_id, wb_id, true, cj, cj->version,
					ckpool.version_mask != 0, &dead);
	}
	cj = NULL; /* the group slots own the shared material and its token pin */
	mutex_unlock(&sv2_lock);
	free_dead_custom_jobs(dead);

	memset(&ok, 0, sizeof(ok));
	ok.channel_id = err_ch;
	ok.request_id = err_req;
	ok.job_id = job_id;
	sv2_set_custom_mining_job_free(&req);
	if (sv2_encode_set_custom_mining_job_success(pbuf, sizeof(pbuf), &plen, &ok))
		queue_frame(c->client_id, SV2_MSG_SET_CUSTOM_MINING_JOB_SUCCESS, true,
			    pbuf, plen);
	for (n = nmembers; n > 0; n--)
		mutex_unlock(&members[n - 1]->publish_lock);
	for (n = 0; n < nmembers; n++)
		channel_put(members[n]);
	LOGNOTICE("SV2 SetCustomMiningJob ok client %"PRId64" ch=%u job=%u",
		  c->client_id, ok.channel_id, job_id);
	*replylen = 0;
	return NULL;

err:
	free_custom_job(cj);
	for (n = 0; n < nmembers; n++)
		channel_put(members[n]);
	sv2_set_custom_mining_job_free(&req);
	memset(&err, 0, sizeof(err));
	err.channel_id = err_ch;
	err.request_id = err_req;
	snprintf(err.error_code, sizeof(err.error_code), "%s",
		 ecode[0] ? ecode : "invalid-custom-job");
	if (!sv2_encode_set_custom_mining_job_error(pbuf, sizeof(pbuf), &plen, &err))
		return NULL;
	LOGINFO("SV2 SetCustomMiningJob error client %"PRId64" %s",
		c->client_id, err.error_code);
	return reply_frame(SV2_MSG_SET_CUSTOM_MINING_JOB_ERROR, true, pbuf, plen, replylen);
}

/* Validate custom-job share PoW; fills hash and sdiff.
 * enonce1 is snapshotted under sv2_lock with the job (not live ch fields). */
static bool validate_custom_share(const struct sv2_custom_job *cj,
				  const uint8_t *enonce1, uint8_t en1len,
				  const uint8_t *extranonce, uint16_t enlen,
				  uint32_t ntime, uint32_t nonce, uint32_t version,
				  uchar hash[32], double *sdiff_out,
				  char *err, size_t errsz)
{
	uint8_t merkle_root[32], header[80], hash1[32];
	uint32_t le;

	/* Same ntime window as the pool-template path (wb->ntime32 + 7000):
	 * bound rolling above min_ntime so a runaway ntime cannot be credited. */
	if (ntime < cj->min_ntime || (uint64_t)ntime > (uint64_t)cj->min_ntime + 7000 ||
	    (uint64_t)ntime > (uint64_t)time(NULL) + 7200) {
		snprintf(err, errsz, "invalid-ntime");
		return false;
	}
	if (!custom_merkle_root(cj, enonce1, en1len, extranonce, enlen, merkle_root)) {
		snprintf(err, errsz, "invalid-coinbase");
		return false;
	}

	/*
	 * Hash the Bitcoin *wire* header (not midstate + flip_80).
	 * SetCustomMiningJob.prev_hash is SV2 U256 / header-internal (wire) order
	 * — same as tip_for_jd. Putting it into a midstate slot and flip_80'ing
	 * produced a wrong PoW hash → sdiff ~0 → difficulty-too-low while JDC
	 * (wire hash) accepted the same share.
	 */
	memset(header, 0, 80);
	le = htole32(version);
	memcpy(header, &le, 4);
	memcpy(header + 4, cj->prev_hash, 32);
	memcpy(header + 36, merkle_root, 32);
	le = htole32(ntime);
	memcpy(header + 68, &le, 4);
	le = htole32(cj->nbits);
	memcpy(header + 72, &le, 4);
	le = htole32(nonce);
	memcpy(header + 76, &le, 4);

	sha256(header, 80, hash1);
	sha256(hash1, 32, hash);
	*sdiff_out = diff_from_target(hash);
	return true;
}

static uint8_t *handle_submit_extended(struct sv2_client *c, const uint8_t *payload,
				       uint32_t len, size_t *replylen)
{
	struct sv2_submit_shares_extended sub;
	struct sv2_channel *ch;
	struct sv2_share_job *job;
	struct sv2_custom_job *cj = NULL;
	int64_t instance_id = 0, workbase_id = 0;
	double ch_diff = 0;
	uint16_t en_sz = 0;
	bool ok_job = false, is_custom = false;
	uint32_t job_version = 0;
	bool version_rolling = false, reserved = false;
	size_t charge = sizeof(struct sv2_share_job);
	uint8_t en1_snap[16];
	uint8_t en1_len = 0;

	*replylen = 0;
	if (!sv2_decode_submit_shares_extended(payload, len, &sub))
		return NULL;

	ch = channel_find_ref(c->client_id, sub.base.channel_id);
	if (!ch || ch->standard) {
		channel_put(ch);
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "invalid-channel-id", replylen);
	}

	/* Read under sv2_lock, as sv2_strat_clear_instance() can zero it */
	ensure_lock();
	mutex_lock(&sv2_lock);
	instance_id = ch->instance_id;
	if (instance_id) {
		struct sv2_custom_job *cj_slot = NULL;

		ok_job = channel_lookup_job_locked(ch, sub.base.job_id, &workbase_id,
						   &is_custom, &cj_slot,
						   &job_version, &version_rolling, &ch_diff);
		en_sz = ch->extranonce_size;
		en1_len = ch->enonce1_len;
		if (en1_len > sizeof(en1_snap))
			en1_len = sizeof(en1_snap);
		if (en1_len)
			memcpy(en1_snap, ch->enonce1, en1_len);
		if (ok_job && sub.extranonce_len == en_sz &&
		    sv2_submit_version_ok(sub.base.version, job_version, version_rolling)) {
			/* Still charged for the whole job, which the share can
			 * keep alive after it leaves the ring */
			if (is_custom && cj_slot)
				charge += sizeof(*cj_slot) + cj_slot->coinbase_tx_outputs_len;
			reserved = reserve_share_locked(c, charge);
		}
		/* Share the immutable job rather than copying it. Its token
		 * stays pinned until the last reference to it goes. */
		if (reserved && is_custom && cj_slot) {
			__atomic_add_fetch(&cj_slot->refs, 1, __ATOMIC_RELAXED);
			cj = cj_slot;
		}
	}
	mutex_unlock(&sv2_lock);
	channel_put(ch);

	/* Nothing was reserved or copied without an instance */
	if (!instance_id)
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "invalid-channel-id", replylen);
	if (!ok_job) {
		free_custom_job(cj);
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "invalid-job-id", replylen);
	}
	if (sub.extranonce_len != en_sz) {
		free_custom_job(cj);
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "invalid-extranonce-size", replylen);
	}
	if (!sv2_submit_version_ok(sub.base.version, job_version, version_rolling)) {
		free_custom_job(cj);
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "invalid-share", replylen);
	}
	if (!reserved)
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "too-many-submissions", replylen);
	if (is_custom && (!cj || !cj->token_pinned)) {
		free_custom_job(cj);
		release_share(c, charge);
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "invalid-job-id", replylen);
	}

	job = ckzalloc(sizeof(*job));
	job->owner = c;
	job->charged_bytes = charge;
	job->connector_id = c->client_id;
	job->instance_id = instance_id;
	job->workbase_id = workbase_id;
	job->channel_id = sub.base.channel_id;
	job->sequence_number = sub.base.sequence_number;
	job->ntime = sub.base.ntime;
	job->nonce = sub.base.nonce;
	job->version = sub.base.version;
	job->ch_diff = ch_diff;
	job->is_custom = is_custom;
	job->is_standard = false;
	job->extranonce_len = sub.extranonce_len;
	if (sub.extranonce_len)
		memcpy(job->extranonce, sub.extranonce, sub.extranonce_len);
	job->en1_len = en1_len;
	if (en1_len)
		memcpy(job->en1, en1_snap, en1_len);
	job->custom = cj;
	cj = NULL;
	if (!enqueue_share_job(job))
		return submit_error_reply(sub.base.channel_id, sub.base.sequence_number,
					  "internal-error", replylen);
	return NULL; /* reply sent async from sshareq */
}

/* Called from connector when client is first accepted — store address/server */
bool sv2_strat_note_client(int64_t client_id, const char *address, int server)
{
	struct sv2_client *c = client_get(client_id, true);

	if (!c)
		return false;
	/* Set once, as opens being handled elsewhere may be using them */
	mutex_lock(&sv2_lock);
	if (address && !c->address[0]) {
		snprintf(c->address, sizeof(c->address), "%s", address);
		c->server = server;
	}
	mutex_unlock(&sv2_lock);
	client_put(c);
	return true;
}

double sv2_strat_set_instance_diff(int64_t instance_id, double diff)
{
	struct sv2_channel *ch;

	if (instance_id < 1 || !isfinite(diff) || diff < 1.0)
		return diff;
	diff = clamp_channel_diff(diff);

	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND(inst_hh, sv2_instances, &instance_id, sizeof(instance_id), ch);
	if (ch) {
		ch->diff = diff;
		ch->refs++;
	}
	mutex_unlock(&sv2_lock);
	if (!ch)
		return diff;

	push_set_target(ch);
	/* push_set_target may raise diff to honour max_target */
	mutex_lock(&sv2_lock);
	if (ch->diff > diff)
		diff = ch->diff;
	mutex_unlock(&sv2_lock);
	LOGINFO("SV2 SetTarget instance %"PRId64" diff %.1f ch %u client %"PRId64,
		instance_id, diff, ch->channel_id, ch->client_id);
	channel_put(ch);
	return diff;
}

void sv2_strat_clear_instance(int64_t instance_id)
{
	struct sv2_custom_job *dead = NULL;
	struct sv2_channel *ch;

	if (instance_id < 1)
		return;
	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND(inst_hh, sv2_instances, &instance_id, sizeof(instance_id), ch);
	if (ch) {
		LOGINFO("SV2 clear instance %"PRId64" from ch %u client %"PRId64,
			instance_id, ch->channel_id, ch->client_id);
		HASH_DELETE(inst_hh, sv2_instances, ch);
		ch->instance_id = 0;
		channel_clear_custom_locked(ch, &dead);
	}
	mutex_unlock(&sv2_lock);
	free_dead_custom_jobs(dead);
}

/*
 * CloseChannel for one channel, or for every member when channel_id names one
 * of our groups (spec 5.3.9). Same two-phase free as sv2_strat_drop_client.
 */
static void close_channels(int64_t client_id, uint32_t channel_id)
{
	bool group = channel_id == SV2_STANDARD_GROUP_ID ||
		     channel_id == SV2_EXTENDED_GROUP_ID;
	struct sv2_channel *ch, *tmp, *dead, **to_free = NULL;
	int nfree = 0, niids = 0, nclosed = 0, i;
	int64_t *iids = NULL;
	struct sv2_client *c;
	bool none_left;

	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND_I64(sv2_clients, &client_id, c);
	if (!c) {
		mutex_unlock(&sv2_lock);
		return;
	}
	/* Bounded by SV2_MAX_CHANNELS_CLIENT */
	DL_FOREACH_SAFE2(c->open_channels, ch, tmp, client_next) {
		if (group ? ch->standard != (channel_id == SV2_STANDARD_GROUP_ID) :
		    ch->channel_id != channel_id)
			continue;
		if (ch->instance_id) {
			iids = ckrealloc(iids, (niids + 1) * sizeof(*iids));
			iids[niids++] = ch->instance_id;
		}
		channel_unhash_locked(ch);
		nclosed++;
		dead = channel_unref_locked(ch);
		if (dead) {
			to_free = ckrealloc(to_free, (nfree + 1) * sizeof(*to_free));
			to_free[nfree++] = dead;
		}
	}
	none_left = nclosed && !c->open_channels;
	mutex_unlock(&sv2_lock);
	/* Otherwise a connection left without channels is never reaped */
	if (none_left)
		connector_sv2_no_channels(client_id);
	for (i = 0; i < nfree; i++)
		channel_finish_free(to_free[i]);
	dealloc(to_free);
	for (i = 0; i < niids; i++)
		stratifier_sv2_close_session(iids[i]);
	dealloc(iids);
}

/* Whether this connection has any channels open. A connection whose last
 * channel closes as it opens another can be told it has none left after the
 * new one opened, so this settles it before such a connection is reaped. */
bool sv2_strat_has_channel(int64_t client_id)
{
	struct sv2_client *c;
	bool ret = false;

	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND_I64(sv2_clients, &client_id, c);
	if (c)
		ret = c->open_channels != NULL;
	mutex_unlock(&sv2_lock);
	return ret;
}

/* Tell the client the channel of this session is closing, as it has gone
 * without shares for longer than dropidle allows, and close it (spec 5.3.9) */
void sv2_strat_close_idle(int64_t instance_id)
{
	struct sv2_close_channel cc;
	struct sv2_channel *ch;
	int64_t client_id = 0;
	uint8_t pbuf[64];
	size_t plen = 0;

	if (instance_id < 1)
		return;
	ensure_lock();
	mutex_lock(&sv2_lock);
	HASH_FIND(inst_hh, sv2_instances, &instance_id, sizeof(instance_id), ch);
	if (ch) {
		client_id = ch->client_id;
		memset(&cc, 0, sizeof(cc));
		cc.channel_id = ch->channel_id;
	}
	mutex_unlock(&sv2_lock);
	if (!client_id)
		return;
	LOGNOTICE("SV2 closing idle channel %u client %"PRId64" instance %"PRId64,
		  cc.channel_id, client_id, instance_id);
	snprintf(cc.reason_code, sizeof(cc.reason_code), "idle");
	if (sv2_encode_close_channel(pbuf, sizeof(pbuf), &plen, &cc))
		queue_frame(client_id, SV2_MSG_CLOSE_CHANNEL, true, pbuf, plen);
	close_channels(client_id, cc.channel_id);
}

static uint8_t *handle_open(struct sv2_client *c, uint8_t msg_type,
			    const uint8_t *payload, uint32_t len, size_t *replylen)
{
	if (msg_type == SV2_MSG_OPEN_STANDARD_MINING_CHANNEL)
		return handle_open_standard(c, payload, len, replylen);
	return handle_open_extended(c, payload, len, replylen);
}

/* A channel open that has to wait for bitcoind to validate its address */
struct sv2_deferred_open {
	struct sv2_client *c; /* Holds a ref */
	struct sv2_source *source; /* Charged for this */
	uint8_t msg_type;
	uint32_t len;
	uint8_t payload[];
};

static ckmsgq_t *sv2_openq;
static pthread_once_t sv2_openq_once = PTHREAD_ONCE_INIT;

static void deferred_open_process(struct sv2_deferred_open *d)
{
	struct sv2_client *c = d->c;
	uint8_t *reply = NULL;
	size_t replylen = 0;
	bool live;

	mutex_lock(&sv2_lock);
	live = client_live_locked(c);
	mutex_unlock(&sv2_lock);
	/* The client may have left while this was queued. If it leaves from
	 * here on, the open handler checks again before adding the channel. */
	if (live)
		reply = handle_open(c, d->msg_type, d->payload, d->len, &replylen);
	if (reply && replylen)
		connector_sv2_send_plain(c->client_id, reply, replylen);
	else
		dealloc(reply);

	mutex_lock(&sv2_lock);
	sv2_deferred_opens--;
	d->source->deferred--;
	source_put_locked(d->source);
	client_unref_locked(c);
	mutex_unlock(&sv2_lock);
	dealloc(d);
}

/* One thread, as bitcoind validates one address at a time for us anyway */
static void sv2_openq_init(void)
{
	sv2_openq = create_ckmsgq("sv2open", (const void *)deferred_open_process);
}

/*
 * Opening a channel for an account we don't know yet means asking bitcoind to
 * validate its address, which can block for up to RPC_TIMEOUT. The threads
 * frames are handled on also read from every other client, SV1 included, so
 * open those on a thread of their own. Accounts we do know are opened straight
 * away and so never wait behind ones we don't. This can let an open overtake an
 * earlier one, which is why they carry a request_id. Returns false if the open
 * doesn't need to wait, otherwise any reply to send now is in *reply.
 */
static bool defer_open(struct sv2_client *c, uint8_t msg_type, const uint8_t *payload,
		       uint32_t len, uint8_t **reply, size_t *replylen)
{
	struct sv2_open_standard_channel std;
	struct sv2_open_extended_channel ext;
	struct sv2_open_channel_error err;
	struct sv2_deferred_open *d;
	struct sv2_source *source;
	const char *identity;
	uint8_t pbuf[128];
	size_t plen = 0;
	uint32_t request_id;
	bool full;

	/* Anything that will be refused regardless doesn't need to wait */
	if (!c->setup_ok)
		return false;
	if (msg_type == SV2_MSG_OPEN_STANDARD_MINING_CHANNEL) {
		if (!sv2_decode_open_standard_channel(payload, len, &std))
			return false;
		identity = std.user_identity;
		request_id = std.request_id;
	} else {
		if ((c->flags & SV2_FLAG_REQUIRES_STANDARD_JOBS) ||
		    !sv2_decode_open_extended_channel(payload, len, &ext))
			return false;
		identity = ext.user_identity;
		request_id = ext.request_id;
	}
	if (sv2_identity_error(identity) || stratifier_sv2_identity_resolved(identity))
		return false;

	/* It has been decoded so anything past the largest message is junk */
	if (len > SV2_MAX_OPEN_PAYLOAD)
		len = SV2_MAX_OPEN_PAYLOAD;
	pthread_once(&sv2_openq_once, sv2_openq_init);

	mutex_lock(&sv2_lock);
	source = source_get_locked(c);
	full = source->deferred >= SV2_MAX_DEFERRED_SOURCE ||
	       sv2_deferred_opens >= SV2_MAX_DEFERRED_GLOBAL;
	if (!full) {
		source->deferred++;
		sv2_deferred_opens++;
		c->refs++;
	}
	source_put_locked(source);
	mutex_unlock(&sv2_lock);

	if (unlikely(full)) {
		LOGINFO("SV2 client %"PRId64" %s refused a channel, too many waiting on address checks",
			c->client_id, c->address);
		memset(&err, 0, sizeof(err));
		err.request_id = request_id;
		snprintf(err.error_code, sizeof(err.error_code), "channel-limit-reached");
		if (sv2_encode_open_channel_error(pbuf, sizeof(pbuf), &plen, &err))
			*reply = reply_frame(SV2_MSG_OPEN_MINING_CHANNEL_ERROR, false,
					     pbuf, plen, replylen);
		return true;
	}

	d = ckalloc(sizeof(*d) + len);
	d->c = c;
	d->source = source;
	d->msg_type = msg_type;
	d->len = len;
	memcpy(d->payload, payload, len);
	ckmsgq_add(sv2_openq, d);
	return true;
}

uint8_t *sv2_strat_handle_frame(int64_t client_id, const uint8_t *frame,
				size_t framelen, size_t *replylen)
{
	struct sv2_frame fr;
	struct sv2_client *c;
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
		LOGDEBUG("SV2 client %"PRId64" ignoring extension 0x%04x msg 0x%02x",
			 client_id, fr.extension_type, fr.msg_type);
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
	case SV2_MSG_OPEN_STANDARD_MINING_CHANNEL:
	case SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL:
		if (!defer_open(c, fr.msg_type, payload, plen, &ret, replylen))
			ret = handle_open(c, fr.msg_type, payload, plen, replylen);
		break;
	case SV2_MSG_SUBMIT_SHARES_STANDARD:
		ret = handle_submit_standard(c, payload, plen, replylen);
		break;
	case SV2_MSG_SUBMIT_SHARES_EXTENDED:
		ret = handle_submit_extended(c, payload, plen, replylen);
		break;
	case SV2_MSG_SET_CUSTOM_MINING_JOB:
		ret = handle_set_custom_mining_job(c, payload, plen, replylen);
		break;
	case SV2_MSG_UPDATE_CHANNEL: {
		/* Downstream (tProxy) requests new target from hashrate / max_target */
		uint32_t ch_id = 0;
		float nom_hr = 0;
		uint8_t max_t[32];
		const uint8_t *p = payload, *end = payload + plen;
		struct sv2_channel *ch;
		struct sv2_update_channel_error uerr;
		int64_t instance_id = 0;
		double new_diff;
		uint8_t ebuf[64];
		size_t elen = 0;

		if (!sv2_read_u32(&p, end, &ch_id) ||
		    !sv2_read_f32(&p, end, &nom_hr) ||
		    !sv2_read_u256(&p, end, max_t)) {
			/* Malformed: cannot recover channel_id reliably */
			ret = NULL;
			break;
		}
		/* Spec: no response when accepted; Error only when invalid. */
		if (!wire_f32_hashrate_valid(nom_hr)) {
			memset(&uerr, 0, sizeof(uerr));
			uerr.channel_id = ch_id;
			snprintf(uerr.error_code, sizeof(uerr.error_code),
				 "invalid-nominal-hashrate");
			if (sv2_encode_update_channel_error(ebuf, sizeof(ebuf), &elen, &uerr))
				ret = reply_frame(SV2_MSG_UPDATE_CHANNEL_ERROR, true,
						  ebuf, elen, replylen);
			else
				ret = NULL;
			break;
		}
		ch = channel_find_ref(client_id, ch_id);
		/* Read under sv2_lock, as sv2_strat_clear_instance() can zero it */
		if (ch) {
			ensure_lock();
			mutex_lock(&sv2_lock);
			instance_id = ch->instance_id;
			mutex_unlock(&sv2_lock);
		}
		if (!ch || !instance_id) {
			channel_put(ch);
			memset(&uerr, 0, sizeof(uerr));
			uerr.channel_id = ch_id;
			snprintf(uerr.error_code, sizeof(uerr.error_code),
				 "invalid-channel-id");
			if (sv2_encode_update_channel_error(ebuf, sizeof(ebuf), &elen, &uerr))
				ret = reply_frame(SV2_MSG_UPDATE_CHANNEL_ERROR, true,
						  ebuf, elen, replylen);
			else
				ret = NULL;
			break;
		}
		{
			uint8_t cur_target[32];
			double old_diff;
			bool apply;

			/*
			 * Refresh stored max_target from this request
			 * before SetTarget — tProxy compares our reply
			 * against UpdateChannel.maximum_target, not the
			 * open-time max. Also absorb float overshoot in
			 * target_from_diff via push_set_target clamp.
			 *
			 * Vardiff owns steady-state difficulty from
			 * observed shares. Re-deriving diff from
			 * nominal_hash_rate here on every UpdateChannel
			 * fights vardiff (different shares/min policies)
			 * and oscillates ~2.4x every few minutes through
			 * SRI JDC, flushing downstream work each swing.
			 * Only apply the hashrate-derived diff on gross
			 * (>4x) mismatch, e.g. a proxy losing or gaining
			 * most of its devices.
			 */
			choose_channel_diff(nom_hr, max_t, ch->min_diff, &new_diff);
			ensure_lock();
			mutex_lock(&sv2_lock);
			memcpy(ch->max_target, max_t, 32);
			ch->has_max_target = true;
			old_diff = ch->diff;
			apply = new_diff > old_diff * 4.0 ||
				new_diff < old_diff / 4.0;
			if (apply)
				ch->diff = new_diff;
			mutex_unlock(&sv2_lock);
			if (apply) {
				double applied;

				/* push_set_target may clamp ch->diff to max_target */
				push_set_target(ch);
				mutex_lock(&sv2_lock);
				applied = ch->diff;
				mutex_unlock(&sv2_lock);
				stratifier_sv2_set_diff(instance_id, applied);
				LOGNOTICE("SV2 UpdateChannel ch=%u client %"PRId64
					  " hr=%.0f diff=%.1f (was %.1f)",
					  ch_id, client_id, (double)nom_hr,
					  applied, old_diff);
			} else {
				double applied;

				/* Still honour a stricter maximum_target */
				mutex_lock(&sv2_lock);
				applied = ch->diff;
				mutex_unlock(&sv2_lock);
				target_from_diff(cur_target, applied);
				if (target_cmp_le(cur_target, max_t) > 0) {
					push_set_target(ch);
					mutex_lock(&sv2_lock);
					applied = ch->diff;
					mutex_unlock(&sv2_lock);
					stratifier_sv2_set_diff(instance_id, applied);
				}
				LOGDEBUG("SV2 UpdateChannel ch=%u client %"PRId64
					 " hr=%.0f keeping vardiff %.1f (hint %.1f)",
					 ch_id, client_id, (double)nom_hr,
					 old_diff, new_diff);
			}
		}
		channel_put(ch);
		ret = NULL;
		break;
	}
	case SV2_MSG_CLOSE_CHANNEL: {
		struct sv2_close_channel cl;

		if (sv2_decode_close_channel(payload, plen, &cl))
			close_channels(client_id, cl.channel_id);
		ret = NULL;
		break;
	}
	default:
		LOGDEBUG("SV2 client %"PRId64" msg 0x%02x", client_id, fr.msg_type);
		break;
	}
	client_put(c);
	return ret;
}

void sv2_strat_on_work_update(bool clean)
{
	struct sv2_channel *ch, *tmp;
	struct sv2_channel **list = NULL;
	struct sv2_custom_job *dead = NULL;
	struct sv2_work_snap base;
	void *wbref = NULL;
	bool have_base = false;
	int64_t *iids = NULL;
	struct sv2_client *cl;
	int n = 0, i;
	uint8_t tip_prev[32];
	uint32_t tip_ver, tip_ntime, tip_nbits;
	static uint8_t last_tip_prev[32];
	static bool have_last_tip;
	bool tip_changed = true;

	(void)clean;

	/*
	 * Only treat a real prevhash change as a tip switch. The stratifier also
	 * calls this on every GBT refresh (~30s) with the same tip — wiping custom
	 * jobs then causes invalid-job-id on in-flight JD shares.
	 */
	if (stratifier_sv2_tip_for_jd(&tip_ver, &tip_ntime, &tip_nbits, tip_prev)) {
		if (have_last_tip && !memcmp(last_tip_prev, tip_prev, 32))
			tip_changed = false;
		memcpy(last_tip_prev, tip_prev, 32);
		have_last_tip = true;
	}

	if (tip_changed)
		sv2_jd_on_tip_change();

	ensure_lock();
	mutex_lock(&sv2_lock);
	if (HASH_COUNT(sv2_channels)) {
		list = ckalloc(HASH_COUNT(sv2_channels) * sizeof(*list));
		iids = ckalloc(HASH_COUNT(sv2_channels) * sizeof(*iids));
	}
	HASH_ITER(hh, sv2_channels, ch, tmp) {
		bool work_selection = false;

		HASH_FIND_I64(sv2_clients, &ch->client_id, cl);
		if (cl && (cl->flags & SV2_FLAG_REQUIRES_WORK_SELECTION))
			work_selection = true;

		if (tip_changed)
			channel_clear_custom_locked(ch, &dead);

		/*
		 * Work-selection / JD clients own templates via SetCustomMiningJob,
		 * so skip the ~30s same-tip GBT refresh (that repeated SNPH/flush was
		 * the original bug). But on a REAL tip change send a future
		 * NewExtendedMiningJob + SetNewPrevHash so the JDC learns the pool's
		 * new tip immediately (spec requires SNPH reference a known future
		 * job, so we cannot send SNPH alone) and can adopt the pool job as
		 * fallback if its own template provider lags. The stale custom job is
		 * already cleared above; SNPH invalidating it is correct on a new tip.
		 * One job+SNPH per tip (~per block) — negligible job-ring churn, and
		 * work-selection channels already receive the same pair at open.
		 */
		if (work_selection && !tip_changed)
			continue;
		/* Its session was cleared, so there's no work to send */
		if (!ch->instance_id)
			continue;

		ch->refs++;
		iids[n] = ch->instance_id;
		list[n++] = ch;
	}
	mutex_unlock(&sv2_lock);
	free_dead_custom_jobs(dead);

	/*
	 * Future job + SetNewPrevHash only on a real tip change. SNPH
	 * invalidates every other job on the channel (spec 5.3.17), so
	 * translators must flush downstream miners (SV1 clean_jobs=true),
	 * discarding all in-flight work. Sending it on every ~30s GBT
	 * refresh cost ~30% of real hashrate through SRI tProxy. Same-tip
	 * refreshes send an immediate job (min_ntime set) which continues
	 * against the last SetNewPrevHash context without a flush.
	 */
	/* What every channel's work has in common is taken once for all */
	if (n && stratifier_sv2_get_base(&base, &wbref))
		have_base = true;
	for (i = 0; i < n; i++) {
		push_pool_job(list[i], iids[i], tip_changed, have_base ? &base : NULL, wbref);
		channel_put(list[i]);
	}
	if (have_base)
		stratifier_sv2_put_base(wbref);
	dealloc(list);
	dealloc(iids);
}

/* Connected client/channel gauges for pool.status (one JSON object line). */
char *sv2_strat_stats_json(void)
{
	int clients, channels, jd_clients;
	char *s;

	if (!ckpool.sv2urls && !ckpool.sv2jdurls)
		return NULL;
	ensure_lock();
	mutex_lock(&sv2_lock);
	clients = (int)HASH_COUNT(sv2_clients);
	channels = (int)HASH_COUNT(sv2_channels);
	mutex_unlock(&sv2_lock);
	jd_clients = sv2_jd_client_count();
	ASPRINTF(&s, "{\"clients\":%d,\"channels\":%d,\"jdclients\":%d}",
		 clients, channels, jd_clients);
	return s;
}

#endif /* HAVE_SV2 */
