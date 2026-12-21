/*
 * Copyright 2026 Con Kolivas
 *
 * Exercise JDS snapshot ownership and retention without a node or sockets.
 */
#include "config.h"
#include <assert.h>
#include <stdio.h>

#include "../src/sv2_jd.c"

ckpool_t ckpool;

void logmsg(int __maybe_unused loglevel, const char __maybe_unused *fmt, ...)
{
}

/* Declares queued for checkBlock are kept here to look at */
static ckmsgq_t validate_q;
static void *queued_validation;

ckmsgq_t *create_ckmsgqs(const char __maybe_unused *name, const void __maybe_unused *func,
			 const int __maybe_unused count)
{
	return &validate_q;
}

bool _ckmsgq_add(ckmsgq_t *ckmsgq, void *data, bool __maybe_unused head,
		 const char __maybe_unused *file, const char __maybe_unused *func,
		 const int __maybe_unused line)
{
	assert(ckmsgq == &validate_q && !queued_validation);
	queued_validation = data;
	return true;
}

int mining_ipc_service_ready(mining_ipc_service __maybe_unused *svc)
{
	abort();
}

int mining_ipc_check_block(mining_ipc_service __maybe_unused *svc,
			   const unsigned char __maybe_unused *block,
			   size_t __maybe_unused block_len,
			   const mining_block_check_options __maybe_unused *options,
			   int __maybe_unused *valid, char __maybe_unused *reason,
			   size_t __maybe_unused reason_sz, char __maybe_unused *debug,
			   size_t __maybe_unused debug_sz)
{
	abort();
}

void connector_sv2_send_plain(int64_t __maybe_unused client_id, uint8_t *plain,
			      size_t __maybe_unused plainlen)
{
	free(plain);
}

void connector_sv2_no_channels(int64_t __maybe_unused client_id)
{
}

/* Addresses asked about */
static int lookups;

bool stratifier_user_address(const char __maybe_unused *username, bool __maybe_unused *script,
			     bool __maybe_unused *segwit)
{
	return false;
}

bool generator_checkaddr(const char __maybe_unused *addr, bool *script, bool *segwit)
{
	lookups++;
	*script = false;
	*segwit = true;
	return true;
}

bool generator_alive(void)
{
	return true;
}

int stratifier_sv2_tip_height(void)
{
	return 0;
}

/* No tip known */
bool stratifier_sv2_tip_for_jd(uint32_t __maybe_unused *version_out,
			       uint32_t __maybe_unused *ntime_out,
			       uint32_t __maybe_unused *nbits_out,
			       uint8_t __maybe_unused prevhash_header[32])
{
	return false;
}

/* Tokens are only allocated to a connected client. Called with or without
 * jd_lock, as the test has no other threads. */
static void connect_client(int64_t client_id)
{
	struct sv2_jd_client *c;

	HASH_FIND_I64(jd_clients, &client_id, c);
	if (c)
		return;
	c = ckzalloc(sizeof(*c));
	c->client_id = client_id;
	c->refs = 1;
	HASH_ADD_I64(jd_clients, client_id, c);
}

static struct sv2_jd_token *allocate_token(int64_t client)
{
	struct sv2_jd_token *tok = ckzalloc(sizeof(*tok));

	connect_client(client);

	token_fill_unique_locked(tok);
	tok->client_id = client;
	tok->created = time(NULL);
	tok->has_payout = true;
	tok->payout_script_len = 1;
	tok->payout_script = ckalloc(1);
	tok->payout_script[0] = 0x51;
	token_hash_locked(tok);
	return tok;
}

/* A complete synthetic transaction snapshot; consensus checking happens
 * before token_accept_declare_locked and is outside this ownership test. */
static struct sv2_jd_pending pending_for(struct sv2_jd_token *tok, uint32_t version)
{
	struct sv2_jd_pending p = {0};

	p.client_id = tok->client_id;
	p.token_len = tok->token_len;
	memcpy(p.token, tok->token, tok->token_len);
	p.version = version;
	p.coinbase_tx_prefix_len = p.coinbase_tx_suffix_len = 1;
	p.coinbase_tx_prefix = ckzalloc(1);
	p.coinbase_tx_suffix = ckzalloc(1);
	p.wtxid_count = 1;
	p.wtxid_list = ckzalloc(32);
	pending_alloc_tx_slots(&p);
	p.tx_bytes = p.tx_lens[0] = 2 * 1024 * 1024;
	p.tx_raws[0] = ckzalloc(p.tx_lens[0]);
	return p;
}

/* As the declare paths do: the commitment is built without jd_lock held */
static int accept_declare(struct sv2_jd_pending *p, uint8_t enonce_len)
{
	int rc;

	ensure_lock();
	mutex_lock(&jd_lock);
	rc = token_accept_declare_relock(p, enonce_len);
	mutex_unlock(&jd_lock);
	return rc;
}

static struct sv2_jd_token *declare(struct sv2_jd_token *tok, uint32_t version)
{
	struct sv2_jd_pending p = pending_for(tok, version);

	assert(accept_declare(&p, 8) == 0);
	tok = find_token_locked(p.token, p.token_len);
	assert(tok && tok->latest_snapshot);
	free_jd_pending_fields(&p);
	return tok;
}

/* Every token is on its own client's list exactly once, and no list is empty */
static void check_token_lists(void)
{
	struct jd_client_tokens *ct, *ctmp;
	struct sv2_jd_token *t, *tmp;
	int listed = 0;

	HASH_ITER(hh, jd_client_tokens, ct, ctmp) {
		assert(ct->head);
		DL_FOREACH2(ct->head, t, client_next) {
			struct sv2_jd_token *found;

			assert(t->client_id == ct->client_id);
			HASH_FIND(hh, jd_tokens, t->token, SV2_JD_TOKEN_BYTES, found);
			assert(found == t);
			listed++;
		}
	}
	HASH_ITER(hh, jd_tokens, t, tmp)
		assert(client_tokens_locked(t->client_id));
	assert(listed == (int)HASH_COUNT(jd_tokens) && listed == jd_token_count);
}

static void check_accounting(int64_t client, int expected)
{
	struct sv2_jd_token *t, *tmp;
	uint64_t bytes = 0;
	int count = 0, latest = 0;

	HASH_ITER(hh, jd_tokens, t, tmp) {
		bytes += t->snapshot_bytes;
		if (t->client_id != client)
			continue;
		if (t->snapshot_order)
			count++;
		if (t->latest_snapshot)
			latest++;
	}
	assert(bytes == jd_token_snapshot_bytes);
	assert(count == expected && latest == (expected != 0));
	check_token_lists();
}

static void check_custom_binding(void)
{
	struct sv2_jd_token *tok = allocate_token(99);
	struct sv2_jd_pending p = {0};
	struct sv2_set_custom_mining_job req = {0};
	struct sv2_cb_spec cb = {0};
	uint8_t outputs[11] = {1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x51};

	p.client_id = 99;
	p.token_len = tok->token_len;
	memcpy(p.token, tok->token, tok->token_len);
	p.version = req.version = 0x20000000;
	req.coinbase_prefix_len = ser_number(req.coinbase_prefix, 700000);
	req.coinbase_tx_version = cb.version = 2;
	req.coinbase_tx_input_nSequence = cb.nsequence = UINT32_MAX;
	req.coinbase_tx_outputs = outputs;
	req.coinbase_tx_outputs_len = sizeof(outputs);
	cb.ssig_prefix = req.coinbase_prefix;
	cb.ssig_prefix_len = req.coinbase_prefix_len;
	cb.hole_len = 8;
	cb.outputs = outputs;
	cb.outputs_len = sizeof(outputs);
	assert(sv2_cb_declare_parts(&cb, &p.coinbase_tx_prefix, &p.coinbase_tx_prefix_len,
		&p.coinbase_tx_suffix, &p.coinbase_tx_suffix_len));
	assert(accept_declare(&p, 8) == 0);
	req.mining_job_token_len = p.token_len;
	memcpy(req.mining_job_token, p.token, p.token_len);
	assert(sv2_jd_custom_matches(&req, 8));
	assert(!sv2_jd_custom_matches(&req, 12));
	outputs[1]++;
	assert(!sv2_jd_custom_matches(&req, 8));
	outputs[1]--;
	req.merkle_count = 1;
	assert(!sv2_jd_custom_matches(&req, 8));
	req.merkle_count = 0;
	ckpool.version_mask = 0x1fffe000;
	req.version ^= 0x2000;
	assert(sv2_jd_custom_matches(&req, 8));
	req.version ^= 1;
	assert(!sv2_jd_custom_matches(&req, 8));
	/* Cached branches must reconstruct the identical header, including an
	 * odd transaction count and a nonzero extranonce. */
	{
		struct sv2_jd_token local = *tok;
		struct sv2_push_solution sol = {0};
		struct rebuild_snap snap;
		uint8_t tx[256], enonce[8] = {7}, header[80], *block;
		uint8_t *raws[2] = {tx, tx};
		uint32_t lens[2];
		size_t txlen, blen;

		txlen = tok->coinbase_tx_prefix_len + 8 + tok->coinbase_tx_suffix_len;
		assert(txlen <= sizeof(tx));
		memcpy(tx, tok->coinbase_tx_prefix, tok->coinbase_tx_prefix_len);
		memcpy(tx + tok->coinbase_tx_prefix_len, enonce, 8);
		memcpy(tx + tok->coinbase_tx_prefix_len + 8, tok->coinbase_tx_suffix,
		       tok->coinbase_tx_suffix_len);
		lens[0] = lens[1] = txlen;
		local.wtxid_count = 2;
		local.tx_raws = raws;
		local.tx_lens = lens;
		{
			struct sv2_jd_pending lp = {0};
			struct sv2_jd_commit cm;

			lp.coinbase_tx_prefix = local.coinbase_tx_prefix;
			lp.coinbase_tx_prefix_len = local.coinbase_tx_prefix_len;
			lp.coinbase_tx_suffix = local.coinbase_tx_suffix;
			lp.coinbase_tx_suffix_len = local.coinbase_tx_suffix_len;
			lp.wtxid_count = local.wtxid_count;
			lp.tx_raws = raws;
			lp.tx_lens = lens;
			pending_commit_custom(&lp, local.enonce_len, &cm);
			token_set_commit(&local, &cm);
		}
		assert(local.coinbase_path_len == 2);
		sol.extranonce_len = 8;
		memcpy(sol.extranonce, enonce, 8);
		sol.version = local.version;
		sol.nbits = 0x1d00ffff;
		assert(solution_header(&local, &sol, header));
		assert(snapshot_token_for_rebuild_locked(&local, &snap));
		block = assemble_solved_from_snap(&snap, enonce, 8, sol.version, 0, 0,
						 sol.nbits, sol.prev_hash, &blen);
		assert(block && !memcmp(header, block, 80));
		free(block);
		free_rebuild_snap(&snap);
		sol.extranonce_len--;
		assert(!solution_header(&local, &sol, header));
	}
	free_jd_pending_fields(&p);
	sv2_jd_drop_client(99);
}

static void check_pinned_snapshot(void)
{
	struct sv2_jd_token *first, *last;
	struct rebuild_snap snap;
	uint8_t token[SV2_JD_TOKEN_BYTES];
	unsigned int i;

	first = declare(allocate_token(3), 1);
	memcpy(token, first->token, sizeof(token));
	assert(sv2_jd_pin_token(token, sizeof(token)));
	/* A share queued from the mining slot has its own ownership. */
	assert(sv2_jd_pin_token(token, sizeof(token)));
	for (i = 2; i <= 20; i++)
		last = declare(allocate_token(3), i);
	assert(last != first);
	assert(snapshot_token_for_rebuild_locked(first, &snap));
	free_rebuild_snap(&snap);
	first->created = time(NULL) - SV2_JD_TOKEN_TTL_DECLARED_SECS - 1;
	expire_old_tokens_locked(time(NULL));
	assert(find_token_locked(token, sizeof(token)) == first);
	/* Only the whole token matches */
	assert(!find_token_locked(token, sizeof(token) - 1));
	token[0] ^= 1;
	assert(!find_token_locked(token, sizeof(token)));
	token[0] ^= 1;
	sv2_jd_drop_client(3);
	assert(find_token_locked(token, sizeof(token)) == first);
	sv2_jd_unpin_token(token, sizeof(token));
	assert(snapshot_token_for_rebuild_locked(first, &snap));
	free_rebuild_snap(&snap);
	sv2_jd_unpin_token(token, sizeof(token));
	assert(!find_token_locked(token, sizeof(token)));
	assert(!jd_token_count && !jd_token_snapshot_bytes);
	assert(!sv2_jd_pin_token(token, sizeof(token)));
}

static void check_metadata_pressure(void)
{
	struct sv2_jd_token *parent, *pinned, *t;
	uint8_t parent_id[SV2_JD_TOKEN_BYTES], pinned_id[SV2_JD_TOKEN_BYTES];
	unsigned int i;

	parent = allocate_token(44);
	parent->declared = true; /* Retired authorization without reconstruction. */
	memcpy(parent_id, parent->token, sizeof(parent_id));
	pinned = declare(allocate_token(45), 1);
	memcpy(pinned_id, pinned->token, sizeof(pinned_id));
	assert(sv2_jd_pin_token(pinned_id, sizeof(pinned_id)));
	for (i = jd_token_count; i < SV2_JD_MAX_TOKENS_GLOBAL; i++) {
		t = allocate_token(44);
		t->declared = true;
	}
	assert(jd_token_count == SV2_JD_MAX_TOKENS_GLOBAL);
	t = declare(parent, 2);
	assert(t != parent && jd_token_count == SV2_JD_MAX_TOKENS_GLOBAL);
	assert(find_token_locked(parent_id, sizeof(parent_id)) == parent);
	assert(find_token_locked(pinned_id, sizeof(pinned_id)) == pinned);
	assert(t->payout_script[0] == 0x51);
	sv2_jd_unpin_token(pinned_id, sizeof(pinned_id));
	sv2_jd_drop_client(44);
	sv2_jd_drop_client(45);
	assert(!jd_tokens && !jd_token_count && !jd_token_snapshot_bytes && !jd_client_tokens);
}

/* A segwit coinbase paying script, with nitems witness items of 32 bytes */
static size_t witness_coinbase(uint8_t *tx, const uint8_t *script, uint8_t len, int nitems)
{
	uint8_t *p = tx;
	int i;

	memset(p, 0, 4);
	p += 4;
	*p++ = 0x00;
	*p++ = 0x01;
	*p++ = 1;
	memset(p, 0xff, 36);
	p += 36;
	*p++ = 1;
	*p++ = 0x51;
	memset(p, 0xff, 4);
	p += 4;
	*p++ = 1;
	memset(p, 0, 8);
	p[4] = 1;
	p += 8;
	*p++ = len;
	memcpy(p, script, len);
	p += len;
	*p++ = nitems;
	for (i = 0; i < nitems; i++) {
		*p++ = 32;
		memset(p, 0, 32);
		p += 32;
	}
	memset(p, 0, 4);
	p += 4;
	return p - tx;
}

/* As a node would read it: the witness flag with no witness is invalid */
static void check_coinbase_witness(void)
{
	const uint8_t script[] = { 0x51 };
	uint8_t tx[256];
	bool parse_ok;
	size_t len;

	len = witness_coinbase(tx, script, sizeof(script), 1);
	assert(coinbase_tx_funds_payout(tx, len, script, sizeof(script), &parse_ok) && parse_ok);
	len = witness_coinbase(tx, script, sizeof(script), 0);
	assert(!coinbase_tx_funds_payout(tx, len, script, sizeof(script), &parse_ok) && !parse_ok);
}

/* A client gone while its redeclare is checked without jd_lock gets no new
 * token, as nothing would ever free it */
static void check_orphaned_redeclare(void)
{
	struct sv2_jd_token *tok = declare(allocate_token(46), 1);
	uint8_t id[SV2_JD_TOKEN_BYTES];
	struct sv2_jd_pending p;
	int count;

	memcpy(id, tok->token, sizeof(id));
	assert(sv2_jd_pin_token(id, sizeof(id)));
	p = pending_for(tok, 2);
	mutex_lock(&jd_lock);
	assert(token_accept_declare_locked(&p, 8, NULL) == TOKEN_NEEDS_COMMIT);
	mutex_unlock(&jd_lock);
	/* Disconnecting while it's checked keeps only the mined on token */
	count = jd_token_count;
	sv2_jd_drop_client(46);
	assert(tok->orphaned && jd_token_count == count);
	assert(accept_declare(&p, 8) == 1);
	assert(jd_token_count == count);
	free_jd_pending_fields(&p);
	sv2_jd_unpin_token(id, sizeof(id));
	assert(jd_token_count == count - 1);
}

static uint8_t *put_output(uint8_t *p, uint64_t value, const uint8_t *script, uint8_t len)
{
	int i;

	for (i = 0; i < 8; i++)
		*p++ = (uint8_t)(value >> (8 * i));
	*p++ = len;
	memcpy(p, script, len);
	return p + len;
}

/*
 * A coinbase whose suffix starts with a complete output paying the pool, read
 * as such with the extranonce length derived from its prefix, but which is
 * just more scriptSig with a shorter one, after which the real outputs pay
 * someone else. Whatever length checkBlock accepts it with, its payout must
 * be checked with that same length, and with the derived length it must be
 * refused for the transaction it leaves unread.
 */
static void check_payout_extranonce(void)
{
	uint8_t pool[22] = {0x00, 0x14, 1, 2, 3}, thief[22] = {0x00, 0x14, 9, 9, 9};
	const uint8_t conf = 8, fake = 4 + 1 + 8 + 1 + sizeof(pool);
	uint8_t prefix[64], suffix[160], *p, derived = 0;
	struct sv2_jd_pending pend = {0};

	p = prefix;
	*p++ = 2; *p++ = 0; *p++ = 0; *p++ = 0;		/* version */
	*p++ = 1;					/* one input */
	memset(p, 0, 36);				/* null prevout */
	p += 36;
	*p++ = 4 + conf + fake;				/* scriptSig length */
	*p++ = 3; *p++ = 1; *p++ = 2; *p++ = 3;		/* height push */
	pend.coinbase_tx_prefix = prefix;
	pend.coinbase_tx_prefix_len = p - prefix;

	p = suffix;
	memset(p, 0xff, 4);				/* fake nSequence */
	p += 4;
	*p++ = 1;
	p = put_output(p, 5000000000ULL, pool, sizeof(pool));
	memset(p, 0xff, 4);				/* real nSequence */
	p += 4;
	*p++ = 1;
	p = put_output(p, 5000000000ULL, thief, sizeof(thief));
	memset(p, 0, 4);				/* locktime */
	p += 4;
	pend.coinbase_tx_suffix = suffix;
	pend.coinbase_tx_suffix_len = p - suffix;
	memcpy(pend.payout_script, pool, sizeof(pool));
	pend.payout_script_len = sizeof(pool);

	assert(derive_coinbase_enonce_len(prefix, pend.coinbase_tx_prefix_len, &derived) &&
	       derived == conf + fake);
	assert(!pending_funds_payout(&pend, derived, NULL));
	assert(!pending_funds_payout(&pend, conf, NULL));
	/* Validation tries the configured length too, and refuses it before
	 * checkBlock could accept it */
	{
		uint8_t *reply;
		size_t rlen = 0;

		ckpool.nonce1length = ckpool.nonce2length = conf / 2;
		assert(checkblock_try_begin());
		reply = finalize_declare_check(&pend, &rlen);
		assert(reply && memmem(reply, rlen, "invalid-coinbase-tx", 19));
		free(reply);
		ckpool.nonce1length = ckpool.nonce2length = 0;
	}

	/* The same shape paying the pool for real is accepted */
	prefix[41] = 4 + conf;
	p = suffix;
	memset(p, 0xff, 4);
	p += 4;
	*p++ = 1;
	p = put_output(p, 5000000000ULL, pool, sizeof(pool));
	memset(p, 0, 4);
	p += 4;
	pend.coinbase_tx_suffix_len = p - suffix;
	assert(pending_funds_payout(&pend, conf, NULL));
	/* But not with anything left over */
	suffix[pend.coinbase_tx_suffix_len++] = 0;
	assert(!pending_funds_payout(&pend, conf, NULL));
}

/* Other outputs adding up to 2^64 must not wrap round to nothing, and no
 * output may hold more than can exist */
static void check_output_overflow(void)
{
	uint8_t pool[22] = {0x00, 0x14, 1, 2, 3}, thief[22] = {0x00, 0x14, 9, 9, 9};
	uint8_t blob[128], *p = blob;

	*p++ = 3;
	p = put_output(p, 5000000000ULL, pool, sizeof(pool));
	p = put_output(p, 1ULL << 63, thief, sizeof(thief));
	p = put_output(p, 1ULL << 63, thief, sizeof(thief));
	assert(!outputs_blob_funds_payout(blob, p - blob, pool, sizeof(pool)));

	p = blob;
	*p++ = 1;
	p = put_output(p, 21000000ULL * 100000000ULL + 1, pool, sizeof(pool));
	assert(!outputs_blob_funds_payout(blob, p - blob, pool, sizeof(pool)));

	p = blob;
	*p++ = 1;
	p = put_output(p, 5000000000ULL, pool, sizeof(pool));
	assert(outputs_blob_funds_payout(blob, p - blob, pool, sizeof(pool)));
	/* The whole list must be read */
	*p++ = 0;
	assert(!outputs_blob_funds_payout(blob, p - blob, pool, sizeof(pool)));
}

/* New material needs a commitment, which is built without jd_lock, but an
 * identical redeclare reuses the old one, needing none */
static void check_needs_commit(void)
{
	struct sv2_jd_token *tok = allocate_token(5);
	struct sv2_jd_pending p = pending_for(tok, 1);

	ensure_lock();
	mutex_lock(&jd_lock);
	assert(token_accept_declare_locked(&p, 8, NULL) == TOKEN_NEEDS_COMMIT);
	assert(!tok->declared && !tok->snapshot_bytes && p.tx_raws);
	mutex_unlock(&jd_lock);
	assert(accept_declare(&p, 8) == 0 && tok->declared);
	free_jd_pending_fields(&p);
	p = pending_for(tok, 1);
	mutex_lock(&jd_lock);
	assert(token_accept_declare_locked(&p, 8, NULL) == 0);
	mutex_unlock(&jd_lock);
	free_jd_pending_fields(&p);
	sv2_jd_drop_client(5);
}

/* A coalesced declare also builds its commitment without jd_lock, and only
 * accepts if the validated template is still cached afterwards */
static void check_coalesce(void)
{
	struct sv2_jd_token *tok = allocate_token(6);
	struct sv2_jd_pending p = pending_for(tok, 2);
	uint8_t prev[32], thash[32], *reply;
	size_t rlen = 0;

	ensure_lock();
	jd_tip_prev(prev);
	template_hash(&p, prev, thash);
	reply = try_coalesce_declare(&p, &rlen);
	assert(!reply && !tok->declared);
	mutex_lock(&jd_lock);
	coalesce_note_locked(thash, 8, time(NULL));
	mutex_unlock(&jd_lock);
	reply = try_coalesce_declare(&p, &rlen);
	assert(reply && rlen && reply[2] == SV2_MSG_DECLARE_MINING_JOB_SUCCESS);
	assert(tok->declared && tok->enonce_len == 8);
	free(reply);
	free_jd_pending_fields(&p);
	sv2_jd_on_tip_change();
	sv2_jd_drop_client(6);
}

/* A session that has passed checkBlock may skip it for later templates in
 * solo mode only, as a shared pool pays for shares on any template */
static void check_shared_validation(void)
{
	struct sv2_jd_client *c = client_get(88, true);
	struct sv2_jd_pending p, *queued;
	uint8_t *reply;
	size_t rlen = 0;

	c->setup_ok = c->full_template = c->checkblock_ok = true;
	ckpool.btcsolo = false;
	p = pending_for(allocate_token(88), 400);
	reply = start_declare_validation(&p, &rlen);
	assert(!reply && !rlen && queued_validation);
	queued = queued_validation;
	queued_validation = NULL;
	free_jd_pending_fields(queued);
	dealloc(queued);
	checkblock_end();
	free_jd_pending_fields(&p);

	ckpool.btcsolo = true;
	p = pending_for(allocate_token(88), 401);
	reply = start_declare_validation(&p, &rlen);
	assert(reply && rlen && reply[2] == SV2_MSG_DECLARE_MINING_JOB_SUCCESS &&
	       !queued_validation);
	free(reply);
	free_jd_pending_fields(&p);
	ckpool.btcsolo = false;
	client_put(c);
	sv2_jd_drop_client(88);
}

/* A pending for client_id waiting on ntx transactions, each 64 bytes of
 * seed + its position, queued as handle_declare would */
static void queue_missing(int64_t client_id, uint32_t request_id, uint8_t seed, int ntx)
{
	struct sv2_jd_pending p = {0};
	uint8_t tx[64];
	int i;

	p.client_id = client_id;
	p.request_id = request_id;
	p.coinbase_tx_prefix_len = p.coinbase_tx_suffix_len = 1;
	p.coinbase_tx_prefix = ckzalloc(1);
	p.coinbase_tx_suffix = ckzalloc(1);
	p.wtxid_count = ntx;
	p.wtxid_list = ckzalloc(32 * ntx);
	p.missing = ckalloc(sizeof(*p.missing) * ntx);
	for (i = 0; i < ntx; i++) {
		memset(tx, seed + i, sizeof(tx));
		gen_hash(tx, p.wtxid_list + 32 * i, sizeof(tx));
		p.missing[i] = i;
	}
	pending_alloc_tx_slots(&p);
	p.missing_count = ntx;
	p.missing_rounds = 1;
	p.awaiting_missing = true;
	p.created = time(NULL);
	ensure_lock();
	mutex_lock(&jd_lock);
	pending_declares = ckrealloc(pending_declares, (pending_n + 1) * sizeof(*pending_declares));
	pending_declares[pending_n++] = p;
	mutex_unlock(&jd_lock);
}

/* Answer request_id with the one transaction made from byte, returning the
 * type of reply, or 0 for none */
static int provide_one(struct sv2_jd_client *c, uint32_t request_id, uint8_t byte)
{
	struct sv2_provide_missing_transactions_success ok = {0};
	uint8_t tx[64], *txs[1] = {tx}, *payload, *reply;
	uint32_t lens[1] = {sizeof(tx)};
	size_t len, rlen = 0;
	int type = 0;

	memset(tx, byte, sizeof(tx));
	ok.request_id = request_id;
	ok.tx_count = 1;
	ok.transactions = txs;
	ok.tx_lens = lens;
	len = sv2_provide_missing_tx_success_encoded_size(&ok);
	payload = ckalloc(len);
	assert(sv2_encode_provide_missing_transactions_success(payload, len, &len, &ok));
	reply = handle_provide_missing_success(c, payload, len, &rlen);
	if (reply) {
		assert(rlen > 2);
		type = reply[2];
		free(reply);
	}
	dealloc(payload);
	return type;
}

/* Missing transactions are only asked for again when some were provided,
 * and only so many times, and never for a client that has gone */
static void check_missing_rounds(void)
{
	struct sv2_jd_client *c = client_get(79, true);

	c->setup_ok = c->full_template = true;
	/* Nothing it was asked for */
	queue_missing(79, 10, 0x10, 4);
	assert(provide_one(c, 10, 0x20) == SV2_MSG_DECLARE_MINING_JOB_ERROR && !pending_n);

	/* Progress each time, but only three rounds */
	queue_missing(79, 11, 0x30, 4);
	assert(provide_one(c, 11, 0x30) == SV2_MSG_PROVIDE_MISSING_TRANSACTIONS);
	assert(pending_n == 1 && pending_declares[0].missing_rounds == 2 &&
	       pending_declares[0].missing_count == 3);
	assert(provide_one(c, 11, 0x31) == SV2_MSG_PROVIDE_MISSING_TRANSACTIONS);
	assert(pending_n == 1 && pending_declares[0].missing_rounds == 3);
	assert(provide_one(c, 11, 0x32) == SV2_MSG_DECLARE_MINING_JOB_ERROR && !pending_n);

	/* Dropped while its transactions were hashed */
	sv2_jd_drop_client(79);
	queue_missing(79, 12, 0x40, 2);
	assert(!provide_one(c, 12, 0x40) && !pending_n);
	client_put(c);
}

/* No one address can hold more than its share of tokens, reclaiming its own
 * unused ones first, while other addresses are unaffected */
static void check_source_quota(void)
{
	struct sv2_jd_token *t, *spare;
	int i;

	sv2_jd_note_client(91, "192.0.2.91", 0);
	sv2_jd_note_client(92, "192.0.2.91", 0);
	sv2_jd_note_client(93, "192.0.2.93", 0);
	ensure_lock();
	mutex_lock(&jd_lock);
	spare = allocate_token(91);
	for (i = 1; i < SV2_JD_MAX_SOURCE_TOKENS; i++) {
		t = allocate_token(i & 1 ? 91 : 92);
		t->latest_snapshot = true;	/* Can't be reclaimed */
	}
	assert(client_source_locked(91, false)->tokens == SV2_JD_MAX_SOURCE_TOKENS);
	assert(source_room_locked(92, NULL) && !find_token_locked(spare->token, spare->token_len));
	allocate_token(92)->latest_snapshot = true;
	assert(!source_room_locked(91, NULL) && !source_room_locked(92, NULL));
	assert(source_room_locked(93, NULL));
	mutex_unlock(&jd_lock);
	for (i = 91; i <= 93; i++) {
		struct sv2_jd_token *tmp;

		mutex_lock(&jd_lock);
		DL_FOREACH_SAFE2(client_tokens_locked(i), t, tmp, client_next)
			t->latest_snapshot = false;
		mutex_unlock(&jd_lock);
		sv2_jd_drop_client(i);
	}
	mutex_lock(&jd_lock);
	assert(!client_source_locked(91, false));
	mutex_unlock(&jd_lock);
}

/* Pending declares and retained snapshots are shared out by address too, all of
 * an IPv6 /64 being one */
static void check_source_shares(void)
{
	const int clients = SV2_JD_MAX_PENDING_PER_SOURCE / SV2_JD_MAX_PENDING_PER_CLIENT;
	struct sv2_jd_token *t, *tmp, *oldest;
	struct sv2_jd_pending p;
	uint64_t used, spare;
	char address[32];
	int i, j, latest;

	for (i = 0; i < 70; i++) {
		snprintf(address, sizeof(address), "2001:db8::%x", i + 1);
		sv2_jd_note_client(200 + i, address, 0);
	}
	sv2_jd_note_client(299, "2001:db8:0:1::1", 0);
	for (i = 0; i < clients; i++) {
		for (j = 0; j < SV2_JD_MAX_PENDING_PER_CLIENT; j++) {
			assert(pending_may_add_locked(200 + i));
			queue_missing(200 + i, j, 0x50, 1);
		}
		assert(!pending_may_add_locked(200 + i));
	}
	assert(!pending_may_add_locked(200 + clients) && pending_may_add_locked(299));
	/* Unanswered ones make way, whoever is asking */
	for (i = 0; i < pending_n; i++)
		pending_declares[i].created -= SV2_JD_PENDING_TTL_SECS + 1;
	assert(pending_may_add_locked(200) && !pending_n);

	/* Older snapshots of any client there make way for new ones, but
	 * never the latest of each */
	for (i = 0; i < 9; i++) {
		for (j = 1; j <= SV2_JD_PUSH_TOKEN_CANDIDATES; j++)
			declare(allocate_token(200 + i), j);
	}
	used = source_snapshot_bytes_locked(client_source_locked(200, false), NULL,
					    &oldest, &spare);
	assert(used <= SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_SOURCE && spare && oldest);
	assert(used == jd_token_snapshot_bytes);
	for (; i < 63; i++)
		declare(allocate_token(200 + i), 1);
	latest = 0;
	HASH_ITER(hh, jd_tokens, t, tmp)
		latest += t->latest_snapshot;
	assert(latest == 63);
	p = pending_for(allocate_token(263), 1);
	assert(accept_declare(&p, 8) == 2);
	free_jd_pending_fields(&p);
	declare(allocate_token(299), 1);
	/* One replacing its own latest has just the one copy too many */
	sv2_jd_drop_client(262);
	declare(allocate_token(200), 9);
	for (i = 200; i < 300; i++)
		sv2_jd_drop_client(i);
	assert(!jd_tokens && !jd_token_snapshot_bytes);
}

/* Provided transactions are hashed, matched and cached without jd_lock, then
 * a solo session that has passed checkBlock accepts the declare */
static void check_provide_missing(void)
{
	struct sv2_provide_missing_transactions_success ok = {0};
	struct sv2_jd_client *c;
	struct sv2_jd_pending p;
	uint8_t tx[64], wtxid[32], *payload, *reply, *txs[1];
	uint32_t lens[1] = {sizeof(tx)};
	size_t len, rlen = 0;

	memset(tx, 0x5a, sizeof(tx));
	gen_hash(tx, wtxid, sizeof(tx));
	ckpool.btcsolo = true;
	c = client_get(77, true);
	c->setup_ok = c->full_template = c->checkblock_ok = true;
	p = pending_for(allocate_token(77), 300);
	memcpy(p.wtxid_list, wtxid, 32);
	dealloc(p.tx_raws[0]);
	p.tx_lens[0] = 0;
	p.tx_bytes = 0;
	p.request_id = 5;
	p.awaiting_missing = true;
	p.missing = ckalloc(sizeof(*p.missing));
	p.missing[0] = 0;
	p.missing_count = 1;
	ensure_lock();
	mutex_lock(&jd_lock);
	pending_declares = ckrealloc(pending_declares, (pending_n + 1) * sizeof(*pending_declares));
	pending_declares[pending_n++] = p;
	mutex_unlock(&jd_lock);

	txs[0] = tx;
	ok.request_id = 5;
	ok.tx_count = 1;
	ok.transactions = txs;
	ok.tx_lens = lens;
	len = sv2_provide_missing_tx_success_encoded_size(&ok);
	payload = ckalloc(len);
	assert(sv2_encode_provide_missing_transactions_success(payload, len, &len, &ok));
	reply = handle_provide_missing_success(c, payload, len, &rlen);
	assert(reply && rlen && reply[2] == SV2_MSG_DECLARE_MINING_JOB_SUCCESS);
	assert(!pending_n && cache_get(wtxid) && cache_get(wtxid)->raw_len == sizeof(tx));
	free(reply);
	dealloc(payload);
	client_put(c);
	sv2_jd_drop_client(77);
	ckpool.btcsolo = false;
}

/* Requests past the limit are answered with a token the client already has,
 * still with its payout */
static void check_allocate_limit(void)
{
	struct sv2_allocate_mining_job_token_success ok;
	struct sv2_allocate_mining_job_token req = {0};
	uint8_t payload[512], *reply;
	struct sv2_jd_client *c;
	size_t len, rlen;
	int i, tokens = 0;

	ckpool.btcsolo = true;
	sv2_jd_note_client(77, "192.0.2.77", 0);
	c = client_get(77, true);
	c->setup_ok = c->full_template = true;
	strcpy(req.user_identifier, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
	for (i = 0; i < SV2_JD_MAX_TOKENS_PER_MIN * 2; i++) {
		req.request_id = i;
		/* Changing name makes no difference */
		if (i > SV2_JD_MAX_TOKENS_PER_MIN)
			strcpy(req.user_identifier, "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3");
		assert(sv2_encode_allocate_mining_job_token(payload, sizeof(payload), &len, &req));
		reply = handle_allocate(c, payload, len, &rlen);
		assert(reply);
		assert(sv2_decode_allocate_mining_job_token_success(reply + 6, rlen - 6, &ok));
		assert(ok.request_id == (uint32_t)i);
		assert(ok.coinbase_tx_outputs_len == 1 + 8 + 1 + 22);
		tokens = client_source_locked(77, false)->tokens;
		assert(tokens == (i < SV2_JD_MAX_TOKENS_PER_MIN ? i + 1 : SV2_JD_MAX_TOKENS_PER_MIN));
		free(reply);
	}
	assert(lookups == SV2_JD_MAX_TOKENS_PER_MIN);
	client_put(c);
	sv2_jd_drop_client(77);
	ckpool.btcsolo = false;
}

static void check_block_version(void)
{
	/* The usual versions, and with any rolled bits */
	assert(valid_block_version(4) && valid_block_version(0x20000000));
	assert(valid_block_version(0x20000000 | SV2_BIP323_VERSION_MASK));
	/* Too low, negative, or only high enough by bits that can be rolled */
	assert(!valid_block_version(0) && !valid_block_version(3));
	assert(!valid_block_version(0x80000004) && !valid_block_version(0xffffffff));
	assert(!valid_block_version(SV2_BIP323_VERSION_MASK));
}

int main(void)
{
	struct sv2_jd_token *first, *latest, *other, *t, *tmp;
	struct sv2_jd_pending p;
	struct rebuild_snap snap;
	uint64_t bytes, order, credit;
	int i;

	ensure_lock();
	first = latest = declare(allocate_token(1), 1);
	other = declare(allocate_token(2), 1);
	/* More than 64 MiB cumulatively, all declarations in the same second. */
	for (i = 2; i <= 100; i++) {
		latest = declare(allocate_token(1), i);
		check_accounting(1, i < 8 ? i : 8);
		check_accounting(2, 1);
	}
	assert(first->declared && first->has_payout);
	assert(first->payout_script[0] == 0x51);
	assert(!first->snapshot_bytes && !first->tx_raws && !first->wtxid_list);
	assert(sv2_jd_token_is_declared(first->token, first->token_len));
	assert(!snapshot_token_for_rebuild_locked(first, &snap));
	assert(!sv2_jd_pin_token(first->token, first->token_len));
	assert(snapshot_token_for_rebuild_locked(latest, &snap));
	assert(snap.tx_lens[0] == 2 * 1024 * 1024);
	free_rebuild_snap(&snap);

	/* Redeclaring retained material reorders it without allocating a copy. */
	t = snapshot_to_retire_locked(1);
	bytes = jd_token_snapshot_bytes;
	order = latest->snapshot_order;
	assert(declare(t, t->version) == t);
	assert(t->snapshot_order > order && !latest->latest_snapshot);
	assert(jd_token_snapshot_bytes == bytes);
	latest = t;
	/* Reissuing an allocation does not make an old snapshot the newest. */
	t = snapshot_to_retire_locked(1);
	t->created = time(NULL) + 10;
	assert(snapshot_to_retire_locked(1) == t);

	/* Invalid replacement must leave all successfully declared work intact. */
	p = pending_for(latest, 200);
	p.tx_bytes = SV2_JD_MAX_BLOCK_BYTES;
	assert(accept_declare(&p, 8) == 3);
	free_jd_pending_fields(&p);
	assert(jd_token_snapshot_bytes == bytes && latest->latest_snapshot);
	check_accounting(1, 8);

	/* A rejected declare under global pressure must not retire any history.
	 * At the boundary, admit a replacement by crediting the displaced copy. */
	p = pending_for(latest, 200);
	credit = snapshot_to_retire_locked(1)->snapshot_bytes;
	jd_token_snapshot_bytes = SV2_JD_MAX_TOKEN_SNAPSHOT_BYTES_GLOBAL;
	assert(token_snapshot_may_add_locked(1, credit, credit));
	assert(!token_snapshot_may_add_locked(1, credit + 1, credit));
	jd_token_snapshot_bytes += credit;
	assert(accept_declare(&p, 8) == 2);
	jd_token_snapshot_bytes = bytes;
	free_jd_pending_fields(&p);
	check_accounting(1, 8);
	assert(latest->latest_snapshot);

	/* A retired token still authorizes a redeclare, using a new generation. */
	t = declare(first, 201);
	assert(t != first && first->declared && !first->snapshot_order);
	assert(t->has_payout && t->payout_script[0] == 0x51);
	latest = t;
	check_accounting(1, 8);

	/* A changed redeclare of the oldest retained token copies authorization
	 * before retiring that parent's reconstruction material. */
	t = snapshot_to_retire_locked(1);
	latest = declare(t, 202);
	assert(latest != t && !t->snapshot_order && t->declared);
	assert(latest->payout_script[0] == 0x51);
	check_accounting(1, 8);

	/* The latest job survives idle time; old metadata can still expire. */
	HASH_ITER(hh, jd_tokens, t, tmp)
		t->created = time(NULL) - SV2_JD_TOKEN_TTL_DECLARED_SECS - 10;
	expire_old_tokens_locked(time(NULL));
	assert(jd_token_count == 2);
	assert(latest->latest_snapshot && other->latest_snapshot);
	check_accounting(1, 1);
	check_accounting(2, 1);
	assert(snapshot_token_for_rebuild_locked(latest, &snap));
	free_rebuild_snap(&snap);

	sv2_jd_drop_client(1);
	check_accounting(1, 0);
	check_accounting(2, 1);
	sv2_jd_drop_client(2);
	assert(!jd_tokens && !jd_token_count && !jd_token_snapshot_bytes && !jd_client_tokens);
	{
		struct sv2_jd_client *c = client_get(123, true);

		assert(reserve_push_locked(c, 1));
		assert(!reserve_push_locked(c, 1));
		release_push(c);
		for (i = 1; i < SV2_JD_PUSH_RATE; i++) {
			assert(reserve_push_locked(c, 1));
			release_push(c);
		}
		assert(!reserve_push_locked(c, 1));
		jd_push_inflight = SV2_JD_PUSH_MAX_INFLIGHT;
		assert(!reserve_push_locked(c, 2));
		jd_push_inflight = 0;
		assert(reserve_push_locked(c, 2));
		release_push(c);
		assert(c->refs == 2 && !jd_push_inflight);
		client_put(c);
		sv2_jd_drop_client(123);
	}
	check_custom_binding();
	check_pinned_snapshot();
	check_metadata_pressure();
	check_orphaned_redeclare();
	check_coinbase_witness();
	check_payout_extranonce();
	check_output_overflow();
	check_needs_commit();
	check_coalesce();
	check_provide_missing();
	check_missing_rounds();
	check_source_quota();
	check_source_shares();
	check_shared_validation();
	check_token_lists();
	check_block_version();
	check_allocate_limit();
	{
		struct sv2_jd_client c = {0};
		struct sv2_setup_connection sc = {0};
		struct sv2_setup_connection_error err;
		uint8_t payload[512], *reply;
		size_t len, rlen;

		sc.protocol = SV2_PROTOCOL_JOB_DECLARATION;
		sc.min_version = sc.max_version = 2;
		sc.flags = UINT32_MAX;
		assert(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc));
		reply = handle_setup(&c, payload, len, &rlen);
		assert(reply && !c.setup_ok);
		assert(sv2_decode_setup_connection_error(reply + 6, rlen - 6, &err));
		assert(err.flags == (UINT32_MAX & ~SV2_JD_FLAG_DECLARE_TX_DATA));
		free(reply);
		/* A missing required flag is not an unsupported one (spec 3.6.3). */
		sc.flags = 0;
		assert(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc));
		reply = handle_setup(&c, payload, len, &rlen);
		assert(reply && !c.setup_ok);
		assert(sv2_decode_setup_connection_error(reply + 6, rlen - 6, &err));
		assert(!err.flags && !strcmp(err.error_code, "full-template-mode-required"));
		free(reply);
		sc.flags = SV2_JD_FLAG_DECLARE_TX_DATA;
		assert(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc));
		reply = handle_setup(&c, payload, len, &rlen);
		assert(reply && c.setup_ok && reply[2] == SV2_MSG_SETUP_CONNECTION_SUCCESS);
		free(reply);
		/* Only the first successful SetupConnection counts */
		sc.flags = 0;
		assert(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc));
		rlen = 0;
		reply = handle_setup(&c, payload, len, &rlen);
		assert(!reply && !rlen && c.setup_ok && c.full_template);
	}
	puts("sv2_jd_retention: all OK");
	return 0;
}
