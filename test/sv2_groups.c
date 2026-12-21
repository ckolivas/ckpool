/*
		* Copyright 2026 Con Kolivas
		*
		* Open real standard/extended wire requests against the stratifier with local
		* session/work stubs. Check the group extranonce and ID namespace invariants.
		*/

#include "config.h"
#include <stdio.h>
#include <fenv.h>
#include <stdlib.h>
#include <string.h>

#include "ckpool.h"
#include "libckpool.h"
#include "connector.h"
#include "stratifier.h"
#include "sv2_codec.h"
#include "sv2_jd.h"
#include "sv2_strat.h"
#include "sv2_work.h"
#include "../src/sv2_strat.c"

ckpool_t ckpool;

struct opened_channel {
	uint32_t channel_id;
	uint32_t group_id;
	unsigned int full_size;
};

static struct opened_channel opened;
static unsigned int success_count, sessions, session_open_calls, open_errors;
static int64_t expected_client;
static uint32_t expected_request;
static void *queued_share;
static double accounted_diff;
static uint64_t acknowledged_diff;
static bool custom_test;
static unsigned int token_pins, token_unpins;
static bool sv2_lock_held(void);
static unsigned int custom_successes;

static void require(bool condition, const char *message)
{
	if (!condition) {
		fprintf(stderr, "FAIL: %s\n", message);
		exit(1);
	}
}

void logmsg(int __maybe_unused loglevel, const char __maybe_unused *fmt, ...)
{
}

static uint32_t ack_last_seq, ack_count;
static struct sv2_close_channel closed;
static unsigned int close_count, set_targets, no_channels;

void connector_sv2_no_channels(int64_t client_id)
{
	require(client_id == expected_client, "no channels noted for the wrong connection");
	require(!sv2_lock_held(), "no channels noted under sv2_lock");
	no_channels++;
}

void connector_sv2_send_plain(int64_t client_id, uint8_t *plain, size_t plainlen)
{
	struct sv2_frame frame;
	const uint8_t *p = plain + SV2_FRAME_HEADER_LEN, *end = plain + plainlen;
	uint8_t target[32], prefix[32], prefix_len;
	uint32_t request;
	uint16_t extranonce_size = 0;

	require(client_id == expected_client, "reply sent to wrong connection");
	require(sv2_decode_header(plain, plainlen, &frame), "reply header");
	if (frame.msg_type == SV2_MSG_SET_CUSTOM_MINING_JOB_SUCCESS) {
		custom_successes++;
		free(plain);
		return;
	}
	if (frame.msg_type == SV2_MSG_SUBMIT_SHARES_SUCCESS) {
		struct sv2_submit_shares_success ack;

		require(sv2_decode_submit_shares_success(p, end - p, &ack), "decode share ack");
		acknowledged_diff += ack.new_shares_sum;
		ack_last_seq = ack.last_sequence_number;
		ack_count = ack.new_submits_accepted_count;
		free(plain);
		return;
	}
	if (frame.msg_type == SV2_MSG_SET_TARGET) {
		set_targets++;
		free(plain);
		return;
	}
	if (frame.msg_type == SV2_MSG_CLOSE_CHANNEL) {
		require(frame.extension_type & SV2_CHANNEL_MSG_BIT, "CloseChannel is a channel message");
		require(sv2_decode_close_channel(p, end - p, &closed), "decode CloseChannel");
		close_count++;
		free(plain);
		return;
	}
	if (frame.msg_type == SV2_MSG_OPEN_MINING_CHANNEL_ERROR) {
		open_errors++;
		free(plain);
		return;
	}
	require(frame.msg_type == SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS ||
		frame.msg_type == SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
		"expected Open.Success");
	require(sv2_read_u32(&p, end, &request) && request == expected_request,
		"request ID echoed");
	require(sv2_read_u32(&p, end, &opened.channel_id) &&
		sv2_read_u256(&p, end, target), "channel ID and target");
	if (frame.msg_type == SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS)
		require(sv2_read_u16(&p, end, &extranonce_size), "extended size");
	require(sv2_read_b0_32(&p, end, prefix, &prefix_len) &&
		sv2_read_u32(&p, end, &opened.group_id) && p == end,
		"prefix and group ID");
	opened.full_size = prefix_len + extranonce_size;
	success_count++;
	free(plain);
}

static bool drop_during_open, fail_open;
static int64_t last_instance;
/* Instances that work was looked up for, to see which channels got jobs */
static int64_t pushed[64];
static unsigned int npushed, tip_changes;
static bool recording;

static void note_push(int64_t instance_id)
{
	if (!recording)
		return;
	require(npushed < sizeof(pushed) / sizeof(pushed[0]), "push record space");
	pushed[npushed++] = instance_id;
}
static bool identity_resolved = true;
/* Queued work is only run when a test asks for it */
static struct {
	void (*func)(void *);
	void *data[SV2_MAX_DEFERRED_GLOBAL + 1];
	unsigned int count;
} test_queue;

ckmsgq_t *create_ckmsgq(const char __maybe_unused *name, const void *func)
{
	static ckmsgq_t queue;

	test_queue.func = (void (*)(void *))func;
	return &queue;
}

bool _ckmsgq_add(ckmsgq_t __maybe_unused *ckmsgq, void *data, bool __maybe_unused head,
		const char __maybe_unused *file, const char __maybe_unused *func,
		const int __maybe_unused line)
{
	require(test_queue.count < SV2_MAX_DEFERRED_GLOBAL, "queue stays bounded");
	test_queue.data[test_queue.count++] = data;
	return true;
}

static void run_queue(void)
{
	unsigned int i, count = test_queue.count;

	test_queue.count = 0;
	for (i = 0; i < count; i++)
		test_queue.func(test_queue.data[i]);
}

bool stratifier_sv2_identity_resolved(const char __maybe_unused *user_identity)
{
	return identity_resolved;
}

bool stratifier_sv2_open_session(int64_t __maybe_unused connector_id,
		uint32_t __maybe_unused channel_id, const char __maybe_unused *user_identity,
		const char __maybe_unused *address, int __maybe_unused server,
		const uint8_t __maybe_unused *enonce1, int __maybe_unused enonce1_len,
		double __maybe_unused diff, int64_t *out_instance_id)
{
	session_open_calls++;
	if (fail_open)
		return false;
	/* Never reused, unlike the number of sessions */
	*out_instance_id = ++last_instance;
	sessions++;
	if (drop_during_open)
		sv2_strat_drop_client(connector_id);
	return true;
}

void stratifier_sv2_close_session(int64_t __maybe_unused instance_id)
{
	require(sessions > 0, "closing live session");
	sessions--;
}

bool stratifier_sv2_alloc_enonce1(uint8_t *out, int len)
{
	memset(out, 0, len);
	return true;
}

/* No live pool work is needed to inspect Open.Success. */
bool stratifier_sv2_snapshot_work(struct sv2_work_snap __maybe_unused *out,
		int64_t instance_id)
{
	note_push(instance_id);
	return false;
}

/* A broadcast takes the common work once, then fills it in for each session */
static unsigned int bases_held, bases_taken;

bool stratifier_sv2_get_base(struct sv2_work_snap *out, void **wbref)
{
	memset(out, 0, sizeof(*out));
	*wbref = &bases_held;
	bases_held++;
	bases_taken++;
	return true;
}

bool stratifier_sv2_user_work(void *wbref, int64_t instance_id,
			      struct sv2_work_snap __maybe_unused *snap,
			      uint8_t __maybe_unused merkle_root[32])
{
	require(wbref == &bases_held && bases_held, "work from a held base");
	note_push(instance_id);
	return false;
}

void stratifier_sv2_put_base(void *wbref)
{
	require(wbref == &bases_held && bases_held, "base released once");
	bases_held--;
}

bool stratifier_sv2_merkle_root(int64_t instance_id,
		uint8_t __maybe_unused merkle_root_le[32], int64_t __maybe_unused *wb_id_out,
		uint32_t __maybe_unused *version_out, uint32_t __maybe_unused *ntime_out,
		uint32_t __maybe_unused *nbits_out, uint8_t __maybe_unused prevhash_out[32])
{
	note_push(instance_id);
	return false;
}

bool sv2_jd_enabled(void)
{
	return custom_test;
}

static void send_request(uint8_t type, const uint8_t *payload, size_t len, bool setup)
{
	uint8_t *frame, *reply;
	size_t framelen, replylen;
	struct sv2_frame header;

	require(sv2_build_frame(0, type, payload, len, &frame, &framelen), "request frame");
	reply = sv2_strat_handle_frame(expected_client, frame, framelen, &replylen);
	if (setup)
		require(reply && sv2_decode_header(reply, replylen, &header) &&
			header.msg_type == SV2_MSG_SETUP_CONNECTION_SUCCESS, "setup succeeds");
	else
		require(!reply && !replylen, "open reply was queued");
	free(reply);
	free(frame);
}

static void check_connection(int64_t client_id, bool extended_first)
{
	struct sv2_setup_connection setup = {0};
	struct opened_channel channels[8];
	uint8_t payload[512], target[32], *p;
	struct sv2_client *c;
	size_t len;
	unsigned int before, i, j;
	bool extended;

	expected_client = client_id;
	setup.min_version = setup.max_version = 2;
	require(sv2_encode_setup_connection(payload, sizeof(payload), &len, &setup),
		"encode setup");
	/* A connection is only set up once, then can open more channels */
	c = client_get(client_id, false);
	if (!c || !c->setup_ok)
		send_request(SV2_MSG_SETUP_CONNECTION, payload, len, true);
	if (c)
		client_put(c);
	memset(target, 0xff, sizeof(target));
	for (i = 0; i < 8; i++) {
		extended = (i % 2 == 0) == extended_first;
		expected_request = i + 1;
		p = payload;
		sv2_write_u32(&p, expected_request);
		sv2_write_str0_255(&p, "worker");
		sv2_write_f32(&p, 0);
		sv2_write_u256(&p, target);
		if (extended)
			sv2_write_u16(&p, i % 3); /* Smaller minima still get full pool space. */
		before = success_count;
		send_request(extended ? SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL :
			     SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, payload, p - payload, false);
		require(success_count == before + 1, "one open success");
		channels[i] = opened;
		require(opened.full_size == (unsigned int)(ckpool.nonce1length +
			(extended ? ckpool.nonce2length : 0)), "negotiated full extranonce size");
		for (j = 0; j <= i; j++) {
			require(opened.group_id != channels[j].channel_id &&
				opened.channel_id != channels[j].group_id, "group/mining namespace collision");
			if (j == i)
				continue;
			require(opened.channel_id != channels[j].channel_id, "unique mining ID");
			if (opened.group_id == channels[j].group_id)
				require(opened.full_size == channels[j].full_size,
					"same group has unequal full extranonce sizes");
			if (opened.full_size == channels[j].full_size)
				require(opened.group_id == channels[j].group_id, "compatible channels reuse group");
		}
	}
}

/* Submit an old job after two retargets; both the worker and wire ACK must
 * retain the job's difficulty for standard and extended channels. */
static void check_job_targets(bool extended)
{
	struct sv2_channel *ch;
	struct sv2_submit_shares_extended sub = {0};
	struct sv2_custom_job *dead = NULL;
	uint8_t payload[128];
	size_t len;

	ckpool.nonce1length = 4;
	ckpool.nonce2length = 8;
	check_connection(1, extended);
	ch = channel_find_ref(1, SV2_FIRST_CHANNEL_ID);
	sv2_strat_set_instance_diff(ch->instance_id, 100);
	mutex_lock(&sv2_lock);
	channel_note_job_locked(ch, 1, 1000, false, NULL, 0x20000000, false, &dead);
	mutex_unlock(&sv2_lock);
	sv2_strat_set_instance_diff(ch->instance_id, 400);
	mutex_lock(&sv2_lock);
	channel_note_job_locked(ch, 2, 1001, false, NULL, 0x20000000, false, &dead);
	mutex_unlock(&sv2_lock);

	sub.base.channel_id = ch->channel_id;
	sub.base.sequence_number = 1;
	sub.base.job_id = 1;
	sub.base.version = 0x20000000;
	sub.extranonce_len = ch->extranonce_size;
	require(sv2_encode_submit_shares_extended(payload, sizeof(payload), &len, &sub), "encode share");
	send_request(extended ? SV2_MSG_SUBMIT_SHARES_EXTENDED : SV2_MSG_SUBMIT_SHARES_STANDARD,
		     payload, extended ? len : 24, false);
	require(queued_share != NULL, "share queued");
	sv2_strat_set_instance_diff(ch->instance_id, 50);
	accounted_diff = 0;
	acknowledged_diff = 0;
	sv2_strat_process_share_job(queued_share);
	queued_share = NULL;
	flush_success_batch(ch);
	require(accounted_diff == 100 && acknowledged_diff == 100,
		"old active job keeps its target across retargets and queue delay");
	channel_put(ch);
	sv2_strat_drop_all();
}

static void check_custom_request(struct sv2_set_custom_mining_job *req, bool accept)
{
	uint8_t payload[65536], *frame, *reply;
	size_t len, flen, rlen;
	unsigned int before = custom_successes;

	require(sv2_encode_set_custom_mining_job(payload, sizeof(payload), &len, req), "encode custom");
	require(sv2_build_frame(SV2_CHANNEL_MSG_BIT, SV2_MSG_SET_CUSTOM_MINING_JOB,
		payload, len, &frame, &flen), "frame custom");
	reply = sv2_strat_handle_frame(expected_client, frame, flen, &rlen);
	if (accept)
		require(!reply && custom_successes == before + 1, "custom accepted");
	else
		require(reply && reply[2] == SV2_MSG_SET_CUSTOM_MINING_JOB_ERROR &&
			custom_successes == before, "custom rejected");
	free(frame);
	free(reply);
}

static void check_custom_validation(void)
{
	struct sv2_set_custom_mining_job req = {0};
	struct sv2_channel *ch;
	struct sv2_client *client;
	uint8_t outputs[3003] = {0}, zeros[12] = {0}, hash[32];
	char error[64];
	double diff;
	unsigned int i;

	custom_test = true;
	ckpool.nonce1length = 4;
	ckpool.nonce2length = 8;
	check_connection(1, true);
	client = client_get(1, false);
	client->flags |= SV2_FLAG_REQUIRES_WORK_SELECTION;
	client_put(client);
	ch = channel_find_ref(1, SV2_FIRST_CHANNEL_ID);
	req.channel_id = ch->channel_id;
	req.mining_job_token_len = 1;
	req.version = 0x20000000;
	memset(req.prev_hash, 0x12, 32);
	req.nbits = 0x17021ec5;
	req.min_ntime = time(NULL) - 10;
	req.coinbase_prefix_len = ser_number(req.coinbase_prefix, 700000);
	req.coinbase_tx_version = 2;
	req.coinbase_tx_input_nSequence = UINT32_MAX;
	outputs[0] = 0xfd; outputs[1] = 0x2c; outputs[2] = 1;
	for (i = 0; i < 300; i++) {
		outputs[3 + i * 10 + 8] = 1;
		outputs[3 + i * 10 + 9] = 0x51;
	}
	req.coinbase_tx_outputs = outputs;
	req.coinbase_tx_outputs_len = sizeof(outputs);
	check_custom_request(&req, true);
	require(validate_custom_share(ch->custom, zeros, 4, zeros, 8,
		req.min_ntime, 0, req.version, hash, &diff, error, sizeof(error)),
		"accepted large coinbase hashes successfully");
	/* Group requests install one shared ID/material on extended members.
	 * Standard members are ignored and invalid group requests change none. */
	{
		struct sv2_channel *member, *tmp;
		uint32_t group_job;
		unsigned int count = 0, before;
		uint8_t payload[65536];
		size_t len;

		req.channel_id = SV2_EXTENDED_GROUP_ID;
		check_custom_request(&req, true);
		group_job = ch->active_job_id;
		HASH_ITER(hh, sv2_channels, member, tmp) {
			if (member->standard) {
				require(!member->custom, "standard channel ignores group custom job");
				continue;
			}
			require(member->active_job_id == group_job && member->custom == ch->custom,
				"extended group shares job ID and immutable material");
			count++;
		}
		require(count == 4 && ch->custom->refs == count, "group material references");
		req.nbits++;
		check_custom_request(&req, false);
		req.nbits--;
		require(ch->active_job_id == group_job, "invalid group request is atomic");
		req.channel_id = SV2_STANDARD_GROUP_ID;
		before = custom_successes;
		require(sv2_encode_set_custom_mining_job(payload, sizeof(payload), &len, &req),
			"encode standard group custom request");
		send_request(SV2_MSG_SET_CUSTOM_MINING_JOB, payload, len, false);
		require(custom_successes == before, "standard-only group ignored");
		req.channel_id = ch->channel_id;
	}
	req.min_ntime = 0;
	check_custom_request(&req, false);
	req.min_ntime = time(NULL) + 7201;
	check_custom_request(&req, false);
	req.min_ntime = time(NULL);
	req.nbits++;
	check_custom_request(&req, false);
	req.nbits--;
	req.coinbase_prefix[1] ^= 1;
	check_custom_request(&req, false);
	req.coinbase_prefix[1] ^= 1;
	req.coinbase_prefix_len = 89;
	check_custom_request(&req, false);
	req.coinbase_prefix_len = ser_number(req.coinbase_prefix, 700000);

	/* The same work keeps its diff however often it's set, and other work
	 * has the channel's */
	{
		double was = ch->advertised_diff;

		ch->advertised_diff = was * 2;
		check_custom_request(&req, true);
		require(ch->jobs[(ch->job_ring_pos + SV2_JOB_RING - 1) % SV2_JOB_RING].diff == was,
			"same custom work keeps its diff");
		req.coinbase_tx_locktime++;
		check_custom_request(&req, true);
		require(ch->jobs[(ch->job_ring_pos + SV2_JOB_RING - 1) % SV2_JOB_RING].diff == was * 2,
			"new custom work has the current diff");
		req.coinbase_tx_locktime--;
		ch->advertised_diff = was;
	}

	/* Filling the job ring replaces every custom job, releasing each after
	 * unlocking */
	{
		unsigned int unpins = token_unpins;

		for (i = 0; i < SV2_JOB_RING; i++)
			check_custom_request(&req, true);
		require(token_unpins > unpins, "replaced custom jobs released");
	}

	/* A share on a custom job shares the job, and with it the job's token pin,
	 * rather than copying it, keeping it after the ring replaces it. Its last
	 * reference then releases the token, without sv2_lock. */
	{
		struct sv2_submit_shares_extended sub = {0};
		struct sv2_custom_job *cj = ch->custom;
		struct sv2_share_job *job;
		uint8_t payload[128];
		unsigned int pins = token_pins, unpins = token_unpins, refs = cj->refs;
		size_t len;

		sub.base.channel_id = ch->channel_id;
		sub.base.sequence_number = 9;
		sub.base.job_id = ch->active_job_id;
		sub.base.version = req.version;
		sub.extranonce_len = ch->extranonce_size;
		require(sv2_encode_submit_shares_extended(payload, sizeof(payload), &len, &sub),
			"encode custom share");
		send_request(SV2_MSG_SUBMIT_SHARES_EXTENDED, payload, len, false);
		job = queued_share;
		require(job && job->is_custom && job->custom == cj && cj->refs == refs + 1 &&
			token_pins == pins, "custom share shares the job and its pin");
		free_share_job(queued_share);
		queued_share = NULL;
		require(cj->refs == refs && token_unpins == unpins, "and gives it back");

		send_request(SV2_MSG_SUBMIT_SHARES_EXTENDED, payload, len, false);
		job = queued_share;
		require(job && job->custom == cj, "custom share queued again");
		for (i = 0; i < SV2_JOB_RING; i++)
			check_custom_request(&req, true);
		/* The others the ring held are released */
		require(ch->custom != cj && cj->refs == 1, "replaced job lives on for the share");
		unpins = token_unpins;
		free_share_job(queued_share);
		queued_share = NULL;
		require(token_unpins == unpins + 1, "its last reference releases the token");
	}
	/* A new tip clears custom jobs, releasing them after unlocking */
	require(ch->custom && token_pins > token_unpins, "custom jobs still held");
	sv2_strat_on_work_update(true);
	require(!ch->custom, "tip change clears custom jobs");
	/* Dropping a channel releases its custom jobs once it's freed */
	check_custom_request(&req, true);
	require(ch->custom && token_pins > token_unpins, "new custom job held");
	channel_put(ch);
	sv2_strat_drop_all();
	require(token_pins == token_unpins, "every pinned token unpinned");
	custom_test = false;
}

/* Every index has exactly the open channels it should, and no others */
static void check_indexes(void)
{
	unsigned int instances = 0, batches = 0, listed = 0, batched = 0;
	struct sv2_channel *ch, *tmp, *found;
	struct sv2_client *c, *ctmp;

	HASH_ITER(hh, sv2_channels, ch, tmp) {
		HASH_FIND(inst_hh, sv2_instances, &ch->instance_id, sizeof(ch->instance_id), found);
		require(found == (ch->instance_id ? ch : NULL), "found by instance");
		require(ch->source && !ch->batch_prev == !ch->batch_count,
			"listed only while it has a batch");
		instances += !!ch->instance_id;
		batches += !!ch->batch_count;
	}
	HASH_ITER(hh, sv2_clients, c, ctmp) {
		DL_FOREACH2(c->open_channels, ch, client_next) {
			require(ch->client_id == c->client_id, "listed by its own client");
			HASH_FIND(hh, sv2_channels, &ch->key, sizeof(ch->key), found);
			require(found == ch, "client only lists open channels");
			listed++;
		}
	}
	DL_FOREACH2(sv2_batches, ch, batch_next) {
		require(ch->source && ch->batch_count, "only open channels are flushed");
		batched++;
	}
	require(listed == HASH_COUNT(sv2_channels) &&
		HASH_CNT(inst_hh, sv2_instances) == instances &&
		batched == batches && sv2_batch_count == batches, "nothing missing or left over");
}

/* Anything left over here would eventually lock out all SV2 clients */
static void require_nothing_used(void)
{
	check_indexes();
	require(!sv2_channels && !sv2_channel_slots && !sv2_sources && !sv2_deferred_opens &&
		!sv2_instances && !sv2_batches && !sessions, "everything used was given back");
}

static void check_admission_limits(void)
{
	struct sv2_source *source;
	struct sv2_client *c;
	unsigned int i;

	c = client_get(77, true);
	mutex_lock(&sv2_lock);
	for (i = 0; i < SV2_MAX_SHARES_CLIENT; i++)
		require(reserve_share_locked(c, sizeof(struct sv2_share_job)), "share reservation");
	require(!reserve_share_locked(c, sizeof(struct sv2_share_job)), "client share count cap");
	mutex_unlock(&sv2_lock);
	sv2_strat_drop_client(77);
	for (i = 0; i < SV2_MAX_SHARES_CLIENT; i++)
		release_share(c, sizeof(struct sv2_share_job));
	require(!sv2_queued_shares && !sv2_queued_share_bytes, "drop drains reservations");
	mutex_lock(&sv2_lock);
	require(reserve_share_locked(c, SV2_MAX_SHARE_BYTES_CLIENT), "byte budget boundary");
	require(!reserve_share_locked(c, 1), "client share byte cap");
	mutex_unlock(&sv2_lock);
	release_share(c, SV2_MAX_SHARE_BYTES_CLIENT);
	client_put(c);

	for (i = 0; i < SV2_MAX_CHANNELS_CLIENT / 8; i++)
		check_connection(1, true);
	c = client_get(1, false);
	require(c->channels == SV2_MAX_CHANNELS_CLIENT && !reserve_channel(c, &source),
		"channel admission cap");
	client_put(c);
	sv2_strat_drop_all();
	require_nothing_used();
}

static void setup_client(int64_t id, const char *address)
{
	struct sv2_setup_connection setup = { .min_version = 2, .max_version = 2 };
	uint8_t payload[512];
	size_t len;

	expected_client = id;
	sv2_strat_note_client(id, address, 0);
	require(sv2_encode_setup_connection(payload, sizeof(payload), &len, &setup),
		"encode setup");
	send_request(SV2_MSG_SETUP_CONNECTION, payload, len, true);
}

enum open_result { OPENED, REFUSED, WAITING };

/* Open a channel and report what happened to it straight away. junk is how
 * many bytes to add to the end of the message. */
static enum open_result open_channel(int64_t id, bool extended, unsigned int junk)
{
	unsigned int before = success_count, queued = test_queue.count;
	uint8_t *payload = ckzalloc(512 + junk), target[32], *p = payload, *frame, *reply;
	struct sv2_frame header;
	size_t framelen, replylen;

	expected_client = id;
	expected_request = 1;
	memset(target, 0xff, sizeof(target));
	sv2_write_u32(&p, 1);
	sv2_write_str0_255(&p, "worker");
	sv2_write_f32(&p, 0);
	sv2_write_u256(&p, target);
	if (extended)
		sv2_write_u16(&p, 0);
	require(sv2_build_frame(0, extended ? SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL :
				SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, payload,
				p - payload + junk, &frame, &framelen), "open frame");
	reply = sv2_strat_handle_frame(id, frame, framelen, &replylen);
	free(payload);
	free(frame);
	if (reply) {
		require(sv2_decode_header(reply, replylen, &header) &&
			header.msg_type == SV2_MSG_OPEN_MINING_CHANNEL_ERROR &&
			success_count == before && test_queue.count == queued,
			"refused open only replies with an error");
		free(reply);
		return REFUSED;
	}
	if (success_count == before + 1)
		return OPENED;
	require(success_count == before && test_queue.count == queued + 1, "open is waiting");
	return WAITING;
}

static void check_source_limits(void)
{
	unsigned int i;

	/* One source can't get past its limit with more connections */
	ckpool.sv2_max_source_channels = 6;
	setup_client(1, "192.0.2.1");
	setup_client(2, "::ffff:192.0.2.1");
	setup_client(3, "192.0.2.2");
	for (i = 0; i < 6; i++)
		require(open_channel(1 + i % 2, i & 2, 0) == OPENED, "source within its limit");
	require(open_channel(1, false, 0) == REFUSED && open_channel(2, true, 0) == REFUSED,
		"source limit covers all of its connections");
	require(open_channel(3, true, 0) == OPENED, "another source isn't affected");
	close_channels(2, SV2_FIRST_CHANNEL_ID);
	require(open_channel(1, true, 0) == OPENED && open_channel(1, true, 0) == REFUSED,
		"closing a channel makes room for one more");
	sv2_strat_drop_client(1);
	setup_client(4, "192.0.2.1");
	require(open_channel(4, false, 0) == OPENED, "disconnecting makes room");
	sv2_strat_drop_all();
	require_nothing_used();

	/* A source limited by its /64 */
	ckpool.sv2_max_source_channels = 1;
	setup_client(1, "2001:db8::1");
	setup_client(2, "2001:db8::2");
	setup_client(3, "2001:db8:0:1::1");
	require(open_channel(1, false, 0) == OPENED && open_channel(2, false, 0) == REFUSED &&
		open_channel(3, false, 0) == OPENED, "IPv6 sources are a /64");
	sv2_strat_drop_all();
	require_nothing_used();

	/* Pool limit, then every way an open can fail has to give back its slot */
	ckpool.sv2_max_source_channels = 0;
	ckpool.sv2_max_channels = 2;
	setup_client(1, "192.0.2.1");
	setup_client(2, "192.0.2.2");
	fail_open = true;
	for (i = 0; i < 4; i++)
		require(open_channel(1, i & 1, 0) == REFUSED, "failed session refuses the channel");
	fail_open = false;
	require(open_channel(1, false, 0) == OPENED && open_channel(2, true, 0) == OPENED &&
		open_channel(1, true, 0) == REFUSED, "configured pool limit");
	sv2_strat_drop_all();
	require_nothing_used();
	ckpool.sv2_max_channels = 0;
	require(max_channels() == 4096 && max_source_channels() == 512, "default limits");
	ckpool.sv2_max_channels = 100;
	require(max_source_channels() == SV2_MAX_CHANNELS_CLIENT,
		"by default a source can use all of one connection");
	ckpool.sv2_max_channels = 0;
}

static void check_deferred_opens(void)
{
	unsigned int i, calls;

	setup_client(1, "192.0.2.1");
	identity_resolved = false;
	for (i = 0; i < 2; i++) {
		calls = session_open_calls;
		/* A message padded with junk must not all be kept */
		require(open_channel(1, i, 100000) == WAITING && session_open_calls == calls,
			"unknown account doesn't open on the event thread");
		require(((struct sv2_deferred_open *)test_queue.data[0])->len == SV2_MAX_OPEN_PAYLOAD,
			"queued open is bounded");
		run_queue();
		require(session_open_calls == calls + 1, "queued open is handled");
	}
	require(sv2_channel_slots == 2 && !sv2_deferred_opens, "queued opens succeed");

	/* Known accounts don't wait behind it */
	require(open_channel(1, false, 0) == WAITING, "unknown account waits");
	identity_resolved = true;
	require(open_channel(1, false, 0) == OPENED, "known account doesn't wait");
	identity_resolved = false;
	fail_open = true;
	i = open_errors;
	run_queue();
	require(open_errors == i + 1, "queued open can still be refused");
	fail_open = false;

	/* Disconnected while queued, even if its id is in use again */
	require(open_channel(1, false, 0) == WAITING, "open queued before disconnect");
	sv2_strat_drop_client(1);
	setup_client(1, "192.0.2.1");
	calls = session_open_calls;
	run_queue();
	require(session_open_calls == calls, "disconnected client's open is discarded");

	/* Disconnected while it's being handled */
	require(open_channel(1, true, 0) == WAITING, "open queued before disconnect");
	drop_during_open = true;
	run_queue();
	drop_during_open = false;
	require_nothing_used();

	/* One source can't fill the queue, however many connections it has */
	setup_client(2, "192.0.2.2");
	setup_client(3, "192.0.2.2");
	for (i = 0; i < SV2_MAX_DEFERRED_SOURCE; i++)
		require(open_channel(2 + (i & 1), false, 0) == WAITING, "source within queue limit");
	require(open_channel(2, false, 0) == REFUSED && open_channel(3, true, 0) == REFUSED,
		"source queue limit covers all of its connections");
	setup_client(4, "192.0.2.4");
	require(open_channel(4, false, 0) == WAITING, "another source can still queue");
	sv2_strat_drop_all();
	run_queue();
	require_nothing_used();

	/* The queue as a whole is bounded as well */
	for (i = 0; i < SV2_MAX_DEFERRED_GLOBAL; i++) {
		char address[32];

		if (!(i % SV2_MAX_DEFERRED_SOURCE)) {
			snprintf(address, sizeof(address), "198.51.100.%u",
				 i / SV2_MAX_DEFERRED_SOURCE);
			setup_client(100 + i / SV2_MAX_DEFERRED_SOURCE, address);
		}
		require(open_channel(100 + i / SV2_MAX_DEFERRED_SOURCE, false, 0) == WAITING,
			"within total queue limit");
	}
	setup_client(5, "192.0.2.5");
	require(open_channel(5, false, 0) == REFUSED, "total queue limit");
	sv2_strat_drop_all();
	run_queue();
	require_nothing_used();
	identity_resolved = true;
}

/* dropidle closes only the idle session's channel, telling the client */
static void check_close_idle(void)
{
	struct sv2_channel *idle, *busy;
	int64_t instance;

	setup_client(1, "192.0.2.1");
	set_targets = 0;
	require(open_channel(1, false, 0) == OPENED && open_channel(1, true, 0) == OPENED,
		"open two channels");
	/* Open.Success carries the target, so no SetTarget follows it */
	require(!set_targets, "no SetTarget on open");
	idle = channel_find_ref(1, SV2_FIRST_CHANNEL_ID);
	busy = channel_find_ref(1, SV2_FIRST_CHANNEL_ID + 1);
	instance = idle->instance_id;
	require(sv2_strat_set_instance_diff(instance, 54321) == 54321 && set_targets == 1,
		"a new difficulty still sends SetTarget");
	channel_put(idle);
	close_count = no_channels = 0;
	expected_client = 1;
	sv2_strat_close_idle(instance);
	require(close_count == 1 && closed.channel_id == SV2_FIRST_CHANNEL_ID &&
		!strcmp(closed.reason_code, "idle"), "CloseChannel sent for the idle channel");
	require(!channel_find_ref(1, SV2_FIRST_CHANNEL_ID) && HASH_COUNT(sv2_channels) == 1 &&
		busy->instance_id, "only the idle channel closed");
	require(!no_channels && sv2_strat_has_channel(1), "a channel is still open");
	check_indexes();
	sv2_strat_close_idle(instance);
	require(close_count == 1, "closing it again does nothing");
	/* Closing the last leaves the connection to be reaped if it opens no
	 * more */
	sv2_strat_close_idle(busy->instance_id);
	require(close_count == 2 && no_channels == 1 && !sv2_strat_has_channel(1),
		"last channel closed");
	channel_put(busy);
	sv2_strat_close_idle(instance);
	require(no_channels == 1, "nothing more to close");
	require(!sv2_strat_has_channel(2), "unknown connection has no channels");
	sv2_strat_drop_all();
	require_nothing_used();
}

static void check_channel_indexes(void)
{
	struct sv2_channel *ch[3][4], *held;
	int64_t instance;
	unsigned int i, j;

	for (i = 0; i < 3; i++) {
		setup_client(i + 1, "192.0.2.1");
		for (j = 0; j < 4; j++) {
			require(open_channel(i + 1, j & 1, 0) == OPENED, "open channel");
			ch[i][j] = channel_find_ref(i + 1, SV2_FIRST_CHANNEL_ID + j);
			require(ch[i][j] != NULL, "find channel");
			channel_put(ch[i][j]); /* The table still has a ref */
		}
	}
	check_indexes();

	/* Only the instance's own channel gets its difficulty */
	expected_client = 2;
	require(sv2_strat_set_instance_diff(ch[1][2]->instance_id, 12345) == 12345,
		"difficulty applied");
	for (i = 0; i < 3; i++) {
		for (j = 0; j < 4; j++)
			require((ch[i][j]->diff == 12345) == (i == 1 && j == 2),
				"only the instance's channel changes");
	}

	/* A cleared instance can't be found, or be confused with another */
	instance = ch[1][2]->instance_id;
	sv2_strat_clear_instance(instance);
	sv2_strat_clear_instance(instance);
	check_indexes();
	require(!ch[1][2]->instance_id && sv2_strat_set_instance_diff(instance, 777) == 777 &&
		ch[1][2]->diff == 12345, "cleared instance isn't found");
	sessions--; /* The stratifier dropped this one, so it won't be closed */

	/* New work goes to every channel except the one without an instance */
	npushed = tip_changes = bases_taken = 0;
	recording = true;
	sv2_strat_on_work_update(true);
	recording = false;
	require(tip_changes == 1 && npushed == 11, "work sent to channels with instances");
	require(bases_taken == 1 && !bases_held, "one base for the whole broadcast");
	for (i = 0; i < npushed; i++) {
		require(pushed[i] > 0 && pushed[i] != instance, "work looked up by live instance");
		for (j = 0; j < i; j++)
			require(pushed[j] != pushed[i], "each instance looked up once");
	}
	check_indexes();

	/* Without an instance, shares and updates are refused before anything
	 * is reserved, rather than reaching the stratifier with instance 0 */
	require(ch[1][1]->instance_id && !ch[1][1]->standard && ch[1][2]->standard,
		"one extended and one standard channel");
	sv2_strat_clear_instance(ch[1][1]->instance_id);
	sessions--;
	for (i = 1; i <= 2; i++) {
		struct sv2_submit_shares_extended sub = {0};
		struct sv2_submit_shares_error serr;
		uint8_t payload[128], target[32], *frame, *reply, *p;
		size_t len, flen, rlen;

		sub.base.channel_id = ch[1][i]->channel_id;
		sub.base.sequence_number = 7;
		sub.base.job_id = 1;
		sub.base.version = 0x20000000;
		sub.extranonce_len = ch[1][i]->extranonce_size;
		require(sv2_encode_submit_shares_extended(payload, sizeof(payload), &len, &sub),
			"encode share");
		/* A standard share is the first 24 bytes of an extended one */
		require(sv2_build_frame(SV2_CHANNEL_MSG_BIT, ch[1][i]->standard ?
			SV2_MSG_SUBMIT_SHARES_STANDARD : SV2_MSG_SUBMIT_SHARES_EXTENDED,
			payload, ch[1][i]->standard ? 24 : len, &frame, &flen), "share frame");
		reply = sv2_strat_handle_frame(2, frame, flen, &rlen);
		require(reply && reply[2] == SV2_MSG_SUBMIT_SHARES_ERROR &&
			sv2_decode_submit_shares_error(reply + 6, rlen - 6, &serr) &&
			!strcmp(serr.error_code, "invalid-channel-id") &&
			!queued_share && !sv2_queued_shares && !sv2_queued_share_bytes,
			"share for a cleared instance refused");
		free(reply);
		free(frame);

		memset(target, 0xff, sizeof(target));
		p = payload;
		sv2_write_u32(&p, ch[1][i]->channel_id);
		sv2_write_f32(&p, 1e12);
		sv2_write_u256(&p, target);
		require(sv2_build_frame(SV2_CHANNEL_MSG_BIT, SV2_MSG_UPDATE_CHANNEL,
			payload, p - payload, &frame, &flen), "update frame");
		reply = sv2_strat_handle_frame(2, frame, flen, &rlen);
		require(reply && reply[2] == SV2_MSG_UPDATE_CHANNEL_ERROR &&
			memmem(reply, rlen, "invalid-channel-id", 18),
			"update for a cleared instance refused");
		free(reply);
		free(frame);
	}

	/* Batches are listed until sent, and only sent once old enough */
	expected_client = 1;
	note_share_success(ch[0][0], 1, 1);
	note_share_success(ch[0][0], 2, 1);
	note_share_success(ch[0][1], 1, 1);
	check_indexes();
	require(sv2_batch_count == 2, "one entry per batch");
	ch[0][1]->batch_start.tv_sec -= 2;
	sv2_strat_flush_aged_shares();
	check_indexes();
	require(sv2_batch_count == 1 && ch[0][0]->batch_count == 2 && !ch[0][1]->batch_count,
		"only the old batch is sent");

	/* Closing a channel, one client's group, then a client, leaves the rest */
	close_channels(1, SV2_FIRST_CHANNEL_ID);
	check_indexes();
	require(HASH_COUNT(sv2_channels) == 11 && !sv2_batches, "closed one channel");
	expected_client = 3;
	close_channels(3, SV2_EXTENDED_GROUP_ID);
	check_indexes();
	require(HASH_COUNT(sv2_channels) == 9, "closed a group");
	close_channels(99, SV2_FIRST_CHANNEL_ID);
	require(!sv2_strat_drop_client(99) && HASH_COUNT(sv2_channels) == 9,
		"unknown client has no effect");
	expected_client = 2;
	require(sv2_strat_drop_client(2), "dropped a client");
	check_indexes();
	require(HASH_COUNT(sv2_channels) == 5, "only that client's channels were dropped");

	/* A share can finish after its channel is dropped. Its batch must never
	 * be listed, or flushing could free the channel while it's in use. */
	expected_client = 1;
	held = channel_find_ref(1, SV2_FIRST_CHANNEL_ID + 1);
	note_share_success(held, 3, 1);
	require(sv2_batches == held, "batch on an open channel");
	sv2_strat_drop_client(1);
	check_indexes();
	require(!sv2_batches && held->batch_count == 1 && held->refs == 1,
		"dropped channel's batch isn't listed");
	flush_success_batch(held);
	note_share_success(held, 4, 1);
	require(!sv2_batches && held->batch_count == 1, "nor is one started after that");
	held->batch_start.tv_sec -= 2;
	sv2_strat_flush_aged_shares();
	require(held->refs == 1 && held->batch_count == 1, "so it isn't flushed");
	ack_count = 0;
	channel_put(held);
	require(ack_count == 1, "it is sent when the channel is freed");

	expected_client = 3;
	sv2_strat_drop_all();
	require_nothing_used();
}

static void check_open_disconnect(bool extended)
{
	uint8_t payload[512], target[32], *p = payload;
	unsigned int before;

	check_connection(1, false);
	memset(target, 0xff, sizeof(target));
	sv2_write_u32(&p, 99);
	sv2_write_str0_255(&p, "worker");
	sv2_write_f32(&p, 0);
	sv2_write_u256(&p, target);
	if (extended)
		sv2_write_u16(&p, 0);
	before = success_count;
	drop_during_open = true;
	send_request(extended ? SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL :
		     SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, payload, p - payload, false);
	drop_during_open = false;
	require(!sessions && !sv2_channels && !sv2_clients && success_count == before,
		"disconnect during authentication leaves no orphan session or channel");
}

static void check_protocol_validation(void)
{
	const uint32_t bad[] = {0x80000000, 0xbf800000, 0x7f800000, 0xff800000,
		0x7fc00000, 0x7f800001};
	struct sv2_client c = {0};
	struct sv2_setup_connection sc = {0};
	struct sv2_setup_connection_error err;
	uint8_t payload[512], *p, *reply, target[32];
	size_t len, rlen;
	unsigned int i;
	int traps;

	ckpool.version_mask = 0;
	sc.min_version = sc.max_version = 2;
	sc.flags = UINT32_MAX;
	require(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc), "encode flags");
	reply = handle_setup(&c, payload, len, &rlen);
	require(reply && !c.setup_ok && sv2_decode_setup_connection_error(reply + 6, rlen - 6, &err),
		"unsupported setup flags rejected");
	require(err.flags == (UINT32_MAX & ~SV2_FLAG_REQUIRES_STANDARD_JOBS), "all bad flags returned");
	free(reply);
	c.setup_ok = true;
	memset(target, 0xff, sizeof(target));
	traps = feenableexcept(FE_INVALID | FE_DIVBYZERO | FE_OVERFLOW);
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		p = payload;
		sv2_write_u32(&p, 1);
		sv2_write_str0_255(&p, "worker");
		sv2_write_u32(&p, bad[i]); /* Preserve signalling NaN bits without arithmetic. */
		sv2_write_u256(&p, target);
		reply = handle_open_standard(&c, payload, p - payload, &rlen);
		require(reply && reply[2] == SV2_MSG_OPEN_MINING_CHANNEL_ERROR, "bad standard hashrate");
		free(reply);
		sv2_write_u16(&p, 0);
		reply = handle_open_extended(&c, payload, p - payload, &rlen);
		require(reply && reply[2] == SV2_MSG_OPEN_MINING_CHANNEL_ERROR, "bad extended hashrate");
		free(reply);
		{
			struct sv2_client *live = client_get(1, true);
			uint8_t *frame;
			size_t flen;

			live->setup_ok = true;
			p = payload;
			sv2_write_u32(&p, 1);
			sv2_write_u32(&p, bad[i]);
			sv2_write_u256(&p, target);
			require(sv2_build_frame(SV2_CHANNEL_MSG_BIT, SV2_MSG_UPDATE_CHANNEL,
				payload, p - payload, &frame, &flen), "encode invalid update");
			reply = sv2_strat_handle_frame(1, frame, flen, &rlen);
			require(reply && reply[2] == SV2_MSG_UPDATE_CHANNEL_ERROR, "bad update hashrate");
			free(reply);
			free(frame);
			client_put(live);
			sv2_strat_drop_client(1);
		}
	}
	fedisableexcept(FE_INVALID | FE_DIVBYZERO | FE_OVERFLOW);
	if (traps)
		feenableexcept(traps);
	require(!sessions && !sv2_channels, "invalid opens create no sessions");
}

/* Exercise decoded wire identities before the session/user allocator. The
 * session stub deliberately accepts anything: invalid input must not reach it. */
static void check_worker_identities(void)
{
	/* The last two are fine over SV1 but not printable ASCII, which is all
	 * a STR0_255 may hold: invalid UTF-8 made the user stats unwritable */
	const char *bad[] = {"", ".", "_", ".worker", "_worker", "user/worker",
			     "user.r\xffg", "user.r\xc3\xa9g"};
	const char *good[] = {"user", "user.worker", "user_worker", "user.", "user_"};
	struct sv2_setup_connection setup = {0};
	uint8_t payload[512], target[32], *p;
	size_t len;
	unsigned int i, extended, calls = session_open_calls;

	require(workername_error(NULL) != NULL, "NULL identity rejected");
	require(!workername_error("user.r\xc3\xa9g"), "UTF-8 worker names still allowed over SV1");
	expected_client = 3;
	setup.min_version = setup.max_version = 2;
	require(sv2_encode_setup_connection(payload, sizeof(payload), &len, &setup), "identity setup");
	send_request(SV2_MSG_SETUP_CONNECTION, payload, len, true);
	memset(target, 0xff, sizeof(target));
	for (extended = 0; extended < 2; extended++) {
		for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
			struct sv2_open_channel_error err;
			struct sv2_client *c;
			uint8_t *frame, *reply;
			size_t flen, rlen;

			require(sv2_identity_error(bad[i]) != NULL, "invalid worker name rejected");
			p = payload;
			sv2_write_u32(&p, i + 1);
			sv2_write_str0_255(&p, bad[i]);
			sv2_write_f32(&p, 0);
			sv2_write_u256(&p, target);
			if (extended)
				sv2_write_u16(&p, 0);
			require(sv2_build_frame(0, extended ? SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL :
				SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, payload, p - payload, &frame, &flen),
				"invalid identity frame");
			reply = sv2_strat_handle_frame(expected_client, frame, flen, &rlen);
			require(reply && reply[2] == SV2_MSG_OPEN_MINING_CHANNEL_ERROR &&
				sv2_decode_open_channel_error(reply + SV2_FRAME_HEADER_LEN,
					rlen - SV2_FRAME_HEADER_LEN, &err), "identity error reply");
			require(err.request_id == i + 1 && !strcmp(err.error_code, "invalid-username"),
				"invalid identity returns request ID and error code");
			require(session_open_calls == calls && !sessions && !sv2_channels,
				"invalid identity never reaches session or user allocation");
			c = client_get(expected_client, false);
			require(c && c->next_channel_id == SV2_FIRST_CHANNEL_ID,
				"invalid identity consumes no channel IDs");
			client_put(c);
			free(reply);
			free(frame);
		}
	}
	/* The same connection can still open valid names after repeated errors. */
	for (extended = 0; extended < 2; extended++) {
		for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
			require(!workername_error(good[i]), "valid worker syntax preserved");
			p = payload;
			expected_request = i + 100;
			sv2_write_u32(&p, expected_request);
			sv2_write_str0_255(&p, good[i]);
			sv2_write_f32(&p, 0);
			sv2_write_u256(&p, target);
			if (extended)
				sv2_write_u16(&p, 0);
			send_request(extended ? SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL :
				SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, payload, p - payload, false);
		}
	}
	require(sessions == 10, "valid names create sessions");
	sv2_strat_drop_client(expected_client);
	require(!sessions && !sv2_channels, "identity test cleans up sessions");
}

static void check_batch_timer(void)
{
	struct sv2_channel *ch;

	check_connection(1, true);
	ch = channel_find_ref(1, SV2_FIRST_CHANNEL_ID);
	acknowledged_diff = 0;
	note_share_success(ch, UINT32_MAX, 100);
	flush_success_batch(ch);
	require(ack_last_seq == UINT32_MAX && ack_count == 1, "first sequence batch");
	note_share_success(ch, 0, 200);
	ch->batch_start.tv_sec -= 2;
	sv2_strat_flush_aged_shares();
	require(ack_last_seq == 0 && ack_count == 1 && acknowledged_diff == 300,
		"aged batch flushes independently and sequence wraps");
	require(!ch->batch_count && !ch->batch_shares_sum, "batch counters reset");
	note_share_success(ch, 9, 300);
	flush_success_batch(ch);
	note_share_success(ch, 8, 400);
	flush_success_batch(ch);
	require(ack_last_seq == 8 && ack_count == 1 && acknowledged_diff == 1000,
		"out of order worker completion reports its own batch");
	channel_put(ch);
	sv2_strat_drop_all();
}

/* Spec 5.1: BIP323 bits 5-28 roll freely, nothing else may change. */
static void check_version_rolling(void)
{
	const uint32_t base = 0x20000000;

	require(sv2_submit_version_ok(base | 0x1fffffe0, base, true), "all BIP323 bits roll");
	require(sv2_submit_version_ok(base | 0x00001fe0, base, true), "bits 5-12 roll");
	require(!sv2_submit_version_ok(base | 0x00000010, base, true), "bit 4 is fixed");
	require(!sv2_submit_version_ok(base ^ 0x20000000, base, true), "bit 29 is fixed");
	require(!sv2_submit_version_ok(base | 0x00002000, base, false), "no rolling is exact");
	require(sv2_submit_version_ok(base, base, false), "unrolled version accepted");
}

static unsigned int count_channels(int64_t client_id, bool standard)
{
	struct sv2_channel *ch, *tmp;
	unsigned int n = 0;

	mutex_lock(&sv2_lock);
	HASH_ITER(hh, sv2_channels, ch, tmp) {
		if (ch->client_id == client_id && ch->standard == standard)
			n++;
	}
	mutex_unlock(&sv2_lock);
	return n;
}

static void send_close(uint32_t channel_id)
{
	uint8_t payload[64], *p = payload;

	sv2_write_u32(&p, channel_id);
	sv2_write_str0_255(&p, "test");
	send_request(SV2_MSG_CLOSE_CHANNEL, payload, p - payload, false);
}

/* Spec 5.3.9: closing a group channel closes every channel in the group. */
static void check_close_group(void)
{
	ckpool.nonce1length = 4;
	ckpool.nonce2length = 8;
	check_connection(1, false);
	require(count_channels(1, true) == 4 && count_channels(1, false) == 4 &&
		sessions == 8, "four channels of each kind open");
	no_channels = 0;
	send_close(SV2_FIRST_CHANNEL_ID);
	require(count_channels(1, true) + count_channels(1, false) == 7 && sessions == 7,
		"single channel close");
	send_close(SV2_STANDARD_GROUP_ID);
	require(!count_channels(1, true) && count_channels(1, false) >= 3,
		"standard group closed, extended untouched");
	require(!no_channels, "channels still open");
	send_close(SV2_EXTENDED_GROUP_ID);
	require(!count_channels(1, false) && !sessions, "extended group closed");
	require(no_channels == 1, "no channels left");
	/* A close that closes nothing mustn't renew a connection's time to
	 * open a channel */
	send_close(SV2_EXTENDED_GROUP_ID);
	send_close(SV2_FIRST_CHANNEL_ID);
	require(no_channels == 1, "empty closes change nothing");
	sv2_strat_drop_all();
}

/* A passthrough's SV2 clients count against maxsubclients, however they
 * would be created, and stop counting once dropped */
static void check_passthrough_cap(void)
{
	const int64_t a = 7ll << 32, b = 8ll << 32;
	struct sv2_parent *p;

	ckpool.maxsubclients = 2;
	require(sv2_strat_note_client(a | 1, "192.0.2.1", 0) &&
		sv2_strat_note_client(a | 2, "192.0.2.1", 0), "two subclients");
	require(sv2_strat_note_client(a | 2, "192.0.2.1", 0), "one already there is no more");
	require(!sv2_strat_note_client(a | 3, "192.0.2.1", 0), "a third refused");
	require(!client_get(a | 3, true) && HASH_COUNT(sv2_clients) == 2,
		"nor created by a frame");
	require(sv2_strat_note_client(b | 1, "192.0.2.1", 0) &&
		sv2_strat_note_client(3, "192.0.2.1", 0), "other passthroughs and direct clients unaffected");
	sv2_strat_drop_client(a | 1);
	require(sv2_strat_note_client(a | 3, "192.0.2.1", 0), "room again after a drop");
	HASH_FIND_I64(sv2_parents, &(int64_t){7}, p);
	require(p && p->clients == 2, "counted");
	sv2_strat_drop_all();
	require(!sv2_parents, "nothing counted once all are dropped");
	ckpool.maxsubclients = 0;
}

/* Spec 5.3.1: a pool with no version mask must say so, as standard jobs
 * otherwise always permit rolling. */
static void check_fixed_version(void)
{
	const uint32_t masks[] = {0, 0x1fffe000};
	struct sv2_setup_connection_success ok;
	struct sv2_setup_connection sc = {0};
	uint32_t saved = ckpool.version_mask;
	uint8_t payload[512], *reply;
	size_t len, rlen;
	unsigned int i;

	sc.min_version = sc.max_version = 2;
	require(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc), "encode setup");
	for (i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
		struct sv2_client c = {0};

		ckpool.version_mask = masks[i];
		reply = handle_setup(&c, payload, len, &rlen);
		require(reply && c.setup_ok && reply[2] == SV2_MSG_SETUP_CONNECTION_SUCCESS &&
			sv2_decode_setup_connection_success(reply + 6, rlen - 6, &ok),
			"setup accepted");
		require(!!(ok.flags & SV2_FLAG_REQUIRES_FIXED_VERSION) == !masks[i],
			"fixed version advertised only without a mask");
		free(reply);
	}
	ckpool.version_mask = saved;
}

/* SetupConnection only counts once, so its flags can't change under channels */
static void check_repeat_setup(void)
{
	struct sv2_setup_connection sc = { .min_version = 2, .max_version = 2 };
	struct sv2_client c = {0};
	uint8_t payload[512], *reply;
	size_t len, rlen;

	require(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc), "encode setup");
	reply = handle_setup(&c, payload, len, &rlen);
	require(reply && c.setup_ok && !c.flags && reply[2] == SV2_MSG_SETUP_CONNECTION_SUCCESS,
		"first setup accepted");
	free(reply);
	sc.flags = SV2_FLAG_REQUIRES_STANDARD_JOBS;
	require(sv2_encode_setup_connection(payload, sizeof(payload), &len, &sc), "encode setup");
	rlen = 0;
	reply = handle_setup(&c, payload, len, &rlen);
	require(!reply && !rlen && c.setup_ok && !c.flags, "repeated setup ignored");
}

int main(void)
{
	const int lengths[][2] = {{4, 8}, {2, 2}, {8, 8}, {8, 2}};
	unsigned int i;

	for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
		ckpool.nonce1length = lengths[i][0];
		ckpool.nonce2length = lengths[i][1];
		check_connection(1, false);
		check_connection(2, true);
		sv2_strat_drop_all();
		require(!sessions, "all sessions closed");
	}
	check_job_targets(false);
	check_job_targets(true);
	check_custom_validation();
	check_admission_limits();
	check_source_limits();
	check_deferred_opens();
	check_channel_indexes();
	check_close_idle();
	check_open_disconnect(false);
	check_open_disconnect(true);
	check_protocol_validation();
	check_batch_timer();
	check_worker_identities();
	check_version_rolling();
	check_fixed_version();
	check_repeat_setup();
	check_close_group();
	check_passthrough_cap();
	puts("sv2_groups: all OK");
	return 0;
}

/* Unrelated share/JD entry points must not be reached by channel opens. */
bool stratifier_queue_share_work(bool __maybe_unused is_sv2, void __maybe_unused *payload)
{
	require(!queued_share, "one queued test share");
	queued_share = payload;
	return true;
}

bool stratifier_sv2_account_share(int64_t __maybe_unused instance_id, int64_t __maybe_unused workbase_id,
				  const unsigned char __maybe_unused hash[32], double __maybe_unused sdiff,
				  double __maybe_unused job_diff,
				  char __maybe_unused *errbuf, size_t __maybe_unused errbufsz,
				  bool __maybe_unused *network_diff_met)
{
	require(false, "unexpected stratifier_sv2_account_share");
	return 0;
}

void stratifier_sv2_set_diff(int64_t __maybe_unused instance_id, double __maybe_unused diff)
{
	require(false, "unexpected stratifier_sv2_set_diff");
}

bool stratifier_sv2_submit_block_bin(const unsigned char __maybe_unused *block, size_t __maybe_unused block_len,
				     int64_t __maybe_unused instance_id, const char __maybe_unused *workername_opt)
{
	require(false, "unexpected stratifier_sv2_submit_block_bin");
	return 0;
}

bool stratifier_sv2_submit_share(int64_t __maybe_unused instance_id, int64_t __maybe_unused workbase_id,
				 uint32_t __maybe_unused ntime, uint32_t __maybe_unused nonce, uint32_t __maybe_unused version,
				 const char __maybe_unused *nonce2hex, double __maybe_unused job_diff,
				 char __maybe_unused *errbuf, size_t __maybe_unused errbufsz, double __maybe_unused *sdiff_out)
{
	accounted_diff = job_diff;
	return true;
}

bool stratifier_sv2_tip_for_jd(uint32_t __maybe_unused *version_out, uint32_t __maybe_unused *ntime_out,
			       uint32_t __maybe_unused *nbits_out, uint8_t __maybe_unused prevhash_header[32])
{
	return false; /* No tip known, so every update is a tip change */
}

int sv2_jd_client_count(void)
{
	require(false, "unexpected sv2_jd_client_count");
	return 0;
}

void sv2_jd_on_tip_change(void)
{
	require(!sv2_lock_held(), "tip change without sv2_lock");
	tip_changes++;
}

bool sv2_jd_rebuild_solved_block(const uint8_t __maybe_unused *token, uint8_t __maybe_unused token_len,
				 const uint8_t __maybe_unused *extranonce, uint8_t __maybe_unused extranonce_len,
				 uint32_t __maybe_unused version, uint32_t __maybe_unused ntime, uint32_t __maybe_unused nonce,
				 uint32_t __maybe_unused nbits, const uint8_t __maybe_unused prev_hash[32],
				 uint8_t __maybe_unused **block_out, size_t __maybe_unused *block_len)
{
	require(false, "unexpected sv2_jd_rebuild_solved_block");
	return 0;
}

bool sv2_jd_token_is_declared(const uint8_t __maybe_unused *token, uint8_t __maybe_unused token_len)
{
	return custom_test;
}

bool sv2_jd_token_outputs_fund_payout(const uint8_t __maybe_unused *token, uint8_t __maybe_unused token_len,
				      const uint8_t __maybe_unused *outputs, uint16_t __maybe_unused outputs_len)
{
	return custom_test;
}


bool stratifier_sv2_custom_tip(uint8_t __maybe_unused prev[32], uint32_t __maybe_unused *nbits,
				uint32_t __maybe_unused *mintime, int __maybe_unused *height,
				int64_t __maybe_unused *wb_id)
{
	memset(prev, 0x12, 32);
	*nbits = 0x17021ec5;
	*mintime = time(NULL) - 60;
	*height = 700000;
	*wb_id = 1000;
	return custom_test;
}

bool sv2_jd_custom_matches(const struct sv2_set_custom_mining_job __maybe_unused *req,
			  uint8_t __maybe_unused hole)
{
	return custom_test;
}

/* jd_lock is taken in these, so sv2_lock must never be held calling them */
static bool sv2_lock_held(void)
{
	ensure_lock();
	if (pthread_mutex_trylock(&sv2_lock.mutex))
		return true;
	pthread_mutex_unlock(&sv2_lock.mutex);
	return false;
}

bool sv2_jd_pin_token(const uint8_t __maybe_unused *token, uint8_t __maybe_unused len)
{
	require(!sv2_lock_held(), "token pinned without sv2_lock");
	if (custom_test)
		token_pins++;
	return custom_test;
}

void sv2_jd_unpin_token(const uint8_t __maybe_unused *token, uint8_t __maybe_unused len)
{
	require(!sv2_lock_held(), "token unpinned without sv2_lock");
	token_unpins++;
}
