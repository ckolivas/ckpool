/* Copyright 2026 Con Kolivas */
#include "config.h"
#include <assert.h>
#include <stdio.h>
#include "../src/sv2_jdc.c"

ckpool_t ckpool;
void logmsg(int __maybe_unused level, const char __maybe_unused *fmt, ...) {}

#ifdef HAVE_CAPNP
void mining_block_template_destroy(mining_block_template __maybe_unused *t) {}
void mining_ipc_block_free(unsigned char *block) { free(block); }

static void check_missing_reply(void)
{
	struct sv2_jdc_tx txs[2] = {{0}};
	struct sv2_jdc_template t = {0};
	struct sv2_provide_missing_transactions req = {0};
	uint16_t positions[2] = {0, 1};
	size_t need;

	t.txns = 2;
	t.txn = txs;
	req.unknown_count = 2;
	req.unknown_tx_position_list = positions;
	txs[0].len = 100;
	txs[1].len = 200;
	assert(missing_reply_size(&t, &req, &need) && need == 312);
	positions[1] = 0;
	assert(!missing_reply_size(&t, &req, &need) && !need);
	positions[1] = 2;
	assert(!missing_reply_size(&t, &req, &need));
	positions[1] = 1;
	txs[0].len = SV2_MAX_TX_BYTES;
	txs[1].len = SV2_MAX_TX_BYTES - 12;
	assert(missing_reply_size(&t, &req, &need) && need == SV2_MAX_JD_PAYLOAD);
	txs[1].len++;
	assert(!missing_reply_size(&t, &req, &need));
}

static int builds, declares;

/* Builds are counted rather than run */
ckmsgq_t *create_ckmsgq(const char __maybe_unused *name, const void __maybe_unused *func)
{
	return ckzalloc(sizeof(ckmsgq_t));
}

bool _ckmsgq_add(ckmsgq_t __maybe_unused *ckmsgq, void *data, bool __maybe_unused head,
		 const char __maybe_unused *file, const char __maybe_unused *func,
		 const int __maybe_unused line)
{
	if (((struct jdc_build *)data)->declare_only)
		declares++;
	else
		builds++;
	free(data);
	return true;
}

bool sv2_proxy_jd_channel(int __maybe_unused proxy_id, struct sv2_jdc_channel __maybe_unused *out)
{
	return false;
}

bool sv2_proxy_set_custom_job(const struct sv2_jdc_custom_job __maybe_unused *cj)
{
	return false;
}

/* Feed a frame of msg_type with payload to the session's frame handler */
static void feed(uint8_t msg_type, const uint8_t *payload, size_t len)
{
	uint8_t *frame = NULL;
	size_t flen = 0;

	assert(sv2_build_frame(0, msg_type, payload, (uint32_t)len, &frame, &flen));
	sess_handle_frame(frame, flen);
	free(frame);
}

/* Only a token asked for is installed and starts a build */
static void check_token_requests(void)
{
	struct sv2_allocate_mining_job_token_success ok = {0};
	uint8_t outputs[1 + 8 + 1 + 22] = {1}, payload[512];
	size_t len;

	outputs[9] = 22;
	outputs[10] = 0x00;
	outputs[11] = 0x14;
	jdc_buildq = create_ckmsgq("tbuild", NULL);
	ok.mining_job_token_len = 4;
	ok.coinbase_tx_outputs = outputs;
	ok.coinbase_tx_outputs_len = sizeof(outputs);
	ok.request_id = 7;
	assert(sv2_encode_allocate_mining_job_token_success(payload, sizeof(payload), &len, &ok));
	feed(SV2_MSG_ALLOCATE_MINING_JOB_TOKEN_SUCCESS, payload, len);
	assert(!sess.have_token);
	sess.token_waiting = true;
	sess.token_request_id = 8;
	feed(SV2_MSG_ALLOCATE_MINING_JOB_TOKEN_SUCCESS, payload, len);
	assert(!sess.have_token);
	sess.token_request_id = 7;
	feed(SV2_MSG_ALLOCATE_MINING_JOB_TOKEN_SUCCESS, payload, len);
	assert(sess.have_token && !sess.token_waiting);
	sess.have_token = false;
	feed(SV2_MSG_ALLOCATE_MINING_JOB_TOKEN_SUCCESS, payload, len);
	assert(!sess.have_token);
	assert(builds == 1 && !declares);
	/* Tokens that follow use the template just built */
	for (len = 0; len < 10; len++) {
		size_t plen;

		sess.token_waiting = true;
		sess.token_request_id = ok.request_id = 10 + len;
		assert(sv2_encode_allocate_mining_job_token_success(payload, sizeof(payload),
								    &plen, &ok));
		feed(SV2_MSG_ALLOCATE_MINING_JOB_TOKEN_SUCCESS, payload, plen);
		assert(sess.have_token);
	}
	assert(builds == 1 && declares == 10);
	/* Until it's no longer fresh */
	jdc_last_build -= SV2_JDC_FRESH_SECS;
	sess.token_waiting = true;
	sess.token_request_id = ok.request_id;
	assert(sv2_encode_allocate_mining_job_token_success(payload, sizeof(payload), &len, &ok));
	feed(SV2_MSG_ALLOCATE_MINING_JOB_TOKEN_SUCCESS, payload, len);
	assert(builds == 2 && declares == 10);
	sess.have_token = false;
}

/* A pending declare's transactions are provided only so many times */
static void check_provide_limit(void)
{
	struct sv2_provide_missing_transactions req = {0};
	struct sv2_jdc_template *t = ckzalloc(sizeof(*t));
	struct sv2_jdc_tx tx = {0};
	uint16_t pos = 0;
	uint8_t payload[64];
	size_t len;
	int i;

	tx.len = 1;
	tx.raw = ckzalloc(1);
	t->txns = 1;
	t->txn = &tx;
	t->refcount = 1;
	sess.pending.live = true;
	sess.pending.request_id = 9;
	sess.pending.provided = 0;
	sess.pending.m.t = t;
	req.request_id = 9;
	req.unknown_count = 1;
	req.unknown_tx_position_list = &pos;
	assert(sv2_encode_provide_missing_transactions(payload, sizeof(payload), &len, &req));
	for (i = 0; i < SV2_JDC_MAX_PROVIDED + 2; i++)
		sess_provide_missing(payload, len);
	assert(sess.pending.provided == SV2_JDC_MAX_PROVIDED);
	sess.pending.live = false;
	sess.pending.m.t = NULL;
	free((void *)tx.raw);
	dealloc(t);
}

/* Sending gives up on a peer that stops reading, or has gone */
static void check_send_timeout(void)
{
	static const uint8_t buf[4 << 20];
	time_t start = time(NULL);
	int fds[2];

	assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
	assert(write_length_timeout(fds[0], buf, 64, 1) == 64);
	assert(write_length_timeout(fds[0], buf, sizeof(buf), 1) == -1);
	assert(time(NULL) - start < 10);
	close(fds[1]);
	assert(write_length_timeout(fds[0], buf, 64, 1) == -1);
	close(fds[0]);
}

static void *stale_sender(void __maybe_unused *arg)
{
	unsigned int i;

	for (i = 0; i < 10000; i++)
		assert(!sess_send(1, SV2_MSG_PUSH_SOLUTION, NULL, 0));
	return NULL;
}
#endif

int main(void)
{
#ifdef HAVE_CAPNP
	pthread_t sender;
	unsigned int i;

	check_missing_reply();
	ensure_lock();
	mutex_init(&sess.send_lock);
	check_token_requests();
	check_provide_limit();
	check_send_timeout();
	sess.generation = 2;
	/* A stale sender must not touch a replacement connection's Noise state. */
	sess.fd = 1;
	sess.noise = (sv2_noise_session_t *)(uintptr_t)1;
	assert(!sess_send(1, SV2_MSG_PUSH_SOLUTION, NULL, 0));
	sess.noise = NULL;
	sess.fd = -1;
	assert(!pthread_create(&sender, NULL, stale_sender, NULL));
	for (i = 0; i < 100; i++) {
		uint8_t authority[32] = {0};

		mutex_lock(&sess.send_lock);
		sess.noise = sv2_noise_client_session_new(authority);
		mutex_unlock(&sess.send_lock);
		sess_disconnect();
	}
	assert(!pthread_join(sender, NULL));
	assert(!sess.noise && sess.fd == -1 && !sess.ready);
#endif
	puts("sv2_jdc_session: all OK");
	return 0;
}
