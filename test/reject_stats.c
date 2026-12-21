/*
 * Copyright 2026 Con Kolivas
 *
 * Reproduce huge rejected-difficulty batches and totals without a live miner,
 * and cap rejects at the highest assigned difficulty met by an accepted share.
 */
#include "config.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

#include "../src/stratifier.c"

/* Freeing a proxy can free workbases, of which these have none */
ckpool_t ckpool;
#ifdef HAVE_CAPNP
void mining_block_template_destroy(mining_block_template __maybe_unused *t) { abort(); }
#endif
void yyjson_mut_doc_free(yyjson_mut_doc __maybe_unused *doc) { abort(); }

static void test_client_rejects(void)
{
	stratum_instance_t client = {0}, other = {0}, highdiff = {0}, sv2 = {0};
	worker_instance_t worker = {0};
	pool_stats_t stats = {0};
	int i;

	client.start_diff = 1024;
	client.worker_instance = &worker;
	client.diff = client.suggest_diff = 1000000000000000000LL;
	for (i = 0; i < 20; i++)
		account_client_share(&stats, &client, client.diff, false);
	assert(stats.unaccounted_rejects == 20 * 1024);
	assert(!client.max_accepted_diff);
	assert(!stats.unaccounted_shares && !stats.unaccounted_diff_shares);

	/* A timestamp set by stale work must not unlock suggested difficulty. */
	client.first_share.tv_sec = 1;
	account_client_share(&stats, &client, client.diff, false);
	assert(stats.unaccounted_rejects == 21 * 1024);
	assert(!client.max_accepted_diff);

	/* Accept normal work, then suggest an enormous diff and submit rejects. */
	client.diff = 4096;
	account_client_share(&stats, &client, client.diff, true);
	assert(client.max_accepted_diff == 4096);
	assert(stats.unaccounted_shares == 1 && stats.unaccounted_diff_shares == 4096);
	client.diff = client.suggest_diff = 1000000000000000000LL;
	for (i = 0; i < 20; i++)
		account_client_share(&stats, &client, client.diff, false);
	assert(stats.unaccounted_rejects == 21 * 1024 + 20 * 4096);
	assert(client.max_accepted_diff == 4096);

	/* A lucky high PoW diff does not prove the higher assigned difficulty. */
	client.best_diff = 1e18;
	account_client_share(&stats, &client, client.diff, false);
	assert(stats.unaccounted_rejects == 21 * 1024 + 21 * 4096);

	/* Lower job difficulty is counted as-is, including old-diff submissions. */
	stats.unaccounted_rejects = 0;
	account_client_share(&stats, &client, 512, false);
	assert(stats.unaccounted_rejects == 512);

	/* Only acceptance at a higher assigned diff raises the cap. */
	account_client_share(&stats, &client, 8192, true);
	assert(client.max_accepted_diff == 8192);
	assert(stats.unaccounted_shares == 2 && stats.unaccounted_diff_shares == 12288);
	account_client_share(&stats, &client, 1e18, false);
	assert(stats.unaccounted_rejects == 512 + 8192);
	account_client_share(&stats, &client, 256, true);
	assert(client.max_accepted_diff == 8192);
	assert(stats.unaccounted_shares == 3 && stats.unaccounted_diff_shares == 12544);

	/* Pool stats resets must not erase this connection's accepted history. */
	memset(&stats, 0, sizeof(stats));
	account_client_share(&stats, &client, 16384, false);
	assert(stats.unaccounted_rejects == 8192);

	/* Another connection, even for the same worker, starts unproven. */
	other.start_diff = 1024;
	other.worker_instance = &worker;
	account_client_share(&stats, &other, 1e18, false);
	assert(stats.unaccounted_rejects == 8192 + 1024);
	assert(!other.max_accepted_diff);
	account_client_share(&stats, &other, 256, true);
	account_client_share(&stats, &other, 1e18, false);
	assert(stats.unaccounted_rejects == 8192 + 1024 + 256);

	/* Preserve each port's initial difficulty, not just global startdiff. */
	highdiff.start_diff = 1000000;
	stats.unaccounted_rejects = 0;
	account_client_share(&stats, &highdiff, 1e18, false);
	assert(stats.unaccounted_rejects == 1000000);

	/* SV2 negotiated difficulty obeys the same cap, including after a share. */
	sv2.start_diff = 1024;
	sv2.sv2 = true;
	sv2.diff = 1000000000000000LL;
	stats.unaccounted_rejects = 0;
	account_client_share(&stats, &sv2, sv2.diff, false);
	assert(stats.unaccounted_rejects == 1024);
	account_client_share(&stats, &sv2, 2048, true);
	account_client_share(&stats, &sv2, sv2.diff, false);
	assert(stats.unaccounted_rejects == 1024 + 2048);

	/* Even a client that has proved enormous difficulty cannot overflow. */
	account_client_share(&stats, &client, 1e18, true);
	for (i = 0; i < 20; i++)
		account_client_share(&stats, &client, 1e18, false);
	assert(stats.unaccounted_rejects == INT64_MAX);
}

#ifdef HAVE_SV2
static void test_queued_custom_tip(void)
{
	sdata_t sdata = {0};
	workbase_t wb = {0};
	int64_t queued_job = 100;

	cklock_init(&sdata.workbase_lock);
	sdata.current_workbase = &wb;
	sdata.blockchange_id = wb.id = queued_job;
	assert(sv2_custom_job_current(&sdata, queued_job));
	/* A fee update while queued preserves validity. A new tip does not. */
	wb.id++;
	assert(sv2_custom_job_current(&sdata, queued_job));
	sdata.blockchange_id = ++wb.id;
	assert(!sv2_custom_job_current(&sdata, queued_job));
	assert(sv2_custom_job_current(&sdata, wb.id));
	assert(!sv2_custom_job_current(&sdata, 0));
	assert(!sv2_custom_job_current(&sdata, wb.id + 1));
	sdata.current_workbase = NULL;
	assert(!sv2_custom_job_current(&sdata, wb.id));
	cklock_destroy(&sdata.workbase_lock);
}
#endif

/* A reaped parent outlives its reaped subproxies, which refer to it */
static void test_proxy_graveyard(void)
{
	proxy_t *parent = ckzalloc(sizeof(*parent));
	proxy_t *sub = ckzalloc(sizeof(*sub));
	sdata_t sd = {0};
	time_t now = time(NULL);

	parent->parent = sub->parent = parent;
	sub->subid = 1;
	parent->buried_subs = 1;
	/* A client bound to the subproxy as it was reaped keeps it */
	sub->bound_clients = 1;
	bury_proxy(&sd, sub, now - PROXY_BURY_SECS);
	bury_proxy(&sd, parent, now - PROXY_BURY_SECS);
	free_buried_proxies(&sd, now);
	assert(sd.graveyard == sub && sub->next == parent && !parent->next);
	sub->bound_clients = 0;
	free_buried_proxies(&sd, now);
	assert(!sd.graveyard);
}

/* A worker given to a user found before it was buried goes with it */
static void test_buried_user_workers(void)
{
	user_instance_t *user = ckzalloc(sizeof(*user));
	sdata_t sd = {0};

	cklock_init(&sd.instance_lock);
	__create_worker(user, "user.worker");
	__create_worker(user, "user.other");
	user->buried = true;
	user->buried_at = time(NULL) - RECORD_BURY_SECS;
	sd.dead_users = user;
	free_buried_records(&sd);
	assert(!sd.dead_users);
}

/* An authorise queued behind one that failed once its client had a user, as
 * when both arrive in one read, must not have it added to a user again */
static void test_queued_authorise(void)
{
	stratum_instance_t *client = ckzalloc(sizeof(*client));
	user_instance_t user = {0};
	sdata_t sd = {0};

	cklock_init(&sd.instance_lock);
	client->id = 42;
	HASH_ADD_I64(sd.stratum_instances, id, client);
	assert(preauth_ref_instance_by_id(&sd, 42) == client);
	assert(client->authorising && client->ref == 1);
	/* A user mismatch on a userproxy, or a throttled user */
	client->user_instance = &user;
	DL_APPEND2(user.clients, client, user_prev, user_next);
	client->reject = 3;
	client->authorising = false;
	assert(!preauth_ref_instance_by_id(&sd, 42));
	assert(!client->authorising && client->ref == 1);
	/* No user could be made for it */
	client->user_instance = NULL;
	assert(!preauth_ref_instance_by_id(&sd, 42));
	/* On a user however its authorise failed */
	client->reject = 0;
	client->user_instance = &user;
	assert(!preauth_ref_instance_by_id(&sd, 42));
	assert(user.clients == client && !client->user_next);
	HASH_DEL(sd.stratum_instances, client);
	free(client);
	cklock_destroy(&sd.instance_lock);
}

/* A diff change applies from the next workbase, so a share on the current one
 * is still held to the old diff, whether the stratifier numbers workbases or a
 * proxy's upstream does */
static void test_diff_change_job(void)
{
	sdata_t sd = {0};
	int64_t current = 19;

	/* The stratifier's workbase_id is the next one's */
	ckpool.proxy = false;
	sd.workbase_id = current + 1;
	assert(current < next_workbase_id(&sd));
	assert(!(current + 1 < next_workbase_id(&sd)));
	/* A proxy's is the latest one's, received from upstream */
	ckpool.proxy = true;
	sd.workbase_id = current;
	assert(current < next_workbase_id(&sd));
	assert(!(current + 1 < next_workbase_id(&sd)));
	ckpool.proxy = false;
}

/* Each job keeps the diff the client had when it was made */
static void test_job_diffs(void)
{
	stratum_instance_t client = {0};
	sdata_t sd = {0};
	int i;

	ckpool.sdata = client.sdata = &sd;
	mutex_init(&sd.diff_lock);
	sd.workbase_id = 20;
	init_client_diff(&client, 42);
	assert(client.diff == 42 && client_job_diff(&client, 19) == 42);

	/* Only the last change before the next job counts */
	set_client_diff(&client, 1000);
	set_client_diff(&client, 100);
	assert(client.diff == 100 && client.diff_changed == 2);
	assert(client_job_diff(&client, 19) == 42);
	assert(client_job_diff(&client, 20) == 100);
	sd.workbase_id = 25;
	set_client_diff(&client, 500);
	assert(client_job_diff(&client, 19) == 42);
	assert(client_job_diff(&client, 24) == 100);
	assert(client_job_diff(&client, 25) == 500);

	/* The oldest are forgotten */
	for (i = 1; i <= DIFF_CHANGES; i++) {
		sd.workbase_id = 25 + i;
		set_client_diff(&client, 500 + i);
	}
	assert(client.diff_changed == DIFF_CHANGES);
	assert(client_job_diff(&client, 25) == INT64_MAX);
	assert(client_job_diff(&client, 26) == 501);
	assert(client_job_diff(&client, 25 + DIFF_CHANGES) == 500 + DIFF_CHANGES);
	ckpool.sdata = NULL;
}

#ifdef HAVE_SV2
/* Shares on custom jobs are kept while their block is current, however soon
 * the workbase they were set on goes */
static void test_age_shares(void)
{
	sdata_t sd = {0};
	uchar hash[3][32] = {{1}, {2}, {3}};

	mutex_init(&sd.share_lock);
	cklock_init(&sd.workbase_lock);
	sd.blockchange_id = 20;
	assert(new_share(&sd, hash[0], 20, false));
	assert(new_share(&sd, hash[1], 20, true));
	assert(new_share(&sd, hash[2], 19, true));
	assert(!new_share(&sd, hash[0], 21, false) && !new_share(&sd, hash[1], 21, true));
	age_share_hashtable(&sd, 19);
	age_share_hashtable(&sd, 20);
	assert(HASH_COUNT(sd.shares) == 1 && !new_share(&sd, hash[1], 21, true));
	/* The next block has none of their workbases left */
	sd.blockchange_id = 22;
	purge_share_hashtable(&sd);
	assert(!sd.shares);
	cklock_destroy(&sd.workbase_lock);
}
#endif

int main(void)
{
	int64_t pending = 0, total = 0;
	int i;

	test_client_rejects();
#ifdef HAVE_SV2
	test_queued_custom_tip();
	test_age_shares();
#endif
	assert(add_reject_diff(100, 42) == 142);
	assert(add_reject_diff(100, 42.5) == 142);
	assert(add_reject_diff(100, 0) == 100);
	assert(add_reject_diff(100, -1) == 100);
	assert(add_reject_diff(100, NAN) == 100);
	assert(add_reject_diff(100, INFINITY) == INT64_MAX);
	assert(add_reject_diff(0, 0x1p63) == INT64_MAX);
	assert(add_reject_diff(0, nextafter(0x1p63, 0)) == INT64_MAX - 1023);
	assert(add_reject_diff(INT64_MAX, 1) == INT64_MAX);
	assert(add_reject_diff(INT64_MAX - 1, 1) == INT64_MAX);
	assert(add_reject_diff(INT64_MAX - 1, 2) == INT64_MAX);
	assert(add_rejects(INT64_MAX - 1, 0) == INT64_MAX - 1);
	assert(add_rejects(0, INT64_MAX) == INT64_MAX);
	assert(add_rejects(INT64_MAX, INT64_MAX) == INT64_MAX);
	assert(add_rejects(0, -1) == 0);
	assert(add_rejects(INT64_MIN, 42) == 42);

	/* Many rejections within one stats interval. */
	for (i = 0; i < 20; i++)
		pending = add_reject_diff(pending, 1e18);
	assert(pending == INT64_MAX);

	/* The same submissions spread across stats intervals. */
	for (i = 0; i < 20; i++) {
		pending = add_reject_diff(0, 1e18);
		total = add_rejects(total, pending);
	}
	assert(total == INT64_MAX);
	assert(add_rejects(total, 0) == INT64_MAX);

	/* A block reset starts a fresh counter. */
	total = 0;
	assert(add_rejects(total, 42) == 42);
	test_proxy_graveyard();
	test_buried_user_workers();
	test_queued_authorise();
	test_diff_change_job();
	test_job_diffs();
	puts("reject_stats: all OK");
	return 0;
}
