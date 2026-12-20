/*
 * Copyright 2026 Con Kolivas
 *
 * Control socket API handlers that walk a user's clients by worker name. A
 * client is on its user's list before its workername is set, and a userproxy
 * client authorising as another user never gets one, so the walk must skip
 * clients without one rather than compare a NULL name.
 *
 * Also the per user stats files: a write yyjson refuses must leave the file
 * alone instead of crashing, and a worker name that is not valid UTF-8 or a
 * stat that is not finite must still give a file that reads back, as must
 * pool.status. A username cut to fit must not split a UTF-8 sequence.
 */
#include "config.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/stratifier.c"

ckpool_t ckpool;

/* As in ckpool.c, which has main() and so is not linked */
bool yyjson_obj_get_string(char **store, yyjson_val *val, const char *res)
{
	yyjson_val *entry = yyjson_obj_get(val, res);

	*store = NULL;
	if (!yyjson_is_str(entry))
		return false;
	*store = strdup(yyjson_get_str(entry));
	return true;
}

/* Also from ckpool.c, for read_userstats */
bool yyjson_obj_get_int64(int64_t *store, yyjson_val *val, const char *res)
{
	yyjson_val *entry = yyjson_obj_get(val, res);

	if (!yyjson_is_int(entry))
		return false;
	*store = yyjson_get_sint(entry);
	return true;
}

bool yyjson_obj_get_int(int *store, yyjson_val *val, const char *res)
{
	yyjson_val *entry = yyjson_obj_get(val, res);

	if (!yyjson_is_int(entry))
		return false;
	*store = yyjson_get_sint(entry);
	return true;
}

bool yyjson_obj_get_double(double *store, yyjson_val *val, const char *res)
{
	yyjson_val *entry = yyjson_obj_get(val, res);

	if (!yyjson_is_num(entry))
		return false;
	*store = yyjson_get_num(entry);
	return true;
}

/* Run handler on arg and return the parsed reply root; *rdoc for freeing */
static yyjson_val *call(void (*handler)(sdata_t *, const char *, int *), sdata_t *sd,
			const char *arg, yyjson_doc **rdoc)
{
	int sv[2];
	char *buf;

	assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	handler(sd, arg, &sv[0]);
	close(sv[0]);
	buf = recv_unix_msg_tmo(sv[1], 1);
	close(sv[1]);
	assert(buf);
	*rdoc = yyjson_read(buf, strlen(buf), 0);
	assert(*rdoc);
	free(buf);
	return yyjson_doc_get_root(*rdoc);
}

static void test_worker_walks(void)
{
	stratum_instance_t pending = {0}, named = {0}, other = {0};
	const char *arg = "{\"worker\":\"bc1qtest.rig1\"}";
	yyjson_val *root, *arr;
	user_instance_t *user;
	yyjson_doc *rdoc;
	sdata_t sd = {0};

	cklock_init(&sd.instance_lock);
	user = get_user(&sd, "bc1qtest");
	assert(user);

	/* Linked by generate_user(), workername not yet set */
	pending.id = 1;
	pending.user_instance = user;
	DL_APPEND2(user->clients, &pending, user_prev, user_next);
	named.id = 2;
	named.user_instance = user;
	named.workername = strdup("bc1qtest.rig1");
	DL_APPEND2(user->clients, &named, user_prev, user_next);
	other.id = 3;
	other.user_instance = user;
	other.workername = strdup("bc1qtest.rig2");
	DL_APPEND2(user->clients, &other, user_prev, user_next);

	root = call(workerclients, &sd, arg, &rdoc);
	arr = yyjson_obj_get(root, "clients");
	assert(yyjson_arr_size(arr) == 1);
	assert(yyjson_get_sint(yyjson_arr_get_first(arr)) == 2);
	yyjson_doc_free(rdoc);

	root = call(worker_clientinfo, &sd, arg, &rdoc);
	arr = yyjson_obj_get(root, "clients");
	assert(yyjson_arr_size(arr) == 1);
	assert(yyjson_get_sint(yyjson_obj_get(yyjson_arr_get_first(arr), "id")) == 2);
	yyjson_doc_free(rdoc);

	free(named.workername);
	free(other.workername);
	cklock_destroy(&sd.instance_lock);
}

static char *read_all(const char *path)
{
	static char buf[4096];
	FILE *fp = fopen(path, "re");
	size_t n;

	assert(fp);
	n = fread(buf, 1, sizeof(buf) - 1, fp);
	fclose(fp);
	buf[n] = '\0';
	return buf;
}

static void test_stats_files(void)
{
	char dir[] = "/tmp/ckpool-statsXXXXXX", *fname, *path, *s;
	log_entry_t *entries = NULL;
	yyjson_mut_val *workers;
	yyjson_mut_doc *doc;
	user_instance_t *user;
	yyjson_doc *rdoc;
	yyjson_val *root, *worker;
	sdata_t sd = {0};
	FILE *fp;

	assert(mkdtemp(dir));
	ASPRINTF(&path, "%s/users", dir);
	assert(!mkdir(path, 0700));
	free(path);
	ASPRINTF(&ckpool.logdir, "%s/", dir);

	/* A failed write must not truncate the last stats, then crash */
	ASPRINTF(&path, "%s/users/bc1qold", dir);
	fp = fopen(path, "we");
	assert(fp);
	fputs("{\"bestshare\": 5.0}\n", fp);
	fclose(fp);
	fname = strdup(path);
	s = NULL;
	add_log_entry(&entries, &fname, &s);
	assert(!entries && !fname);
	dump_log_entries(&entries);
	assert(!strcmp(read_all(path), "{\"bestshare\": 5.0}\n"));
	free(path);

	/* As statsupdate builds it, with a name and stats yyjson refuses by
	 * default */
	doc = yyjson_mut_pack("{ss,sf}", "hashrate1m", "0", "bestshare", (double)INFINITY);
	workers = yyjson_mut_arr(doc);
	yyjson_mut_obj_add(yyjson_mut_doc_get_root(doc), yyjson_mut_strcpy(doc, "worker"), workers);
	yyjson_mut_arr_append(workers, yyjson_mut_pack_val(doc, "{ss,sf}",
		"workername", "bc1qtest.r\xffg", "bestshare", (double)NAN));
	assert(!yyjson_mut_write(doc, YYJSON_WRITE_PRETTY, NULL));
	s = yyjson_mut_write(doc, YYJSON_WRITE_PRETTY | YYJSON_WRITE_NEWLINE_AT_END |
			     STATS_WRITE_FLAGS, NULL);
	assert(s);
	yyjson_mut_doc_free(doc);
	ASPRINTF(&fname, "%s/users/bc1qtest", dir);
	path = strdup(fname);
	add_log_entry(&entries, &fname, &s);
	dump_log_entries(&entries);

	/* Valid JSON, the bad byte as U+FFFD and the stats as null */
	rdoc = yyjson_read(read_all(path), strlen(read_all(path)), 0);
	assert(rdoc);
	root = yyjson_doc_get_root(rdoc);
	assert(yyjson_is_null(yyjson_obj_get(root, "bestshare")));
	worker = yyjson_arr_get_first(yyjson_obj_get(root, "worker"));
	assert(!strcmp(yyjson_get_str(yyjson_obj_get(worker, "workername")),
		       "bc1qtest.r\xef\xbf\xbdg"));
	assert(yyjson_is_null(yyjson_obj_get(worker, "bestshare")));
	yyjson_doc_free(rdoc);

	/* And ckpool reads it back at startup */
	cklock_init(&sd.instance_lock);
	read_userstats(&sd, 0);
	HASH_FIND_STR(sd.user_instances, "bc1qtest", user);
	assert(user && user->best_diff == 0);
	HASH_FIND_STR(sd.user_instances, "bc1qold", user);
	assert(user && user->best_diff == 5.0);
	cklock_destroy(&sd.instance_lock);

	unlink(path);
	free(path);
	ASPRINTF(&path, "%s/users/bc1qold", dir);
	unlink(path);
	free(path);
	ASPRINTF(&path, "%s/users", dir);
	rmdir(path);
	free(path);
	rmdir(dir);
	free(ckpool.logdir);
	ckpool.logdir = NULL;
}

static void test_pool_status(void)
{
	char path[] = "/tmp/ckpool-statusXXXXXX";
	yyjson_mut_doc *doc;
	int fd = mkstemp(path);
	FILE *fp;

	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp);
	doc = yyjson_mut_pack("{sf,sf}", "diff", 1.5, "SPS1m", (double)NAN);
	write_pool_status(fp, doc, YYJSON_WRITE_FP_TO_FIXED(1));
	doc = yyjson_mut_pack("{sf}", "bestshare", (double)INFINITY);
	write_pool_status(fp, doc, 0);
	fclose(fp);
	assert(!strcmp(read_all(path), "{\"diff\":1.5,\"SPS1m\":null}\n{\"bestshare\":null}\n"));
	unlink(path);
}

static void test_username_truncation(void)
{
	char name[200], ascii[] = "abcdef", one[] = "a\xc3\xa9", three[] = "\xe2\x82\xac";
	user_instance_t *user;
	sdata_t sd = {0};
	int i;

	/* At a boundary, inside a 2 byte and inside a 3 byte sequence */
	utf8_truncate(ascii, 3);
	assert(!strcmp(ascii, "abc"));
	utf8_truncate(one, 2);
	assert(!strcmp(one, "a"));
	utf8_truncate(three, 2);
	assert(!strcmp(three, ""));

	/* 1 + 2 * 70 bytes: byte 127 starts a \xc3\xa9 so the cut is clean,
	 * while without the leading u it is the second byte of one */
	name[0] = 'u';
	for (i = 0; i < 70; i++)
		memcpy(name + 1 + i * 2, "\xc3\xa9", 2);
	name[141] = '\0';
	cklock_init(&sd.instance_lock);
	user = get_user(&sd, name);
	assert(user && strlen(user->username) == 127);
	assert(!memcmp(user->username, name, 127));
	assert(get_user(&sd, name + 1) && strlen(get_user(&sd, name + 1)->username) == 126);
	assert(user == get_user(&sd, name));
	cklock_destroy(&sd.instance_lock);
}

int main(void)
{
	test_worker_walks();
	test_stats_files();
	test_pool_status();
	test_username_truncation();
	printf("api_handlers: all checks passed\n");
	return 0;
}
