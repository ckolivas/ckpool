/*
 * Copyright 2026 Con Kolivas
 *
 * Control socket API handlers that walk a user's clients by worker name. A
 * client is on its user's list before its workername is set, and a userproxy
 * client authorising as another user never gets one, so the walk must skip
 * clients without one rather than compare a NULL name.
 */
#include "config.h"
#include <assert.h>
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

int main(void)
{
	test_worker_walks();
	printf("api_handlers: all checks passed\n");
	return 0;
}
