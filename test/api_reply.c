/* Control socket API replies: every reply document, including the error ones
 * and a handler's failure to build one, must reach the client as one unix
 * message of valid JSON. */
#include "config.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "libckpool.h"
#include "yyjson.h"
#include "yyjson_util.h"

static int fails;

static void check(const int cond, const char *what)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", what);
		fails++;
	}
}

struct sender {
	yyjson_mut_doc *doc;
	int sockd;
};

/* Replies larger than the socket buffer need the receiver reading meanwhile */
static void *send_reply(void *arg)
{
	struct sender *sender = arg;

	send_api_yyresponse(sender->doc, sender->sockd);
	close(sender->sockd);
	return NULL;
}

/* Send doc as a reply and return the parsed root received for it, or NULL.
 * *rdoc must be freed by the caller. */
static yyjson_val *reply(yyjson_mut_doc *doc, yyjson_doc **rdoc, const char *what)
{
	struct sender sender;
	pthread_t pth;
	int sv[2];
	char *buf;

	*rdoc = NULL;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) {
		check(0, "socketpair");
		return NULL;
	}
	sender.doc = doc;
	sender.sockd = sv[0];
	pthread_create(&pth, NULL, send_reply, &sender);
	buf = recv_unix_msg_tmo(sv[1], 5);
	pthread_join(pth, NULL);
	close(sv[1]);
	check(buf != NULL, what);
	if (!buf)
		return NULL;
	*rdoc = yyjson_read(buf, strlen(buf), 0);
	check(*rdoc != NULL, what);
	free(buf);
	return *rdoc ? yyjson_doc_get_root(*rdoc) : NULL;
}

static const char *errstr(yyjson_val *root)
{
	return yyjson_get_str(yyjson_obj_get(root, "error"));
}

int main(void)
{
	yyjson_read_err err_val;
	yyjson_val *root;
	yyjson_doc *rdoc, *bad;
	const char *s;

	/* A built reply arrives intact */
	root = reply(yyjson_mut_pack("{si,ss,sf}", "workers", 3, "user", "bc1qexample",
				     "hashrate", 1.5e12), &rdoc, "poolstats style reply");
	check(root && yyjson_get_int(yyjson_obj_get(root, "workers")) == 3 &&
	      !strcmp(yyjson_get_str(yyjson_obj_get(root, "user")), "bc1qexample") &&
	      yyjson_get_real(yyjson_obj_get(root, "hashrate")) == 1.5e12, "reply contents");
	yyjson_doc_free(rdoc);

	/* An error reply carries its formatted message */
	root = reply(yyjson_errormsg("Proxy id %d:%d not found", 4, 2), &rdoc, "error reply");
	s = errstr(root);
	check(s && !strcmp(s, "Proxy id 4:2 not found"), "error message text");
	yyjson_doc_free(rdoc);

	/* As does a request argument that failed to parse, including none */
	bad = yyjson_read_opts((char *)"{\"id\":", 6, 0, NULL, &err_val);
	check(!bad, "truncated JSON fails to parse");
	root = reply(yyjson_encode_errormsg(&err_val), &rdoc, "parse error reply");
	s = errstr(root);
	check(s && strstr(s, "Failed to decode JSON at position") != NULL, "parse error text");
	yyjson_doc_free(rdoc);
	bad = yyjson_read_opts((char *)"", 0, 0, NULL, &err_val);
	check(!bad, "empty argument fails to parse");
	root = reply(yyjson_encode_errormsg(&err_val), &rdoc, "empty argument reply");
	check(errstr(root) != NULL, "empty argument error");
	yyjson_doc_free(rdoc);

	/* A handler that failed to build a reply still answers */
	root = reply(NULL, &rdoc, "reply to a NULL document");
	s = errstr(root);
	check(s && !strcmp(s, "Failed to create response"), "NULL document error");
	yyjson_doc_free(rdoc);

	/* Stats that are not finite and names that are not UTF-8 do not cost
	 * the reply */
	root = reply(yyjson_mut_pack("{sf,sf,ss}", "dsps1", NAN, "dsps5", INFINITY,
				     "worker", "bad\xff\xfename"), &rdoc, "non finite and non UTF-8");
	check(root && yyjson_is_null(yyjson_obj_get(root, "dsps1")) &&
	      yyjson_is_null(yyjson_obj_get(root, "dsps5")), "non finite stats as null");
	s = yyjson_get_str(yyjson_obj_get(root, "worker"));
	check(s && !strcmp(s, "bad\xef\xbf\xbd\xef\xbf\xbdname"), "invalid UTF-8 as U+FFFD");
	yyjson_doc_free(rdoc);

	/* A large reply, such as clients on a busy proxy, arrives whole */
	{
		yyjson_mut_doc *doc = yyjson_mut_doc_new(&ckyyalc);
		yyjson_mut_val *arr = yyjson_mut_arr(doc);
		int i;

		for (i = 0; i < 20000; i++)
			yyjson_mut_arr_append(arr, yyjson_mut_pack_val(doc, "{sI,ss}", "id",
					      (int64_t)i, "workername", "bc1qexample.worker"));
		yyjson_mut_doc_set_root(doc, arr);
		root = reply(doc, &rdoc, "large reply");
		check(root && yyjson_arr_size(root) == 20000, "large reply size");
		yyjson_doc_free(rdoc);
	}

	if (fails) {
		fprintf(stderr, "%d API reply checks failed\n", fails);
		return 1;
	}
	printf("api_reply: all checks passed\n");
	return 0;
}
