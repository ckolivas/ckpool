/* cmdarg() must never point past a received command. A message is allocated
 * at exactly its length plus terminator, so each command here is placed to
 * end at the edge of an inaccessible page: reading even one byte beyond it,
 * as a fixed offset past a bare command name used to, faults. */
#include "config.h"

#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "libckpool.h"

static int fails;
static char *page_end;

static void check(const int cond, const char *what)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", what);
		fails++;
	}
}

/* Copy msg with its terminator so the terminator is the last readable byte */
static const char *at_edge(const char *msg)
{
	size_t len = strlen(msg) + 1;

	return memcpy(page_end - len, msg, len);
}

static void arg(const char *msg, const char *cmd, const char *expected)
{
	const char *buf = at_edge(msg);
	const char *res;

	check(cmdmatch(buf, cmd), msg);
	res = cmdarg(buf, cmd);
	/* strlen walks the result to its end, as the handlers do */
	check(strlen(res) == strlen(expected) && !strcmp(res, expected), msg);
}

int main(void)
{
	static const char *cmds[] = { "getclient", "getuser", "getworker", "userclients",
		"workerclients", "getproxy", "setproxy", "proxyinfo", "ucinfo", "wcinfo" };
	long pagesize = sysconf(_SC_PAGESIZE);
	char *map;
	size_t i;

	map = mmap(NULL, pagesize * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (map == MAP_FAILED || mprotect(map + pagesize, pagesize, PROT_NONE)) {
		fprintf(stderr, "FAIL: could not set up a guard page\n");
		return 1;
	}
	page_end = map + pagesize;

	/* Every stratifier command that takes an argument, bare */
	for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
		arg(cmds[i], cmds[i], "");

	/* With an argument it is everything after the one separator */
	arg("proxyinfo {}", "proxyinfo", "{}");
	arg("getuser={\"user\":\"x\"}", "getuser", "{\"user\":\"x\"}");
	arg("ucinfo  {}", "ucinfo", " {}");
	/* Just the separator leaves an empty argument */
	arg("getproxy ", "getproxy", "");
	/* cmdmatch is case insensitive, and cmdarg follows it */
	arg("PROXYINFO {}", "proxyinfo", "{}");

	/* Called without cmdmatch first: no command, a message shorter than
	 * the command name, ending at the guard page, or another command */
	check(!strcmp(cmdarg(NULL, "proxyinfo"), ""), "NULL message");
	check(!strcmp(cmdarg(at_edge("pro"), "proxyinfo"), ""), "message shorter than command");
	check(!strcmp(cmdarg(at_edge(""), "proxyinfo"), ""), "empty message");
	check(!strcmp(cmdarg(at_edge("getuser {\"user\":\"x\"}"), "proxyinfo"), ""),
	      "a different command");

	if (fails) {
		fprintf(stderr, "%d cmdarg checks failed\n", fails);
		return 1;
	}
	printf("cmdarg: all checks passed\n");
	return 0;
}
