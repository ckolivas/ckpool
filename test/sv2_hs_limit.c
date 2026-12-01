/*
 * Copyright 2026 Con Kolivas
 *
 * Unit tests for SV2 handshake rate-limit reservation (sv2_conn.c):
 *  - per-IP cap is enforced atomically (try_reserve, not allow-then-note)
 *  - global in-flight cap
 *  - release frees a global slot
 *  - any number of sources can connect, without refusing new ones
 *  - IPv6 is limited by /64, and IPv4 mapped addresses as IPv4
 */

#include "config.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "libckpool.h"
#include "sv2_conn.h"

static int fails;

static void expect(bool cond, const char *msg)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", msg);
		fails++;
	} else {
		printf("ok: %s\n", msg);
	}
}

/* Reserve and release, so only the per-source limits apply */
static bool handshake(const char *addr)
{
	if (!sv2_handshake_try_reserve(addr))
		return false;
	sv2_handshake_release();
	return true;
}

static void check_sources(void)
{
	char addr[64], source[INET6_ADDRSTRLEN];
	int i, granted;

	/* More sources than are remembered, all within one window */
	for (i = granted = 0; i < 70000; i++) {
		snprintf(addr, sizeof(addr), "172.%d.%d.%d", i >> 16, (i >> 8) & 255, i & 255);
		granted += handshake(addr);
	}
	expect(granted == 70000, "new sources are never refused for lack of room");
	for (i = granted = 1; i < 40; i++)
		granted += handshake(addr);
	expect(granted == 30, "a recent source is still limited after others were forgotten");

	for (i = granted = 0; i < 40; i++) {
		snprintf(addr, sizeof(addr), "2001:db8:1:2:%x::%x", i + 1, i);
		granted += handshake(addr);
	}
	expect(granted == 30, "IPv6 addresses in one /64 share a limit");
	expect(handshake("2001:db8:1:3::1"), "another IPv6 /64 has its own limit");

	for (i = granted = 0; i < 40; i++)
		granted += handshake("::ffff:192.0.2.1");
	expect(granted == 30 && !handshake("192.0.2.1"),
	       "an IPv4 mapped address shares its IPv4 address's limit");
	expect(handshake("::ffff:192.0.2.2"), "different IPv4 mapped addresses don't share a limit");

	address_source(source, "not an address");
	expect(!strcmp(source, "not an address"), "anything else is its own source");
}

int main(void)
{
	int i;

	fails = 0;

	check_sources();

	/* Per-IP: SV2_HS_MAX_PER_MIN is 30 — first 30 succeed, 31st fails. */
	for (i = 0; i < 30; i++) {
		if (!sv2_handshake_try_reserve("10.0.0.1")) {
			fprintf(stderr, "FAIL: reserve %d/30 for 10.0.0.1\n", i + 1);
			fails++;
			break;
		}
	}
	expect(i == 30, "30 reserves for one IP succeed");
	expect(!sv2_handshake_try_reserve("10.0.0.1"),
	       "31st reserve for same IP is denied");

	/* Different IP still allowed (global not full at 30). */
	expect(sv2_handshake_try_reserve("10.0.0.2"),
	       "different IP can still reserve");

	/* Release one global slot; per-IP window for .1 is still full. */
	sv2_handshake_release();
	expect(!sv2_handshake_try_reserve("10.0.0.1"),
	       "release does not reset per-IP window count");

	/*
	 * After release: global inflight = 30 (29 residual from .1's 30
	 * reserves + 1 from .2, or equivalent). Fill to SV2_HS_MAX_GLOBAL
	 * (256) with distinct IPs, then the next must fail.
	 */
	{
		int held = 30;
		char addr[64];
		int n;

		for (n = 3; held < 256; n++) {
			snprintf(addr, sizeof(addr), "10.1.%d.%d", n / 250, n % 250);
			if (!sv2_handshake_try_reserve(addr)) {
				fprintf(stderr, "FAIL: reserve while filling global at held=%d addr=%s\n",
					held, addr);
				fails++;
				break;
			}
			held++;
		}
		expect(held == 256, "can fill global inflight to 256");
		expect(!sv2_handshake_try_reserve("10.9.9.9"),
		       "257th concurrent handshake denied by global cap");
	}

	/* One release allows one more global grant (new IP with fresh window). */
	sv2_handshake_release();
	expect(sv2_handshake_try_reserve("10.9.9.9"),
	       "after release, new IP can reserve under global cap");

	if (fails) {
		fprintf(stderr, "%d failure(s)\n", fails);
		return 1;
	}
	printf("All SV2 handshake limit tests passed\n");
	return 0;
}
