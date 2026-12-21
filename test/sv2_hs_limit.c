/*
 * Copyright 2026 Con Kolivas
 *
 * Unit tests for the SV2 handshake rate limit (sv2_conn.c):
 *  - per-IP cap
 *  - unfinished handshakes don't keep other sources out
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

static void check_sources(void)
{
	char addr[64], source[INET6_ADDRSTRLEN];
	int i, granted;

	/* More sources than are remembered, all within one window */
	for (i = granted = 0; i < 70000; i++) {
		snprintf(addr, sizeof(addr), "172.%d.%d.%d", i >> 16, (i >> 8) & 255, i & 255);
		granted += sv2_handshake_allowed(addr);
	}
	expect(granted == 70000, "new sources are never refused for lack of room");
	for (i = granted = 1; i < 40; i++)
		granted += sv2_handshake_allowed(addr);
	expect(granted == 30, "a recent source is still limited after others were forgotten");

	for (i = granted = 0; i < 40; i++) {
		snprintf(addr, sizeof(addr), "2001:db8:1:2:%x::%x", i + 1, i);
		granted += sv2_handshake_allowed(addr);
	}
	expect(granted == 30, "IPv6 addresses in one /64 share a limit");
	expect(sv2_handshake_allowed("2001:db8:1:3::1"), "another IPv6 /64 has its own limit");

	for (i = granted = 0; i < 40; i++)
		granted += sv2_handshake_allowed("::ffff:192.0.2.1");
	expect(granted == 30 && !sv2_handshake_allowed("192.0.2.1"),
	       "an IPv4 mapped address shares its IPv4 address's limit");
	expect(sv2_handshake_allowed("::ffff:192.0.2.2"), "different IPv4 mapped addresses don't share a limit");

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
		if (!sv2_handshake_allowed("10.0.0.1")) {
			fprintf(stderr, "FAIL: handshake %d/30 for 10.0.0.1\n", i + 1);
			fails++;
			break;
		}
	}
	expect(i == 30, "30 handshakes for one IP succeed");
	expect(!sv2_handshake_allowed("10.0.0.1"),
	       "31st handshake for same IP is denied");

	/* Different IP still allowed. */
	expect(sv2_handshake_allowed("10.0.0.2"),
	       "different IP can still handshake");

	/* Handshakes left unfinished never use up what other sources have */
	{
		char addr[64];
		int granted = 0;

		for (i = 0; i < 2000; i++) {
			snprintf(addr, sizeof(addr), "10.1.%d.%d", i / 250, i % 250);
			granted += sv2_handshake_allowed(addr);
		}
		expect(granted == 2000, "any number of sources can handshake at once");
	}

	if (fails) {
		fprintf(stderr, "%d failure(s)\n", fails);
		return 1;
	}
	printf("All SV2 handshake limit tests passed\n");
	return 0;
}
