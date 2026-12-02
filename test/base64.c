/* Round trip and malformed input checks for bin2base64() / base642bin(),
 * which carry SV2 frames over the passthrough link. */
#include "config.h"

#include <fenv.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "libckpool.h"

static int fails;

static void check(const int cond, const char *what)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", what);
		fails++;
	}
}

static void vector(const char *plain, const char *enc)
{
	char *b64 = bin2base64((const uchar *)plain, strlen(plain));
	uchar *dec;
	size_t len;

	check(!strcmp(b64, enc), enc);
	dec = base642bin(enc, &len);
	check(dec && len == strlen(plain) && !memcmp(dec, plain, len), plain);
	free(b64);
	free(dec);
}

/* ckpool makes FE_INVALID fatal, so converting out of range values must not
 * raise it */
static void check_conversions(void)
{
	uchar target[32], easiest[32];

	feenableexcept(FE_DIVBYZERO | FE_INVALID);
	check(double_to_i64_sat(1e300) == INT64_MAX && double_to_i64_sat(-1e300) == INT64_MIN &&
	      double_to_i64_sat(9223372036854775808.0) == INT64_MAX &&
	      double_to_i64_sat(nan("")) == 0 && double_to_i64_sat(HUGE_VAL) == INT64_MAX &&
	      double_to_i64_sat(12345.9) == 12345, "saturating conversion");
	memset(easiest, 0xff, sizeof(easiest));
	target_from_diff(target, 1e-30);
	check(!memcmp(target, easiest, 32), "tiny diff gives the easiest target");
	target_from_diff(target, -5);
	check(!memcmp(target, easiest, 32), "negative diff gives the easiest target");
	target_from_diff(target, nan(""));
	check(!memcmp(target, easiest, 32), "NaN diff gives the easiest target");
	target_from_diff(target, 1);
	check(memcmp(target, easiest, 32), "diff 1 target");
	{
		char buf[16];

		suffix_string(nan(""), buf, sizeof(buf), 0);
		check(!strcmp(buf, "0"), "NaN suffix string");
		suffix_string(-5, buf, sizeof(buf), 0);
		check(!strcmp(buf, "0"), "negative suffix string");
		suffix_string(HUGE_VAL, buf, sizeof(buf), 3);
		suffix_string(1500, buf, sizeof(buf), 0);
		check(!strcmp(buf, "1.5K"), "suffix string");
	}
	fedisableexcept(FE_DIVBYZERO | FE_INVALID);
}

/* A peer sending a byte and then nothing must not hold a read forever */
static void check_read_timeout(void)
{
	char buf[8];
	time_t start;
	int sv[2];

	check(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv), "socketpair");
	check(write(sv[1], "x", 1) == 1, "write a byte");
	start = time(NULL);
	check(read_length_timeout(sv[0], buf, sizeof(buf), 1) == -1, "short read times out");
	check(time(NULL) - start <= 2, "within its timeout");
	check(write(sv[1], "1234567", 7) == 7, "write the rest");
	check(read_length_timeout(sv[0], buf, 7, 1) == 7 && !memcmp(buf, "1234567", 7),
	      "complete read");
	close(sv[0]);
	close(sv[1]);
}

/* An fd passed over a unix socket arrives as a working copy of it */
static void check_fd_passing(void)
{
	int sv[2], p[2], fd;
	char c = 0;

	check(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv), "socketpair");
	check(!pipe(p), "pipe");
	check(send_fd(p[1], sv[0]), "send fd");
	fd = get_fd(sv[1]);
	check(fd >= 0 && fd != p[1], "receive fd");
	check(fd >= 0 && write(fd, "z", 1) == 1, "write the received fd");
	check(read(p[0], &c, 1) == 1 && c == 'z', "through the original");
	if (fd >= 0)
		close(fd);
	check(get_fd(-1) == -1, "no socket, no fd");
	close(p[0]);
	close(p[1]);
	close(sv[0]);
	close(sv[1]);
}

int main(void)
{
	static const char *bad[] = { "", "A", "AB", "ABC", "A===", "=AAA", "AA=A",
				     "AB*D", "AAAA=AAA", "AAA=AAAA", NULL };
	uchar buf[1024], *dec;
	size_t len;
	int i, n;

	check_conversions();
	check_fd_passing();
	check_read_timeout();
	{
		char *b64 = http_base64("p\xc3\xa9\xff");

		check(!strcmp(b64, "cMOp/w=="), "http base64 of bytes above 0x7f");
		free(b64);
	}
	check(!workername_error("bcrt1qaddr.worker 1") && workername_error("user,pass") &&
	      workername_error("user\nx") && workername_error("user\x7f"),
	      "worker names");

	/* RFC 4648 test vectors */
	vector("f", "Zg==");
	vector("fo", "Zm8=");
	vector("foo", "Zm9v");
	vector("foob", "Zm9vYg==");
	vector("fooba", "Zm9vYmE=");
	vector("foobar", "Zm9vYmFy");

	/* Binary data including zero and high bytes at every length mod 3 */
	for (i = 0; i < (int)sizeof(buf); i++)
		buf[i] = (uchar)(i * 37 + 11);
	buf[0] = 0;
	buf[1] = 0xff;
	for (n = 1; n <= (int)sizeof(buf); n++) {
		char *b64 = bin2base64(buf, n);

		dec = base642bin(b64, &len);
		check(dec && len == (size_t)n && !memcmp(dec, buf, n), "binary round trip");
		free(b64);
		free(dec);
	}

	for (i = 0; bad[i]; i++) {
		dec = base642bin(bad[i], &len);
		check(!dec && !len, bad[i]);
		free(dec);
	}
	check(!base642bin(NULL, &len), "NULL input");

	if (fails)
		return 1;
	printf("base64: all checks passed\n");
	return 0;
}
