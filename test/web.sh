#!/bin/sh
# The ckproxy web interface's Python tests. The apply tests run the ckpool
# built here as ckproxy, restarting it the way systemd would.
for py in python3 python3.13 python3.12 python3.11 python3.10 python3.9; do
	if command -v "$py" >/dev/null 2>&1 &&
	   "$py" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
		PYTHON=$py
		break
	fi
done
if [ -z "$PYTHON" ]; then
	echo "SKIP: the web interface needs python 3.9 or later"
	exit 77
fi
tests="${srcdir:-.}/../web/tests"
CKPOOL_BIN="${CKPOOL_BIN:-$PWD/../src/ckpool}" PYTHONDONTWRITEBYTECODE=1 \
	exec "$PYTHON" -m unittest discover -s "$tests" -t "$tests"
