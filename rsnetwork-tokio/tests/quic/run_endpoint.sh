#!/bin/bash
# The entry point of the rsnetwork image of the QUIC interop runner (N315). The runner gives ROLE,
# TESTCASE, and for a client REQUESTS. The endpoint writes its log to /logs/log.txt, and exits
# with 127 for a case that it does not run.
set -e

# The routes of the simulation, and the directory /logs/qlog.
/setup.sh

if [ "$ROLE" = "client" ]; then
	# The simulator must be up before the first datagram.
	/wait-for-it.sh sim:57832 -s -t 30
fi

set +e
/quic_runner 2>&1 | tee /logs/log.txt
exit "${PIPESTATUS[0]}"
