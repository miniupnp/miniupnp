#!/bin/sh
# vim: tabstop=4 shiftwidth=4 noexpandtab
# project miniupnp : http://miniupnp.free.fr/
#                    or https://miniupnp.tuxfamily.org/
#
# test program for upnpcommands.c
# is usually invoked by "make check"
#
# This test program :
#  1 - launches a local HTTP server (minihttptestserver)
#  2 - runs testupnpcommands against the /ctl canned IGD replies
#  3 - kills the local HTTP server and exits

TMPD=`mktemp -d -t upnpcommandsXXXXXXXXXX`
if [ -z "$TESTSERVER" ] ; then
  TESTSERVER=./build/minihttptestserver
fi
if [ -z "$TESTUPNPCOMMANDS" ] ; then
  TESTUPNPCOMMANDS=./build/testupnpcommands
fi
HTTPSERVEROUT="${TMPD}/httpserverout"
PORT=
RET=0

if [ ! -x "$TESTSERVER" ] || [ ! -x "$TESTUPNPCOMMANDS" ] ; then
	echo "Please build $TESTSERVER and $TESTUPNPCOMMANDS"
	exit 1
fi

# launching the test HTTP server
$TESTSERVER > $HTTPSERVEROUT &
SERVERPID=$!
while [ -z "$PORT" ]; do
	sleep 1
	PORT=`sed -n 's/Listening on port \([0-9]*\)/\1/p' $HTTPSERVEROUT`
	if ! kill -0 $SERVERPID 2>/dev/null ; then
		echo "HTTP test server error"
		cat $HTTPSERVEROUT
		exit 2
	fi
done
echo "Test HTTP server is listening on $PORT"

if ! $TESTUPNPCOMMANDS "http://127.0.0.1:$PORT/ctl" ; then
	echo "upnpcommands test FAILED"
	RET=1
fi

# kill the test HTTP server
kill $SERVERPID
wait $SERVERPID

if [ $RET -eq 0 ]; then
	rm -f $HTTPSERVEROUT
	rmdir ${TMPD}
else
	echo "directory ${TMPD} is left intact"
fi
exit $RET
