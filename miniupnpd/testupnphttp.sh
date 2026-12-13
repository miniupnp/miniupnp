#!/bin/sh

TMPD=`mktemp -d -t upnphttpXXXXXXXXXX`
if [ -z "$HTTPSERVER" ] ; then
  HTTPSERVER=./testupnphttp
fi
HTTPSERVEROUT="${TMPD}/httpserverout"

$HTTPSERVER > $HTTPSERVEROUT &
SERVERPID=$!
while [ -z "$PORT" ]; do
  sleep 1
  ls -l $HTTPSERVEROUT
  cat $HTTPSERVEROUT
  PORT=`cat $HTTPSERVEROUT | sed 's/^Listening on port \([0-9]*\)$/\1/'`
done
echo "port=$PORT pid=$SERVERPID"
RET=0
BASEURL="http://127.0.0.1:${PORT}"
if grep -q -e "^#define RANDOMIZE_URLS" config.h ; then
  BASEURL="${BASEURL}/random"
fi

if curl --fail-with-body -vs "${BASEURL}/rootDesc.xml" ; then
  echo
  echo "GET ok"
else
  echo
  echo "GET test FAILED"
  RET=1
fi

if dd bs=1024 count=1024 if=/dev/random | curl -vs --fail-with-body \
 --data-binary @- \
 -H 'SoapAction: "Action#Test"' \
 "${BASEURL}/soap" ; then
  echo
  echo "POST ok"
else
  echo
  echo "POST test FAILED"
  RET=1
fi


http_code=`curl -s -o /dev/null -w "%{http_code}" \
 -d xxx \
 -H "SoapAction: \"$(dd bs=1024 count=60 if=/dev/random | base64 | tr -d '\n')\"" \
 "${BASEURL}/soap" `

echo "http_code=$http_code"
if [ "$http_code" = "400" ] ; then
  echo
  echo "POST headers over limit => rejected"
else
  echo
  echo "POST headers over limit test FAILED"
  RET=1
fi

kill $SERVERPID
wait $SERVERPID
rm $HTTPSERVEROUT
rmdir $TMPD
exit $RET
