#!/bin/sh
# $Id: testgetifaddr.sh,v 1.8 2025/04/09 22:49:37 nanard Exp $

OS=`uname -s`
case $OS in
	*BSD | Darwin)
	NS="`command -v netstat`" || exit 1
	IFCONFIG="`command -v ifconfig`" || exit 1
	EXTIF="`$NS -r -f inet | grep 'default' | awk '{ print $NF  }' `" || exit 1
	EXTIP="`$IFCONFIG $EXTIF | awk '/inet / { print $2 }' `"
	;;
	*)
	# linux
	IP="`command -v ip`" || exit 1
	EXTIF="`LC_ALL=C $IP -4 route | grep 'default' | sed -e 's/.*dev[[:space:]]*//' -e 's/[[:space:]].*//'`" || exit 1
	if [ -z "$EXTIF" ] ; then
		# there is no default route
		EXTIF="`LC_ALL=C $IP -4 addr show $EXTIF | awk '/[0-9]+:/ { print $2; exit 0 }' | cut -d ":" -f 1`"
	fi
	EXTIP="`LC_ALL=C $IP -4 addr show $EXTIF | awk '/inet/ { print $2; exit 0 }' | cut -d "/" -f 1`"
	;;
esac

#echo "Interface : $EXTIF   IP address : $EXTIP"
STATUS=`./testgetifaddr $EXTIF | grep status | sed 's/^.*status : \(.*\)/\1/'` || exit 1
RES=`./testgetifaddr $EXTIF | grep 'has IP address' | sed 's/Interface .* has IP address \(.*\)\./\1/'` || exit 1

if [ "$RES" != "$EXTIP" ] ; then
	echo "testgetifaddr test FAILED : $EXTIP != $RES"
	exit 1
elif [ "$STATUS" != "Connected" ] ; then
	echo "testgetifaddr test FAILED : status is $STATUS"
	exit 1
fi

# getifaddr_ifname() : the interface which carries an address
RES2=`./testgetifaddr -a $EXTIP | sed -n 's/^Address .* is on interface \(.*\)\.$/\1/p'`
if [ "$RES2" != "$EXTIF" ] ; then
	echo "testgetifaddr test FAILED : $EXTIP is on $RES2, expected $EXTIF"
	exit 1
fi
# 192.0.2.254 (TEST-NET-1) is on no interface
if ./testgetifaddr -a 192.0.2.254 > /dev/null 2>&1 ; then
	echo "testgetifaddr test FAILED : 192.0.2.254 found on an interface"
	exit 1
fi
# Linux address label (as keepalived sets) : the interface name, without the label
if [ -n "$IP" ] && [ "`id -u`" = 0 ] ; then
	if $IP -4 addr add 192.0.2.77/32 dev $EXTIF label $EXTIF:mup ; then
		trap "$IP -4 addr del 192.0.2.77/32 dev $EXTIF" EXIT
		RES3=`./testgetifaddr -a 192.0.2.77 | sed -n 's/^Address .* is on interface \(.*\)\.$/\1/p'`
		if [ "$RES3" != "$EXTIF" ] ; then
			echo "testgetifaddr test FAILED : labelled address is on $RES3, expected $EXTIF"
			exit 1
		fi
	fi
fi

echo "testgetifaddr test OK"
exit 0
