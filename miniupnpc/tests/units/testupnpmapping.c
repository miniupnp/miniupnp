/* vim: tabstop=4 shiftwidth=4 noexpandtab
 * Project : miniupnp
 * Web : http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * This software is subject to the conditions detailed in the
 * LICENCE file provided in this distribution.
 * */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/time.h>
#include <netinet/in.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "miniupnpc.h"
#include "upnpmapping.h"
#include "../../src/minissdpc.h"

/* tests the mapping list without network: the UPNP_*() commands below
 * replace those of upnpcommands.c, store their arguments and return "reply".
 * The router description has the URL as both controlURLs.
 * The clock is the variable "now". */

#define SERVICE "urn:schemas-upnp-org:service:"
#define WAN SERVICE "WANIPConnection:2"
#define FIREWALL SERVICE "WANIPv6FirewallControl:1"
#define A "http://a"
#define B "http://b"
#define CHECK(expr) do { if(!(expr)) { \
	printf("line %d: %s failed\n", __LINE__, #expr); \
	exit(1); \
} } while(0)
#define S(s) ((s) ? (s) : "NULL")
#define SENT(...) do { \
	sent++; \
	CHECK(snprintf(args, sizeof(args), __VA_ARGS__) > 0); \
} while(0)

static int reply;
static const char * reply_id = "7";
static const char * reply_client = "192.168.1.10";
static const char * reply_port = "1000";
static const char * reply_lanaddr = "192.168.1.10";
static const char * reply_extip = "203.0.113.1";
static const char * wan = WAN;
static const char * firewall = FIREWALL;
static int igd_state = UPNP_CONNECTED_IGD;
static int search_error;
static int searches[2];	/* IPv4, IPv6 */
static int sent;
static char args[1024];
static struct timeval now = {100, 500000};
static const char * localaddr[2] = {"198.51.100.7", "2001:db8::7"};

int upnp_gettimeofday(struct timeval * tv)
{
	*tv = now;
	return 0;
}

int upnp_getlocaladdr(int ipv6, char * addr, int len)
{
	return localaddr[ipv6] && snprintf(addr, len, "%s", localaddr[ipv6]) > 0;
}

int UPNP_AddPortMapping(const char * controlURL, const char * servicetype,
                        const char * extPort, const char * inPort,
                        const char * inClient, const char * desc,
                        const char * proto, const char * remoteHost,
                        const char * leaseDuration)
{
	SENT("add %s %s %s %s %s %s %s [%s] %s", controlURL,
	     servicetype, extPort, inPort, inClient, S(desc), proto,
	     S(remoteHost), leaseDuration);
	return reply;
}

int UPNP_AddAnyPortMapping(const char * controlURL, const char * servicetype,
                           const char * extPort, const char * inPort,
                           const char * inClient, const char * desc,
                           const char * proto, const char * remoteHost,
                           const char * leaseDuration, char * reservedPort)
{
	SENT("any %s %s %s %s %s %s %s [%s] %s", controlURL, servicetype, extPort,
	     inPort, inClient, S(desc), proto, S(remoteHost), leaseDuration);
	strcpy(reservedPort, "65535");
	return reply;
}

/* not in "sent" and "args": it is not a request for a mapping */
int UPNP_GetExternalIPAddress(const char * controlURL, const char * servicetype,
                              char * extIpAdd)
{
	CHECK(controlURL && !strcmp(servicetype, wan));
	if(!reply_extip)
		return 501;
	strcpy(extIpAdd, reply_extip);
	return UPNPCOMMAND_SUCCESS;
}

int UPNP_DeletePortMapping(const char * controlURL, const char * servicetype,
                           const char * extPort, const char * proto,
                           const char * remoteHost)
{
	SENT("del %s %s %s %s [%s]", controlURL, servicetype,
	     extPort, proto, S(remoteHost));
	return reply;
}

int UPNP_AddPinhole(const char * controlURL, const char * servicetype,
                    const char * remoteHost, const char * remotePort,
                    const char * intClient, const char * intPort,
                    const char * proto, const char * leaseTime, char * uniqueID)
{
	SENT("add6 %s %s [%s] %s %s %s %s %s", controlURL,
	     servicetype, remoteHost, remotePort, intClient, intPort, proto, leaseTime);
	if(reply_id)
		strcpy(uniqueID, reply_id);
	return reply;
}

int UPNP_DeletePinhole(const char * controlURL, const char * servicetype,
                       const char * uniqueID)
{
	SENT("del6 %s %s %s", controlURL, servicetype, uniqueID);
	return reply;
}

int UPNP_GetSpecificPortMappingEntry(const char * controlURL, const char * servicetype,
                                     const char * extPort, const char * proto,
                                     const char * remoteHost, char * intClient,
                                     char * intPort, char * desc, char * enabled,
                                     char * leaseDuration)
{
	(void)desc;
	(void)enabled;
	(void)leaseDuration;
	SENT("get %s %s %s %s [%s]", controlURL, servicetype,
	     extPort, proto, S(remoteHost));
	if(reply == UPNPCOMMAND_SUCCESS) {
		strcpy(intClient, reply_client);
		strcpy(intPort, reply_port);
	}
	return reply;
}

int UPNP_CheckPinholeWorking(const char * controlURL, const char * servicetype,
                             const char * uniqueID, int * isWorking)
{
	SENT("check6 %s %s %s", controlURL, servicetype, uniqueID);
	*isWorking = reply == UPNPCOMMAND_SUCCESS;
	return reply;
}

static struct UPNPDev * new_dev(char * descURL, struct UPNPDev * next)
{
	struct UPNPDev * dev = calloc(1, sizeof(struct UPNPDev));
	CHECK(dev);
	dev->descURL = descURL;
	dev->pNext = next;
	return dev;
}

struct UPNPDev * upnpDiscover(int delay, const char * multicastif,
                              const char * minissdpdsock, int localport,
                              int ipv6, unsigned char ttl, int * error)
{
	CHECK(delay == 2000 && !multicastif && !minissdpdsock && !localport && ttl == 2);
	searches[ipv6]++;
	*error = search_error;
	if(igd_state < 0 || search_error)
		return NULL;
	return new_dev("http://192.168.1.11:80/a",
	               new_dev("http://192.168.1.1:80/b",
	                       new_dev("http://[2001:db8::1]:80/c", NULL)));
}

void freeUPNPDevlist(struct UPNPDev * devlist)
{
	while(devlist) {
		struct UPNPDev * next = devlist->pNext;
		free(devlist);
		devlist = next;
	}
}

int UPNP_GetIGDFromUrl(const char * rootdescurl, struct UPNPUrls * urls,
                       struct IGDdatas * data, char * lanaddr, int lanaddrlen)
{
	if(!igd_state)
		return 0;
	memset(urls, 0, sizeof(*urls));
	memset(data, 0, sizeof(*data));
	CHECK((urls->rootdescURL = strdup(rootdescurl)) != NULL);
	CHECK((urls->controlURL = strdup(rootdescurl)) != NULL);
	CHECK((urls->controlURL_6FC = strdup(rootdescurl)) != NULL);
	strcpy(data->first.servicetype, wan);
	strcpy(data->IPv6FC.servicetype, firewall);
	CHECK(snprintf(lanaddr, lanaddrlen, "%s", reply_lanaddr) >= 0);
	return 1;
}

int UPNP_GetValidIGD(struct UPNPDev * devlist, struct UPNPUrls * urls,
                     struct IGDdatas * data, char * lanaddr, int lanaddrlen,
                     char * wanaddr, int wanaddrlen)
{
	CHECK(devlist && !wanaddr && !wanaddrlen);
	if(UPNP_GetIGDFromUrl(devlist->descURL, urls, data, lanaddr, lanaddrlen))
		return igd_state;
	return UPNP_NO_IGD;
}

void FreeUPNPUrls(struct UPNPUrls * urls)
{
	free(urls->rootdescURL);
	free(urls->controlURL);
	free(urls->controlURL_6FC);
}

static struct UPNPMappings * m;
static struct UPNPMappingStatus st;

static void status(int index)
{
	st.size = sizeof(st);
	CHECK(miniupnpc_mappings_status(m, index, &st) == UPNPCOMMAND_SUCCESS);
}

/* the entry that was just added, or was already in the list */
static int send_port(int family, const char * num, const char * proto,
                     const char * host)
{
	int i;

	for(i = miniupnpc_mappings_count(m) - 1; i >= 0; i--) {
		status(i);
		if(st.family == family && !strcmp(st.extPort, num) &&
		   !strcmp(st.proto, proto) && !strcmp(st.remoteHost, host ? host : ""))
			break;
	}
	return miniupnpc_mappings_update(m, i);
}

static int port(const char * url, const char * host, const char * num,
                const char * proto)
{
	int ret = miniupnpc_mappings_setup(m, AF_INET, url, "192.168.1.10", "test", "3600");
	if(ret == UPNPCOMMAND_SUCCESS)
		ret = miniupnpc_mappings_add_port(m, AF_INET, num, num, proto, host, NULL, 0);
	return ret != UPNPCOMMAND_SUCCESS ? ret : send_port(AF_INET, num, proto, host);
}

static int pinhole(const char * num, const char * proto, const char * id)
{
	int ret = miniupnpc_mappings_setup(m, AF_INET6, A, "2001:db8::10", "test", "3600");
	if(ret == UPNPCOMMAND_SUCCESS)
		ret = miniupnpc_mappings_add_port(m, AF_INET6, num, num, proto, NULL, "0", 0);
	reply_id = id;
	return ret != UPNPCOMMAND_SUCCESS ? ret : send_port(AF_INET6, num, proto, NULL);
}

static void delete_all(void)
{
	int i;
	for(i = miniupnpc_mappings_count(m) - 1; i >= 0; i--)
		CHECK(miniupnpc_mappings_delete(m, i) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 0);
}

static int setup(int family, const char * igd)
{
	return miniupnpc_mappings_setup(m, family, igd, NULL, NULL, NULL);
}

static int add(int family)
{
	int ret = miniupnpc_mappings_add_port(m, family, "80", "80", "TCP", NULL, NULL, 0);
	return ret != UPNPCOMMAND_SUCCESS ? ret : send_port(family, "80", "TCP", NULL);
}

static void test_setup(void)
{
	char desc[81];
	int before = sent;

	CHECK(setup(AF_UNSPEC, A) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_ALL) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_update(m, -4) == UPNPCOMMAND_INVALID_ARGS);

	/* no router: the mapping is in the list */
	igd_state = UPNP_NO_IGD;
	CHECK(setup(AF_INET, A) == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET) == UPNPCOMMAND_HTTP_ERROR);
	CHECK(setup(AF_INET, NULL) == UPNPCOMMAND_SUCCESS);
	CHECK(searches[0] == 0);
	CHECK(add(AF_INET) == UPNPCOMMAND_NO_IGD);
	igd_state = -1;
	CHECK(add(AF_INET) == UPNPCOMMAND_NO_IGD);
	search_error = UPNPDISCOVER_SOCKET_ERROR;
	CHECK(add(AF_INET) == UPNPDISCOVER_SOCKET_ERROR);
	search_error = 0;
	CHECK(searches[0] == 3 && searches[1] == 0);
	CHECK(sent == before && miniupnpc_mappings_count(m) == 1);
	status(0);
	CHECK(st.present == 0 && st.last_error == UPNPDISCOVER_SOCKET_ERROR && st.last_check);
	CHECK(st.requested_lease == 3600 && !st.lease_left && !st.age);
	CHECK(!st.controlURL[0] && !st.externalIP[0]);
	CHECK(!strcmp(st.intClient, "198.51.100.7"));
	localaddr[0] = NULL;
	CHECK(add(AF_INET) == UPNPCOMMAND_NO_IGD);
	status(0);
	CHECK(!st.intClient[0]);
	localaddr[0] = "198.51.100.7";
	/* the one of the setup, also without an update */
	CHECK(miniupnpc_mappings_setup(m, AF_INET, NULL, "192.168.1.12", NULL, NULL)
	      == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(!strcmp(st.intClient, "192.168.1.12"));
	CHECK(add(AF_INET) == UPNPCOMMAND_NO_IGD);
	status(0);
	CHECK(!strcmp(st.intClient, "192.168.1.12"));
	CHECK(setup(AF_INET, NULL) == UPNPCOMMAND_SUCCESS);
	searches[0] = 3;

	/* all defaults; the search is done again only after an error without a reply */
	igd_state = UPNP_CONNECTED_IGD;
	CHECK(add(AF_INET) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add http://192.168.1.11:80/a " WAN " 80 80 192.168.1.10 NULL TCP [] 3600"));
	CHECK(add(AF_INET) == UPNPCOMMAND_SUCCESS);
	reply = 501;
	CHECK(add(AF_INET) == 501);
	CHECK(searches[0] == 4 && searches[1] == 0);
	reply = UPNPCOMMAND_HTTP_ERROR;
	CHECK(add(AF_INET) == UPNPCOMMAND_HTTP_ERROR);
	CHECK(searches[0] == 4);
	reply = UPNPCOMMAND_SUCCESS;
	CHECK(add(AF_INET) == UPNPCOMMAND_SUCCESS);
	CHECK(searches[0] == 5);

	/* only the router with this address */
	CHECK(setup(AF_INET, "192.168.1.1") == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(!strcmp(st.rootdescURL, "http://192.168.1.1:80/b"));
	CHECK(setup(AF_INET, "192.168.1") == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET) == UPNPCOMMAND_NO_IGD);
	status(0);
	CHECK(st.present == -1);
	CHECK(setup(AF_INET, "http://192.168.1.11:80/a") == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET) == UPNPCOMMAND_SUCCESS);
	CHECK(setup(AF_INET6, "2001") == UPNPCOMMAND_SUCCESS);
	localaddr[1] = "fe80::7";
	CHECK(add(AF_INET6) == UPNPCOMMAND_NO_IGD);
	status(1);
	CHECK(!st.intClient[0]);	/* not valid outside of the LAN */
	localaddr[1] = "2001:db8::7";
	CHECK(add(AF_INET6) == UPNPCOMMAND_NO_IGD);
	status(1);
	CHECK(!strcmp(st.intClient, "2001:db8::7") && !st.externalIP[0]);
	CHECK(miniupnpc_mappings_setup(m, AF_INET6, "2001:db8::1", "2001:db8::10", NULL, NULL)
	      == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET6) == UPNPCOMMAND_SUCCESS);
	status(1);
	CHECK(!strcmp(st.rootdescURL, "http://[2001:db8::1]:80/c"));
	CHECK(miniupnpc_mappings_delete(m, 1) == UPNPCOMMAND_SUCCESS);
	searches[0] = searches[1] = 0;

	/* an address that cannot be used for a pinhole */
	CHECK(setup(AF_INET6, NULL) == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET6) == UPNPCOMMAND_INVALID_ARGS);
	reply_lanaddr = "fe80::10%eth0";
	CHECK(add(AF_INET6) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(setup(AF_INET, NULL) == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET) == UPNPCOMMAND_INVALID_ARGS);
	reply_lanaddr = "";
	CHECK(add(AF_INET) == UPNPCOMMAND_INVALID_ARGS);
	reply_lanaddr = "2001:db8::10%2";
	CHECK(add(AF_INET6) == UPNPCOMMAND_SUCCESS);
	CHECK(searches[1] == 3);
	CHECK(!strcmp(args, "add6 http://192.168.1.11:80/a " FIREWALL " [] 0 2001:db8::10 80 6 3600"));

	/* a router without the service */
	firewall = "";
	CHECK(setup(AF_INET6, B) == UPNPCOMMAND_SUCCESS);
	CHECK(add(AF_INET6) == UPNPCOMMAND_NO_IGD);
	firewall = FIREWALL;
	CHECK(setup(AF_INET6, A) == UPNPCOMMAND_SUCCESS);
	/* after an error the setup from before stays */
	memset(desc, 'a', sizeof(desc));
	desc[80] = '\0';
	CHECK(miniupnpc_mappings_setup(m, AF_INET6, B, NULL, desc, NULL)
	      == UPNPCOMMAND_INVALID_ARGS);
	CHECK(add(AF_INET6) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 2);

	/* a new setup is for all mappings of the family; they keep their lease */
	reply_lanaddr = "192.168.1.10";
	CHECK(miniupnpc_mappings_setup(m, AF_INET, B, "192.168.1.11", "new", "7200")
	      == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(st.present == -1);
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add " B " " WAN " 80 80 192.168.1.11 new TCP [] 3600"));
	status(0);
	CHECK(st.present == 1);
	CHECK(!strcmp(st.controlURL, B) && !strcmp(st.intClient, "192.168.1.11"));
	status(1);
	CHECK(st.present == 1 && !strcmp(st.controlURL, A));
	/* the same mapping, renewed with the lease of the new setup */
	CHECK(add(AF_INET) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add " B " " WAN " 80 80 192.168.1.11 new TCP [] 7200"));
	CHECK(miniupnpc_mappings_count(m) == 2);
	/* a delete after a new setup finds the router too */
	CHECK(setup(AF_INET, A) == UPNPCOMMAND_SUCCESS);
	igd_state = UPNP_NO_IGD;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_HTTP_ERROR);
	CHECK(miniupnpc_mappings_count(m) == 2);
	igd_state = UPNP_CONNECTED_IGD;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "del " A " " WAN " 80 TCP []"));
	delete_all();
}

/* setup and add only store; one update sends all */
static void test_all(void)
{
	const char * num[] = { "1000", "1001", "1002" };
	int before = sent;
	int i;

	searches[0] = searches[1] = 0;
	for(i = 0; i < 3; i++) {
		CHECK(setup(AF_INET, NULL) == UPNPCOMMAND_SUCCESS);
		CHECK(setup(AF_INET6, NULL) == UPNPCOMMAND_SUCCESS);
		CHECK(miniupnpc_mappings_add_port(m, AF_INET, num[i], num[i], "TCP", NULL, NULL, 0)
		      == UPNPCOMMAND_SUCCESS);
		CHECK(miniupnpc_mappings_add_port(m, AF_INET6, num[i], num[i], "TCP", NULL, NULL, 0)
		      == UPNPCOMMAND_SUCCESS);
	}
	CHECK(sent == before && !searches[0] && !searches[1]);
	status(0);
	CHECK(st.present == 0 && !st.last_error && !st.last_check && !st.lease_left);
	/* no IPv6 router: one search, and the IPv4 mappings are sent */
	firewall = "";
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_ALL) == UPNPCOMMAND_NO_IGD);
	CHECK(sent == before + 3 && searches[0] == 1 && searches[1] == 1);
	for(i = 0; i < 6; i++) {
		status(i);
		CHECK(st.present == (st.family == AF_INET) && st.last_check);
		CHECK(st.last_error == (st.present ? UPNPCOMMAND_SUCCESS : UPNPCOMMAND_NO_IGD));
	}
	/* only those that failed */
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_FAILED) == UPNPCOMMAND_NO_IGD);
	CHECK(sent == before + 3 && searches[0] == 1 && searches[1] == 2);
	/* only the others: no search for the IPv6 router */
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_OK) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 6 && searches[0] == 1 && searches[1] == 2);
	before += 3;
	/* now it has the service */
	firewall = FIREWALL;
	reply_lanaddr = "2001:db8::10";
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_FAILED) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 6 && searches[0] == 1 && searches[1] == 3);
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_ALL) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 12 && searches[0] == 1 && searches[1] == 3);
	/* no request when nothing failed */
	now.tv_sec += 3599;
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_FAILED) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 12);
	/* the lease of all but one ended */
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	now.tv_sec++;
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_FAILED) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 18);
	now.tv_sec += 3600;
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_OK) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 18);
	now.tv_sec -= 3600;
	/* a new setup: sent again to the router of that setup */
	CHECK(setup(AF_INET, NULL) == UPNPCOMMAND_SUCCESS);
	reply_lanaddr = "192.168.1.10";
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_FAILED) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 21);
	reply_lanaddr = "192.168.1.10";
	delete_all();
}

/* half of the lease, for the mapping that is due first */
static void test_next(void)
{
	int next;

	CHECK(miniupnpc_mappings_next(m) == -1);
	CHECK(setup(AF_INET, A) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_add_port(m, AF_INET, "1000", "1000", "TCP", NULL, NULL, 0)
	      == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_next(m) == 0);
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_next(m) == 1800);
	now.tv_sec += 600;
	CHECK(miniupnpc_mappings_next(m) == 1200);
	/* a shorter lease is due first */
	CHECK(miniupnpc_mappings_setup(m, AF_INET6, A, "2001:db8::10", NULL, "600")
	      == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_add_port(m, AF_INET6, "1000", "1000", "TCP", NULL, NULL, 0)
	      == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_next(m) == 0);
	CHECK(miniupnpc_mappings_update(m, 1) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_next(m) == 300);
	now.tv_sec += 1200;
	CHECK(miniupnpc_mappings_next(m) == 0);
	/* also after an error; its time is that of the real clock */
	reply = 718;
	CHECK(miniupnpc_mappings_update(m, UPNPMAPPINGS_ALL) == 718);
	next = miniupnpc_mappings_next(m);
	CHECK(next > 200 && next <= 300);
	reply = UPNPCOMMAND_SUCCESS;
	delete_all();
	CHECK(miniupnpc_mappings_next(m) == -1);
}

/* a mapping that the router refused stays in the list */
static void test_refused(void)
{
	int before;

	reply = 718;
	CHECK(port(A, NULL, "1000", "TCP") == 718);
	CHECK(miniupnpc_mappings_count(m) == 1);
	status(0);
	CHECK(st.present == 0 && st.last_error == 718 && !st.lease_left);
	CHECK(!strcmp(st.externalIP, "203.0.113.1"));
	/* the port belongs to another host: it is not deleted there */
	before = sent;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before && miniupnpc_mappings_count(m) == 0);

	/* no reply: the router can have it */
	reply = UPNPCOMMAND_HTTP_ERROR;
	CHECK(port(A, NULL, "1000", "TCP") == UPNPCOMMAND_HTTP_ERROR);
	status(0);
	CHECK(st.present == -1 && !st.age && !st.lease_left);
	reply = UPNPCOMMAND_SUCCESS;
	before = sent;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 1);

	/* accepted, then refused */
	CHECK(port(A, NULL, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	reply = 718;
	CHECK(miniupnpc_mappings_update(m, 0) == 718);
	status(0);
	CHECK(st.present == -1 && st.lease_left == 3600);
	reply = UPNPCOMMAND_SUCCESS;
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(st.present == 1);
	/* another internal port */
	CHECK(miniupnpc_mappings_add_port(m, AF_INET, "1000", "2000", "TCP", NULL, NULL, 0)
	      == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 1);
	status(0);
	CHECK(st.present == -1 && !strcmp(st.intPort, "2000"));
	delete_all();

	/* the router selects the port in the first update that it accepts */
	CHECK(miniupnpc_mappings_add_port(m, AF_INET, "1000", "1000", "TCP", NULL, NULL, 1)
	      == UPNPCOMMAND_SUCCESS);
	reply = 501;
	CHECK(miniupnpc_mappings_update(m, 0) == 501);
	status(0);
	CHECK(!strcmp(st.extPort, "1000"));
	reply = UPNPCOMMAND_SUCCESS;
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strncmp(args, "any ", 4));
	status(0);
	CHECK(!strcmp(st.extPort, "65535"));
	delete_all();
}

static void test_port(void)
{
	const char * services[] = { SERVICE "WANIPConnection:1",
	                            SERVICE "WANPPPConnection:1", "foo" };
	char name[254];
	int i;

	CHECK(port(A, NULL, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add " A " " WAN " 1000 1000 192.168.1.10 test TCP [] 3600"));
	CHECK(miniupnpc_mappings_count(m) == 1);
	status(0);
	CHECK(st.family == AF_INET && st.protocol == IPPROTO_TCP);
	CHECK(st.requested_lease == 3600 && st.age == 0 && st.lease_left == 3600);
	CHECK(!strcmp(st.servicetype, WAN));
	CHECK(!st.remoteHost[0] && !strcmp(st.remotePort, "0"));
	/* the external address: from the setup, and again from an update */
	CHECK(!strcmp(st.externalIP, "203.0.113.1"));
	reply_extip = "203.0.113.2";
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(!strcmp(st.externalIP, "203.0.113.2"));
	reply_extip = NULL;
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(!st.externalIP[0] && st.last_error == 0);
	reply_extip = "203.0.113.1";
	/* the same mapping again: renewed */
	CHECK(port(A, "", "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 1);
	CHECK(port(A, NULL, "1000", "UDP") == UPNPCOMMAND_SUCCESS);
	CHECK(port(A, NULL, "1001", "UDP") == UPNPCOMMAND_SUCCESS);
	CHECK(port(A, "203.0.113.5", "1000", "UDP") == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 4);
	now.tv_sec += 3;
	now.tv_usec = 0;	/* 2.5 s later: whole seconds only */
	status(1);
	CHECK(st.protocol == IPPROTO_UDP && st.age == 2 && st.lease_left == 3598);
	reply = 501;
	CHECK(miniupnpc_mappings_update(m, 1) == 501);
	status(1);
	CHECK(st.requested_lease == 3600 && st.age == 2);
	CHECK(st.last_error == 501 && !strcmp(st.last_error_text, "Action Failed"));
	status(0);
	CHECK(st.last_error == 0 && !strcmp(st.last_error_text, "Success"));
	reply = UPNPCOMMAND_SUCCESS;
	CHECK(miniupnpc_mappings_update(m, 1) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add " A " " WAN " 1000 1000 192.168.1.10 test UDP [] 3600"));
	status(1);
	CHECK(st.requested_lease == 3600 && st.age == 0 && st.last_error == 0);
	now.tv_sec += 3601;
	status(1);
	CHECK(st.age == 3601 && st.lease_left == 0);

	/* the last entry moves to the deleted one */
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "del " A " " WAN " 1000 TCP []"));
	CHECK(miniupnpc_mappings_count(m) == 3);
	status(0);
	CHECK(!strcmp(st.remoteHost, "203.0.113.5"));
	reply = 501;
	CHECK(miniupnpc_mappings_delete(m, 0) == 501);
	CHECK(miniupnpc_mappings_count(m) == 3);
	status(0);
	CHECK(st.last_error == 501);
	/* the router does not have the mapping any more */
	reply = 714;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 2);
	reply = UPNPCOMMAND_SUCCESS;
	delete_all();

	CHECK(miniupnpc_mappings_add_port(m, AF_INET, "1000", "1000", "TCP", NULL, NULL, 1)
	      == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "any " A " " WAN " 1000 1000 192.168.1.10 test TCP [] 3600"));
	status(0);
	CHECK(!strcmp(st.extPort, "65535") && !strcmp(st.intPort, "1000"));
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add " A " " WAN " 65535 1000 192.168.1.10 test TCP [] 3600"));
	delete_all();

	/* the longest host name is 253 characters */
	memset(name, 'a', sizeof(name));
	name[253] = '\0';
	CHECK(port(A, name, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(!strcmp(st.remoteHost, name) && strstr(args, name));
	delete_all();

	for(i = 0; i < 3; i++) {
		wan = services[i];
		/* no permanent mappings */
		CHECK(miniupnpc_mappings_setup(m, AF_INET, A, NULL, NULL, "0")
		      == UPNPCOMMAND_SUCCESS);
		CHECK(add(AF_INET) == UPNPCOMMAND_SUCCESS);
		status(0);
		CHECK(!strcmp(st.servicetype, services[i]));
		CHECK(st.requested_lease == 3600 && st.lease_left == 3600);
	}
	wan = WAN;
	delete_all();
}

static void test_pinhole(void)
{
	int before;

	CHECK(pinhole("51413", "UDP", "7") == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add6 " A " " FIREWALL " [] 0 2001:db8::10 51413 17 3600"));
	status(0);
	CHECK(!strcmp(st.servicetype, FIREWALL));
	CHECK(st.family == AF_INET6 && st.protocol == 17 && !strcmp(st.proto, "UDP"));
	CHECK(!strcmp(st.extPort, "51413") && !strcmp(st.intPort, "51413"));
	CHECK(!strcmp(st.uniqueID, "7") && !strcmp(st.externalIP, "2001:db8::10"));
	now.tv_sec += 10;
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add6 " A " " FIREWALL " [] 0 2001:db8::10 51413 17 3600"));
	status(0);
	CHECK(st.age == 0 && !strcmp(st.uniqueID, "7"));
	/* the router restarted: IDs start again */
	CHECK(pinhole("51414", "UDP", "1") == UPNPCOMMAND_SUCCESS);
	reply_id = "1";
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(!strcmp(st.extPort, "51413") && !strcmp(st.uniqueID, "1"));
	reply_id = "2";
	CHECK(miniupnpc_mappings_update(m, 1) == UPNPCOMMAND_SUCCESS);
	status(1);
	CHECK(!strcmp(st.extPort, "51414") && !strcmp(st.uniqueID, "2"));
	/* the same pinhole again: renewed, with the new ID */
	CHECK(pinhole("51414", "UDP", "3") == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 2);
	status(1);
	CHECK(!strcmp(st.uniqueID, "3"));
	reply = 606;
	CHECK(miniupnpc_mappings_update(m, 1) == 606);
	status(1);
	CHECK(st.requested_lease == 3600 && !strcmp(st.uniqueID, "3"));
	reply = UPNPCOMMAND_SUCCESS;
	CHECK(miniupnpc_mappings_delete(m, 1) == UPNPCOMMAND_SUCCESS);
	reply = 714;
	CHECK(miniupnpc_mappings_delete(m, 0) == 714);
	CHECK(miniupnpc_mappings_count(m) == 1);
	reply = 704;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "del6 " A " " FIREWALL " 1"));
	CHECK(miniupnpc_mappings_count(m) == 0);
	reply = UPNPCOMMAND_SUCCESS;
	CHECK(pinhole("51413", "UDP", "8") == UPNPCOMMAND_SUCCESS);
	reply = 501;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(m) == 0);
	reply = UPNPCOMMAND_SUCCESS;
	CHECK(pinhole("51413", "UDP", NULL) == UPNPCOMMAND_INVALID_RESPONSE);
	status(0);
	CHECK(st.present == 0 && !st.uniqueID[0]);
	before = sent;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before && miniupnpc_mappings_count(m) == 0);

	/* no NAT: another external port is an error, or the internal port */
	reply_id = "7";
	before = sent;
	CHECK(miniupnpc_mappings_add_port(m, AF_INET6, "80", "8080", "TCP", NULL, NULL, 0)
	      == UPNPCOMMAND_INVALID_ARGS);
	CHECK(add(AF_UNSPEC) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(sent == before && miniupnpc_mappings_count(m) == 0);
	CHECK(miniupnpc_mappings_add_port(m, AF_INET6, "80", "8080", "TCP", NULL, NULL, 1)
	      == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add6 " A " " FIREWALL " [] 0 2001:db8::10 8080 6 3600"));
	status(0);
	CHECK(!strcmp(st.extPort, "8080") && st.protocol == IPPROTO_TCP);

	/* the remote port is part of the pinhole; a port mapping has none */
	CHECK(miniupnpc_mappings_add_port(m, AF_INET6, "8080", "8080", "TCP", NULL, "6881", 0)
	      == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_update(m, 1) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add6 " A " " FIREWALL " [] 6881 2001:db8::10 8080 6 3600"));
	CHECK(miniupnpc_mappings_count(m) == 2);
	status(1);
	CHECK(!strcmp(st.remotePort, "6881"));
	CHECK(miniupnpc_mappings_update(m, 1) == UPNPCOMMAND_SUCCESS);
	CHECK(!strcmp(args, "add6 " A " " FIREWALL " [] 6881 2001:db8::10 8080 6 3600"));
	before = sent;
	CHECK(miniupnpc_mappings_add_port(m, AF_INET, "8080", "8080", "TCP", NULL, "6881", 0)
	      == UPNPCOMMAND_INVALID_ARGS);
	CHECK(sent == before);
	delete_all();
}

static void test_errors(void)
{
	char url[300];
	int before = sent;

	CHECK(port(A, NULL, "1000", "tcp") == UPNPCOMMAND_INVALID_ARGS);
	CHECK(pinhole("1000", "tcp", "7") == UPNPCOMMAND_INVALID_ARGS);
	CHECK(pinhole("1000", "SCTP", "7") == UPNPCOMMAND_INVALID_ARGS);
	CHECK(sent == before && miniupnpc_mappings_count(m) == 0);
	memset(url, 'a', sizeof(url));
	memcpy(url, A, sizeof(A) - 1);
	url[sizeof(st.controlURL)] = '\0';
	before = sent;
	CHECK(port(url, NULL, "1000", "TCP") == UPNPCOMMAND_INVALID_ARGS);
	CHECK(sent == before && miniupnpc_mappings_count(m) == 0);
	url[sizeof(st.controlURL) - 1] = '\0';
	CHECK(port(url, NULL, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(!strcmp(st.controlURL, url) && !strcmp(st.rootdescURL, url));
	st.size = sizeof(st) - 1;
	CHECK(miniupnpc_mappings_status(m, 0, &st) == UPNPCOMMAND_INVALID_ARGS);
	st.size = sizeof(st);
	CHECK(miniupnpc_mappings_status(m, 0, NULL) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(miniupnpc_mappings_status(m, -1, &st) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(miniupnpc_mappings_status(m, 1, &st) == UPNPCOMMAND_INVALID_ARGS);
	before = sent;
	CHECK(miniupnpc_mappings_update(m, 1) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(miniupnpc_mappings_delete(m, 1) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(sent == before);
	delete_all();
}

/* last_check is from the last request, not from an earlier one or from status */
static void check_time(int answer, int (*request)(struct UPNPMappings *, int))
{
	unsigned int before;

	status(0);
	before = st.last_check;
	while((unsigned int)time(NULL) == before)
		;	/* at most 1 second */
	status(0);
	CHECK(st.last_check == before);
	reply = answer;
	CHECK(request(m, 0) == answer);
	reply = UPNPCOMMAND_SUCCESS;
	status(0);
	CHECK(st.last_check > before && st.last_check <= (unsigned int)time(NULL));
}

static void test_last_check(void)
{
	const unsigned int start = (unsigned int)time(NULL);

	CHECK(port(A, NULL, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(st.last_check >= start && st.last_check <= (unsigned int)time(NULL));
	check_time(UPNPCOMMAND_SUCCESS, miniupnpc_mappings_update);
	check_time(501, miniupnpc_mappings_delete);
	check_time(501, miniupnpc_mappings_verify);
	delete_all();
}

static void verify(int answer, int ret, int present)
{
	reply = answer;
	CHECK(miniupnpc_mappings_verify(m, 0) == ret);
	reply = UPNPCOMMAND_SUCCESS;
	status(0);
	CHECK(st.present == present && st.last_error == ret);
}

static void test_verify(void)
{
	int before;

	CHECK(miniupnpc_mappings_verify(m, 0) == UPNPCOMMAND_INVALID_ARGS);
	CHECK(port(A, NULL, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(st.present == 1);
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 1);
	CHECK(!strcmp(args, "get " A " " WAN " 1000 TCP []"));
	verify(UPNPCOMMAND_HTTP_ERROR, UPNPCOMMAND_HTTP_ERROR, -1);
	CHECK(st.requested_lease == 3600 && !strcmp(st.extPort, "1000"));
	verify(714, UPNPCOMMAND_SUCCESS, 0);
	verify(501, 501, -1);
	reply_client = "192.168.1.11";
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 0);
	reply_client = "192.168.1.10";
	reply_port = "1001";
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 0);
	reply_port = "1000";
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 1);
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(st.present == 1);
	reply = 501;
	CHECK(miniupnpc_mappings_update(m, 0) == 501);
	status(0);
	CHECK(st.present == -1);
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 1);
	reply = 501;
	CHECK(miniupnpc_mappings_delete(m, 0) == 501);
	reply = UPNPCOMMAND_SUCCESS;
	status(0);
	CHECK(st.present == -1);
	verify(714, UPNPCOMMAND_SUCCESS, 0);
	CHECK(miniupnpc_mappings_next(m) == 0);
	CHECK(miniupnpc_mappings_update(m, 0) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(st.present == 1);
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 1);
	CHECK(setup(AF_INET, A) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(st.present == -1);

	/* it belongs to another host: a delete does not remove it there */
	CHECK(port(A, NULL, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	reply_client = "192.168.1.11";
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 0);
	reply_client = "192.168.1.10";
	before = sent;
	CHECK(miniupnpc_mappings_delete(m, 0) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before);

	/* a refused mapping: the port can be asked for, a pinhole has no ID */
	reply = 718;
	CHECK(port(A, NULL, "1000", "TCP") == 718);
	verify(714, UPNPCOMMAND_SUCCESS, 0);
	delete_all();
	reply = 606;
	CHECK(pinhole("51413", "UDP", "7") == 606);
	reply = UPNPCOMMAND_SUCCESS;
	before = sent;
	CHECK(miniupnpc_mappings_verify(m, 0) == UPNPCOMMAND_SUCCESS);
	status(0);
	CHECK(sent == before && st.present == 0 && st.last_error == 606);
	delete_all();

	/* all of them, or only those that failed */
	CHECK(port(A, NULL, "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	CHECK(pinhole("51413", "UDP", "7") == UPNPCOMMAND_SUCCESS);
	before = sent;
	CHECK(miniupnpc_mappings_verify(m, UPNPMAPPINGS_FAILED) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before);
	CHECK(miniupnpc_mappings_verify(m, UPNPMAPPINGS_ALL) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 2);
	verify(714, UPNPCOMMAND_SUCCESS, 0);
	CHECK(miniupnpc_mappings_verify(m, UPNPMAPPINGS_OK) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 4 && !strncmp(args, "check6 ", 7));
	CHECK(miniupnpc_mappings_verify(m, UPNPMAPPINGS_FAILED) == UPNPCOMMAND_SUCCESS);
	CHECK(sent == before + 5 && !strncmp(args, "get ", 4));
	status(0);
	CHECK(st.present == 1);
	delete_all();

	CHECK(pinhole("51413", "UDP", "7") == UPNPCOMMAND_SUCCESS);
	verify(UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS, 1);
	CHECK(!strcmp(args, "check6 " A " " FIREWALL " 7"));
	verify(704, UPNPCOMMAND_SUCCESS, 0);
	verify(501, UPNPCOMMAND_SUCCESS, 0);
	verify(UPNPCOMMAND_HTTP_ERROR, UPNPCOMMAND_HTTP_ERROR, -1);
	verify(709, UPNPCOMMAND_SUCCESS, 1);
	delete_all();
}

static void test_many(void)
{
	struct UPNPMappings * first = m;
	char num[16];
	int seen[1000] = {0};
	int i, n;

	for(i = 0; i < 1000; i++) {
		CHECK(snprintf(num, sizeof(num), "%d", 1000 + i) > 0);
		CHECK((i % 2 ? pinhole(num, "UDP", num) : port(A, "", num, "TCP"))
		      == UPNPCOMMAND_SUCCESS);
	}
	CHECK(miniupnpc_mappings_count(m) == 1000);
	for(i = 999; i >= 0; i--) {
		status(i);
		if(st.family == AF_INET)
			CHECK(miniupnpc_mappings_delete(m, i) == UPNPCOMMAND_SUCCESS);
	}
	CHECK(miniupnpc_mappings_count(m) == 500);
	for(i = 0; i < 500; i++) {
		status(i);
		n = atoi(st.extPort) - 1000;
		CHECK(n >= 0 && n < 1000 && n % 2 && !seen[n]);
		seen[n] = 1;
		CHECK(st.family == AF_INET6 && !strcmp(st.uniqueID, st.extPort));
	}
	/* lists are independent */
	m = miniupnpc_mappings_new();
	CHECK(m && miniupnpc_mappings_count(m) == 0);
	CHECK(port(A, "", "1000", "TCP") == UPNPCOMMAND_SUCCESS);
	CHECK(miniupnpc_mappings_count(first) == 500);
	miniupnpc_mappings_free(m);
	m = first;
	CHECK(miniupnpc_mappings_count(m) == 500);
}

int main(void)
{
	m = miniupnpc_mappings_new();
	CHECK(m);
	CHECK(miniupnpc_mappings_count(m) == 0);
	test_setup();
	test_all();
	test_next();
	test_refused();
	test_port();
	test_pinhole();
	test_errors();
	test_last_check();
	test_verify();
	test_many();
	miniupnpc_mappings_free(m);
	miniupnpc_mappings_free(NULL);
	return 0;
}
