/* vim: tabstop=4 shiftwidth=4 noexpandtab
 * Project : miniupnp
 * Web : http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * This software is subject to the conditions detailed in the
 * LICENCE file provided in this distribution.
 * */
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define MAXHOSTNAMELEN 64
#else
#include <sys/time.h>
#include <sys/param.h>
#include <netinet/in.h>
#endif
#ifndef MAXHOSTNAMELEN
#define MAXHOSTNAMELEN 64
#endif
#include "win32_snprintf.h"
#include "minissdpc.h"
#include "miniupnpc.h"
#include "miniwget_private.h"
#include "upnperrors.h"
#include "upnpmapping.h"

struct setup {
	/* from the application */
	char igd[2*MINIUPNPC_URL_MAXSIZE];	/* "" = search */
	char inClient[64];	/* "" = the address of this computer */
	char desc[80];
	unsigned int lease;
	/* from find_router() */
	char rootdescURL[2*MINIUPNPC_URL_MAXSIZE];
	char controlURL[2*MINIUPNPC_URL_MAXSIZE];	/* "" = no router found yet */
	char servicetype[MINIUPNPC_URL_MAXSIZE];
	char intClient[64];
	char externalIP[64];
};

struct mapping {
	int family;
	int protocol;
	char remoteHost[256];
	char remotePort[6];
	char extPort[6];
	char intPort[6];
	char uniqueID[8];
	unsigned int requested_lease;
	int any_port;	/* until the router has selected extPort */
	struct timeval added;	/* 0 = never */
	int last_error;
	unsigned int last_check;
	int present;
};

struct UPNPMappings {
	struct mapping * list;
	int count;
	int capacity;
	struct setup setup[2];	/* AF_INET, AF_INET6 */
};

/* No permanent mappings: only IGD:1 has them. One hour is the recommended lease
 * of WANIPConnection:2. */
#define DEFAULT_LEASE 3600

static const char * proto_name(const struct mapping * e)
{
	return e->protocol == IPPROTO_TCP ? "TCP" : "UDP";
}

struct UPNPMappings * miniupnpc_mappings_new(void)
{
	struct UPNPMappings * m = calloc(1, sizeof(struct UPNPMappings));

	if(m)
		m->setup[0].lease = m->setup[1].lease = DEFAULT_LEASE;
	return m;
}

void miniupnpc_mappings_free(struct UPNPMappings * m)
{
	if(!m)
		return;
	free(m->list);
	free(m);
}

int miniupnpc_mappings_count(const struct UPNPMappings * m)
{
	return m->count;
}

/* whole seconds since the last successful update */
static unsigned int get_age(const struct mapping * e)
{
	struct timeval now;
	unsigned int age;

	if(upnp_gettimeofday(&now) != 0 || now.tv_sec < e->added.tv_sec)
		return 0;
	age = (unsigned int)(now.tv_sec - e->added.tv_sec);
	if(age && now.tv_usec < e->added.tv_usec)
		age--;
	return age;
}

int miniupnpc_mappings_next(const struct UPNPMappings * m)
{
	unsigned int now = (unsigned int)time(NULL);
	int i, next = -1;

	for(i = 0; i < m->count; i++) {
		const struct mapping * e = &m->list[i];
		unsigned int half = e->requested_lease / 2;
		unsigned int age = half;	/* due now */
		int left;

		if(e->present == 1)
			age = get_age(e);
		else if(e->last_error)
			age = now > e->last_check ? now - e->last_check : 0;
		left = age < half ? (int)(half - age) : 0;
		if(next < 0 || left < next)
			next = left;
	}
	return next;
}

int miniupnpc_mappings_status(const struct UPNPMappings * m, int index,
                              struct UPNPMappingStatus * st)
{
	const struct mapping * e;
	const struct setup * s;
	unsigned int size;

	if(index < 0 || index >= m->count || !st || st->size < sizeof(*st))
		return UPNPCOMMAND_INVALID_ARGS;
	e = &m->list[index];
	s = &m->setup[e->family == AF_INET6];
	size = st->size;
	memset(st, 0, sizeof(*st));
	st->size = size;
	/* the fields have the same sizes as in struct setup and struct mapping */
	strcpy(st->rootdescURL, s->rootdescURL);
	strcpy(st->controlURL, s->controlURL);
	strcpy(st->servicetype, s->servicetype);
	strcpy(st->intClient, s->intClient);
	strcpy(st->externalIP, s->externalIP);
	strcpy(st->desc, s->desc);
	st->family = e->family;
	st->protocol = e->protocol;
	strcpy(st->proto, proto_name(e));
	strcpy(st->remoteHost, e->remoteHost);
	strcpy(st->remotePort, e->remotePort);
	strcpy(st->extPort, e->extPort);
	strcpy(st->intPort, e->intPort);
	strcpy(st->uniqueID, e->uniqueID);
	st->requested_lease = e->requested_lease;
	st->last_error = e->last_error;
	st->last_check = e->last_check;
	st->last_error_text = strupnperror(e->last_error);
	st->present = e->present;
	if(!e->present || !e->added.tv_sec)
		return UPNPCOMMAND_SUCCESS;	/* no lease */
	st->age = get_age(e);
	if(st->requested_lease > st->age)
		st->lease_left = st->requested_lease - st->age;
	return UPNPCOMMAND_SUCCESS;
}

/* A cut string would make a later update or delete address something else. */
static int set_field(char * dst, size_t size, const char * src)
{
	if(!src)
		src = "";
	if(strlen(src) >= size)
		return 0;
	strcpy(dst, src);
	return 1;
}

/* parseURL() keeps the brackets and the scope of an IPv6 host */
static int is_host(const char * url, const char * host)
{
	char hostname[MAXHOSTNAMELEN+1];
	const char * h = hostname;
	const char * path;
	unsigned short port;
	size_t n = strlen(host);

	if(!parseURL(url, hostname, &port, &path, NULL))
		return 0;
	if(*h == '[')
		h++;
	return !strncmp(h, host, n) && (!h[n] || h[n] == ']' || h[n] == '%');
}

static struct UPNPDev * keep_host(struct UPNPDev * devlist, const char * host)
{
	struct UPNPDev * * p = &devlist;

	while(*p) {
		struct UPNPDev * dev = *p;
		if(is_host(dev->descURL, host)) {
			p = &dev->pNext;
		} else {
			*p = dev->pNext;
			dev->pNext = NULL;
			freeUPNPDevlist(dev);
		}
	}
	return devlist;
}

static int find_igd(int family, const char * igd, struct UPNPUrls * urls,
                    struct IGDdatas * data, char * lanaddr, int lanaddrlen)
{
	struct UPNPDev * devlist;
	int error = UPNPDISCOVER_SUCCESS;
	int ret;

	if(igd && strstr(igd, "://"))
		return UPNP_GetIGDFromUrl(igd, urls, data, lanaddr, lanaddrlen) ?
		       UPNPCOMMAND_SUCCESS : UPNPCOMMAND_HTTP_ERROR;
	/* wait 2000 ms for replies, TTL 2 (UDA 1.1) */
	devlist = upnpDiscover(2000, NULL, NULL, UPNP_LOCAL_PORT_ANY,
	                       family == AF_INET6, 2, &error);
	if(!devlist)
		return error != UPNPDISCOVER_SUCCESS ? error : UPNPCOMMAND_NO_IGD;
	if(igd) {
		devlist = keep_host(devlist, igd);
		if(!devlist)
			return UPNPCOMMAND_NO_IGD;
	}
	ret = UPNP_GetValidIGD(devlist, urls, data, lanaddr, lanaddrlen, NULL, 0);
	freeUPNPDevlist(devlist);
	if(ret < 0)
		return UPNPCOMMAND_MEM_ALLOC_ERROR;
	return ret == UPNP_NO_IGD ? UPNPCOMMAND_NO_IGD : UPNPCOMMAND_SUCCESS;
}

/* A pinhole needs an IPv6 address that is valid outside of the LAN */
static int is_usable_lanaddr(int family, const char * addr)
{
	if(family == AF_INET6)
		return strchr(addr, ':') && strncmp(addr, "fe80:", 5) != 0;
	return addr[0] && !strchr(addr, ':');
}

/* A mapping works without this address, so an error is not one of the caller */
static void get_external_ip(struct setup * s, int family)
{
	if(family == AF_INET6)
		strcpy(s->externalIP, s->intClient);
	else if(UPNP_GetExternalIPAddress(s->controlURL, s->servicetype,
	                                  s->externalIP) != UPNPCOMMAND_SUCCESS)
		s->externalIP[0] = '\0';
}

/* Without a router the values of the one before stay. When there was none,
 * intClient is the address that the system selects. */
static int find_router(struct setup * setup, int family)
{
	struct setup s = *setup;
	struct UPNPUrls urls;
	struct IGDdatas data;
	char lanaddr[64] = "";
	const char * inClient = s.inClient;
	const char * controlURL;
	const char * servicetype;
	int ret;

	memset(&urls, 0, sizeof(urls));
	memset(&data, 0, sizeof(data));
	ret = find_igd(family, s.igd[0] ? s.igd : NULL, &urls, &data, lanaddr, sizeof(lanaddr));
	if(ret != UPNPCOMMAND_SUCCESS)
		goto end;
	controlURL = family == AF_INET6 ? urls.controlURL_6FC : urls.controlURL;
	servicetype = family == AF_INET6 ? data.IPv6FC.servicetype : data.first.servicetype;
	if(!urls.rootdescURL || !controlURL || !servicetype[0]) {
		ret = UPNPCOMMAND_NO_IGD;
		goto end;
	}
	if(!inClient[0]) {
		lanaddr[strcspn(lanaddr, "%")] = '\0';	/* no scope */
		inClient = is_usable_lanaddr(family, lanaddr) ? lanaddr : NULL;
	}
	if(!inClient ||
	   !set_field(s.rootdescURL, sizeof(s.rootdescURL), urls.rootdescURL) ||
	   !set_field(s.controlURL, sizeof(s.controlURL), controlURL) ||
	   !set_field(s.servicetype, sizeof(s.servicetype), servicetype) ||
	   !set_field(s.intClient, sizeof(s.intClient), inClient)) {
		ret = UPNPCOMMAND_INVALID_ARGS;
		goto end;
	}
	*setup = s;
end:
	if(!setup->controlURL[0] && !setup->inClient[0] &&
	   (!upnp_getlocaladdr(family == AF_INET6, setup->intClient, sizeof(setup->intClient)) ||
	    !is_usable_lanaddr(family, setup->intClient)))
		setup->intClient[0] = '\0';
	FreeUPNPUrls(&urls);
	return ret;
}

int miniupnpc_mappings_setup(struct UPNPMappings * m, int family,
                             const char * igd, const char * inClient,
                             const char * desc, const char * leaseDuration)
{
	struct setup s;
	int i;

	if(family != AF_INET && family != AF_INET6)
		return UPNPCOMMAND_INVALID_ARGS;
	memset(&s, 0, sizeof(s));
	if(!set_field(s.igd, sizeof(s.igd), igd) ||
	   !set_field(s.inClient, sizeof(s.inClient), inClient) ||
	   !set_field(s.intClient, sizeof(s.intClient), inClient) ||
	   !set_field(s.desc, sizeof(s.desc), desc))
		return UPNPCOMMAND_INVALID_ARGS;
	if(leaseDuration)
		s.lease = (unsigned int)strtoul(leaseDuration, NULL, 10);
	if(s.lease == 0)
		s.lease = DEFAULT_LEASE;
	m->setup[family == AF_INET6] = s;
	/* this can be another router */
	for(i = 0; i < m->count; i++) {
		if(m->list[i].family == family && m->list[i].present)
			m->list[i].present = -1;
	}
	return UPNPCOMMAND_SUCCESS;
}

static int reserve_entry(struct UPNPMappings * m)
{
	struct mapping * list;
	int n;

	if(m->count < m->capacity)
		return 1;
	n = m->capacity ? m->capacity * 2 : 8;
	list = realloc(m->list, n * sizeof(*list));
	if(!list)
		return 0;
	m->list = list;
	m->capacity = n;
	return 1;
}

static int same_mapping(const struct mapping * a, const struct mapping * b)
{
	return a->family == b->family && a->protocol == b->protocol &&
	       !strcmp(a->extPort, b->extPort) &&
	       !strcmp(a->remoteHost, b->remoteHost) &&
	       !strcmp(a->remotePort, b->remotePort);
}

/* Store the result of a request for the mapping */
static int set_result(struct mapping * e, int ret, int present)
{
	e->last_error = ret;
	e->present = present;
	e->last_check = (unsigned int)time(NULL);
	return ret;
}

/* Create the mapping on the router, or renew it if the router has it */
static int send_mapping(const struct setup * s, struct mapping * e)
{
	const char * desc = s->desc[0] ? s->desc : NULL;
	char lease[12];
	int ret;

	(void)snprintf(lease, sizeof(lease), "%u", e->requested_lease);
	if(e->family == AF_INET6) {
		char uniqueID[8] = "";
		char proto[12];

		(void)snprintf(proto, sizeof(proto), "%d", e->protocol);
		ret = UPNP_AddPinhole(s->controlURL, s->servicetype, e->remoteHost,
		                      e->remotePort, s->intClient, e->intPort, proto,
		                      lease, uniqueID);
		if(ret == UPNPCOMMAND_SUCCESS && !uniqueID[0])
			ret = UPNPCOMMAND_INVALID_RESPONSE;
		if(ret == UPNPCOMMAND_SUCCESS)
			strcpy(e->uniqueID, uniqueID);
	} else if(e->any_port) {
		char reservedPort[6];

		ret = UPNP_AddAnyPortMapping(s->controlURL, s->servicetype, e->extPort,
		                             e->intPort, s->intClient, desc, proto_name(e),
		                             e->remoteHost, lease, reservedPort);
		if(ret == UPNPCOMMAND_SUCCESS) {
			strcpy(e->extPort, reservedPort);
			e->any_port = 0;
		}
	} else {
		ret = UPNP_AddPortMapping(s->controlURL, s->servicetype, e->extPort,
		                          e->intPort, s->intClient, desc, proto_name(e),
		                          e->remoteHost, lease);
	}
	if(ret == UPNPCOMMAND_SUCCESS) {
		upnp_gettimeofday(&e->added);
		return set_result(e, ret, 1);
	}
	/* Still absent if the router refused it. A pinhole without a reply has no
	 * uniqueID, so it is not one of the list. */
	if(!e->present && (ret > 0 || e->family == AF_INET6))
		return set_result(e, ret, 0);
	return set_result(e, ret, -1);
}

int miniupnpc_mappings_add_port(struct UPNPMappings * m, int family,
                                const char * extPort, const char * inPort,
                                const char * proto, const char * remoteHost,
                                const char * remotePort, int anyPort)
{
	struct mapping e;
	int i;

	if((family != AF_INET && family != AF_INET6) || !extPort || !inPort || !proto)
		return UPNPCOMMAND_INVALID_ARGS;
	if(!remotePort)
		remotePort = "0";
	if(family == AF_INET6) {
		/* a pinhole has no NAT: the external port is the internal port */
		if(!anyPort && atoi(extPort) != atoi(inPort))
			return UPNPCOMMAND_INVALID_ARGS;
		extPort = inPort;
	} else if(strcmp(remotePort, "0")) {
		/* AddPortMapping has no remote port */
		return UPNPCOMMAND_INVALID_ARGS;
	}
	memset(&e, 0, sizeof(e));
	e.family = family;
	if(!strcmp(proto, "TCP"))
		e.protocol = IPPROTO_TCP;
	else if(!strcmp(proto, "UDP"))
		e.protocol = IPPROTO_UDP;
	else
		return UPNPCOMMAND_INVALID_ARGS;
	if(!set_field(e.remoteHost, sizeof(e.remoteHost), remoteHost) ||
	   !set_field(e.remotePort, sizeof(e.remotePort), remotePort) ||
	   !set_field(e.extPort, sizeof(e.extPort), extPort) ||
	   !set_field(e.intPort, sizeof(e.intPort), inPort))
		return UPNPCOMMAND_INVALID_ARGS;
	for(i = 0; i < m->count; i++) {
		if(same_mapping(&m->list[i], &e))
			break;
	}
	if(i == m->count) {
		if(!reserve_entry(m))
			return UPNPCOMMAND_MEM_ALLOC_ERROR;
		m->list[m->count++] = e;
	} else if(strcmp(m->list[i].intPort, e.intPort)) {
		strcpy(m->list[i].intPort, e.intPort);
		if(m->list[i].present)
			m->list[i].present = -1;
	}
	m->list[i].requested_lease = m->setup[family == AF_INET6].lease;
	m->list[i].any_port = anyPort;
	return UPNPCOMMAND_SUCCESS;
}

static struct mapping * get_entry(struct UPNPMappings * m, int index)
{
	return index >= 0 && index < m->count ? &m->list[index] : NULL;
}

static int is_selected(const struct UPNPMappings * m, int i, int index)
{
	const struct mapping * e = &m->list[i];
	int failed = e->present != 1 || get_age(e) >= e->requested_lease;

	switch(index) {
	case UPNPMAPPINGS_ALL:
		return 1;
	case UPNPMAPPINGS_FAILED:
		return failed;
	case UPNPMAPPINGS_OK:
		return !failed;
	default:
		return index == i;
	}
}

/* Calls request() for each selected mapping. Returns the first error. */
static int request_selected(struct UPNPMappings * m, int index,
                            int (*request)(const struct setup *, struct mapping *))
{
	/* for AF_INET, AF_INET6 */
	int searched[2] = {0, 0}, found[2] = {UPNPCOMMAND_SUCCESS, UPNPCOMMAND_SUCCESS};
	int replied[2] = {0, 0};
	int i, ret = UPNPCOMMAND_SUCCESS;

	if(index < UPNPMAPPINGS_OK || index >= m->count)
		return UPNPCOMMAND_INVALID_ARGS;
	for(i = 0; i < m->count; i++) {
		struct mapping * e = &m->list[i];
		int ipv6 = e->family == AF_INET6;
		struct setup * s = &m->setup[ipv6];
		int error;

		if(!is_selected(m, i, index))
			continue;
		/* no reply the last time: the URL can change when the router restarts */
		if(!searched[ipv6] && (!s->controlURL[0] || e->last_error < 0)) {
			searched[ipv6] = 1;
			found[ipv6] = find_router(s, e->family);
		}
		if(found[ipv6] != UPNPCOMMAND_SUCCESS)
			error = set_result(e, found[ipv6], e->present ? -1 : 0);
		else
			error = request(s, e);
		if(error >= 0)
			replied[ipv6] = 1;
		if(ret == UPNPCOMMAND_SUCCESS)
			ret = error;
	}
	if(replied[0])
		get_external_ip(&m->setup[0], AF_INET);
	if(replied[1])
		get_external_ip(&m->setup[1], AF_INET6);
	return ret;
}

int miniupnpc_mappings_update(struct UPNPMappings * m, int index)
{
	return request_selected(m, index, send_mapping);
}

/* The router does not have the mapping. miniupnpd can answer 501 for an unknown
 * pinhole; a pinhole always has a lease, so it goes away in any case. */
static int is_missing(const struct mapping * e, int error)
{
	if(e->family == AF_INET6)
		return error == 704 || error == 501;	/* NoSuchEntry, ActionFailed */
	return error == 714;	/* NoSuchEntryInArray */
}

int miniupnpc_mappings_delete(struct UPNPMappings * m, int index)
{
	struct mapping * e = get_entry(m, index);
	struct setup * s;
	int ret = UPNPCOMMAND_SUCCESS;

	if(!e)
		return UPNPCOMMAND_INVALID_ARGS;
	/* When the mapping is absent, the port can belong to another host: no request */
	if(e->present) {
		s = &m->setup[e->family == AF_INET6];
		if(!s->controlURL[0])
			ret = find_router(s, e->family);
		if(ret != UPNPCOMMAND_SUCCESS)
			return set_result(e, ret, -1);
		if(e->family == AF_INET6)
			ret = UPNP_DeletePinhole(s->controlURL, s->servicetype, e->uniqueID);
		else
			ret = UPNP_DeletePortMapping(s->controlURL, s->servicetype, e->extPort,
			                             proto_name(e), e->remoteHost);
		if(ret != UPNPCOMMAND_SUCCESS && !is_missing(e, ret))
			return set_result(e, ret, -1);
	}
	m->list[index] = m->list[--m->count];
	return UPNPCOMMAND_SUCCESS;
}

static int ask_mapping(const struct setup * s, struct mapping * e)
{
	int ret, present = 1;

	if(e->family == AF_INET6) {
		int isWorking;
		if(!e->uniqueID[0])	/* never accepted */
			return UPNPCOMMAND_SUCCESS;
		ret = UPNP_CheckPinholeWorking(s->controlURL, s->servicetype,
		                               e->uniqueID, &isWorking);
		if(ret == 709)	/* NoTrafficReceived: the pinhole exists */
			ret = UPNPCOMMAND_SUCCESS;
	} else {
		char intClient[16], intPort[6];
		ret = UPNP_GetSpecificPortMappingEntry(s->controlURL, s->servicetype,
		                                       e->extPort, proto_name(e), e->remoteHost,
		                                       intClient, intPort, NULL, NULL, NULL);
		/* the port can belong to another host now */
		if(ret == UPNPCOMMAND_SUCCESS)
			present = !strcmp(intClient, s->intClient) &&
			          atoi(intPort) == atoi(e->intPort);
	}
	if(is_missing(e, ret))
		return set_result(e, UPNPCOMMAND_SUCCESS, 0);
	return set_result(e, ret, ret == UPNPCOMMAND_SUCCESS ? present : -1);
}

int miniupnpc_mappings_verify(struct UPNPMappings * m, int index)
{
	return request_selected(m, index, ask_mapping);
}
