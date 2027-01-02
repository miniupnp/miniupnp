/* Project: miniupnp
 * http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * This software is subject to the conditions detailed in the
 * LICENCE file provided within this distribution */
#ifndef UPNPMAPPING_H_INCLUDED
#define UPNPMAPPING_H_INCLUDED

/*! \file upnpmapping.h
 * \brief List of port mappings and pinholes with their lease
 */
#include "igd_desc_parse.h"
#include "miniupnpc_declspec.h"
#include "upnpcommands.h"

#ifdef __cplusplus
extern "C" {
#endif

/*! \brief The port mappings and pinholes that the application wants, with their
 * lease.
 *
 * miniupnpc_mappings_setup() and miniupnpc_mappings_add_port() only store what
 * the application wants. miniupnpc_mappings_update() finds the router and sends
 * the mappings. A mapping that fails stays in the list, with its error.
 *
 * miniupnpc_mappings_update(), miniupnpc_mappings_verify() and
 * miniupnpc_mappings_delete() wait for the router. No other call uses the
 * network.
 *
 * Threads can use different lists at the same time. Calls on the same list
 * need a lock in the application.
 *
 * An error is a negative UPNPCOMMAND_* or UPNPDISCOVER_* value, or the error
 * code in the SOAP reply of the router. strupnperror() (upnperrors.h) gives
 * the text of both.
 *
 * Example: examples/mappinglist.c */
struct UPNPMappings;

/*! \brief Local mapping status. No router query is made.
 *
 * intClient is the address of miniupnpc_mappings_setup(). Without one, an update
 * selects it: the address that reaches the router, or the one for the internet
 * when there is no router. "" before that, or when there is no such address.
 *
 * rootdescURL, controlURL, servicetype and externalIP are "" until the router is
 * found. externalIP is the address that the router gave in the last update or
 * verify; for AF_INET6 it is intClient, because a pinhole has no NAT.
 *
 * present is 1 when the router accepted the mapping, 0 when it does not have it:
 * not sent yet, refused, or missing in a verify. It is -1 when a mapping that it
 * had, or can have, got an error or a new setup.
 *
 * last_check is 0 before the first update. It is also set when the update failed.
 * It is the time of day, so it can jump when the clock is set. */
struct UPNPMappingStatus {
	unsigned int size;                  /* caller sets sizeof(struct UPNPMappingStatus) */
	int family;                         /* AF_INET (IPv4 port mapping) / AF_INET6 (IPv6 pinhole) */
	int protocol;                       /* IP protocol number: 6 TCP, 17 UDP */
	char rootdescURL[2*MINIUPNPC_URL_MAXSIZE];	/* igd for a later miniupnpc_mappings_setup() */
	char controlURL[2*MINIUPNPC_URL_MAXSIZE];	/* base URL + path */
	char servicetype[MINIUPNPC_URL_MAXSIZE];
	char remoteHost[256];               /* address or host name; "" = any */
	char remotePort[6];                 /* "0" = any, always for AF_INET */
	char extPort[6];                    /* IPv6: same as intPort (no NAT) */
	char externalIP[64];                /* address for remote hosts */
	char intClient[64];
	char intPort[6];
	char desc[80];                      /* not sent for AF_INET6 */
	char proto[6];                      /* "TCP"/"UDP" for both families */
	char uniqueID[8];                   /* AF_INET6 only */
	unsigned int requested_lease;       /* seconds */
	unsigned int age;                   /* seconds since the last successful update */
	unsigned int lease_left;            /* local estimate; 0 when expired or not present */
	int last_error;                     /* result of the last update, verify or delete; 0 = success */
	unsigned int last_check;            /* time of last_error, seconds since 1970; 0 = never */
	const char * last_error_text;       /* strupnperror(last_error) */
	int present;                        /* on the router: 1 yes, 0 no, -1 not known */
};

/*! \brief Create an empty list. Return NULL when out of memory. */
MINIUPNP_LIBSPEC struct UPNPMappings * miniupnpc_mappings_new(void);

/*! \brief Free the list. The mappings stay on the router. */
MINIUPNP_LIBSPEC void miniupnpc_mappings_free(struct UPNPMappings * m);

/*! \brief Set what the mappings of a family share. No request is made.
 *
 * family is AF_INET for IPv4 port mappings (WANIPConnection) or AF_INET6 for
 * IPv6 pinholes (WANIPv6FirewallControl). A family without a setup has the
 * defaults: NULL for each argument.
 *
 * igd is one of:
 * - NULL: search for a router. About 2 seconds, but 8 (AF_INET) or 16
 *   (AF_INET6) when there is none.
 * - an IP address: search, but use only the router with this address in the URL
 *   of its root description. For AF_INET6, write it as in that URL.
 * - the URL of the root description (rootdescURL in struct UPNPMappingStatus or
 *   struct UPNPUrls): no search. The URL can change when the router restarts.
 *
 * inClient is the IP address of the computer that gets the traffic. NULL is the
 * address of this computer.
 *
 * desc can be NULL. It is not sent for AF_INET6.
 *
 * leaseDuration NULL or "0" is "3600", the recommended lease (UPnP
 * WANIPConnection:2): there are no permanent mappings in the list. Renew a
 * mapping with miniupnpc_mappings_update() before the lease ends.
 *
 * A new setup is for all mappings of the family, from the next update. A mapping
 * keeps its lease.
 * #UPNPCOMMAND_INVALID_ARGS if a string does not fit; the setup from before
 * stays. */
MINIUPNP_LIBSPEC int
miniupnpc_mappings_setup(struct UPNPMappings * m, int family,
                         const char * igd, const char * inClient,
                         const char * desc, const char * leaseDuration);

/*! \brief Add a mapping to the list. No request is made: call
 * miniupnpc_mappings_update() after it.
 *
 * proto is "TCP" or "UDP". remoteHost NULL is any host. remotePort NULL or "0"
 * is any port; AF_INET has no other choice.
 *
 * With anyPort 0 the external port is exactly extPort. Otherwise the router can
 * select another one: IPv4 sends UPNP_AddAnyPortMapping(), IPv6 always uses
 * inPort. extPort in struct UPNPMappingStatus is the selected port after the
 * update.
 *
 * A mapping that is already in the list stays one entry; it gets the inPort and
 * the lease of this call. #UPNPCOMMAND_INVALID_ARGS if proto is not "TCP" or
 * "UDP", if a string does not fit in struct UPNPMappingStatus, if AF_INET has a
 * remotePort, or if an AF_INET6 extPort is not inPort and anyPort is 0. */
MINIUPNP_LIBSPEC int
miniupnpc_mappings_add_port(struct UPNPMappings * m, int family,
                            const char * extPort, const char * inPort,
                            const char * proto, const char * remoteHost,
                            const char * remotePort, int anyPort);

/*! \brief index of miniupnpc_mappings_update() and miniupnpc_mappings_verify()
 * for all mappings */
#define UPNPMAPPINGS_ALL (-1)
/*! \brief the same, for the mappings that are not on the router: present is not 1,
 * or the lease ended. The others get no request. */
#define UPNPMAPPINGS_FAILED (-2)
/*! \brief the same, for the other mappings: present is 1 and the lease did not
 * end. A renewal that does not wait for a router that is missing. */
#define UPNPMAPPINGS_OK (-3)

/*! \brief Create a mapping on the router, or renew its lease.
 *
 * index is one mapping, #UPNPMAPPINGS_ALL, #UPNPMAPPINGS_FAILED or
 * #UPNPMAPPINGS_OK. The return value is the first error; the status has the
 * result of each mapping.
 *
 * The router is searched for (see miniupnpc_mappings_setup()) in the first
 * update after a setup, and when the last request had no reply. This
 * is done at most one time for each family in a call.
 *
 * The uniqueID of a pinhole can change.
 * #UPNPCOMMAND_NO_IGD if there is no router, or it has no service for the
 * family. #UPNPCOMMAND_INVALID_ARGS if inClient is NULL and the address of this
 * computer cannot be used: for AF_INET6, when the router has a link-local
 * address. #UPNPCOMMAND_INVALID_RESPONSE if the router gives no UniqueID. */
MINIUPNP_LIBSPEC int
miniupnpc_mappings_update(struct UPNPMappings * m, int index);

/*! \brief Ask the router if it still has a mapping, and set present.
 *
 * index, the return value and the search for the router are those of
 * miniupnpc_mappings_update().
 *
 * present is 0 also when the external port now belongs to another host. The
 * mapping stays in the list: miniupnpc_mappings_update() creates it again.
 * A pinhole that the router never accepted has no uniqueID: no request is made. */
MINIUPNP_LIBSPEC int
miniupnpc_mappings_verify(struct UPNPMappings * m, int index);

/*! \brief Delete a mapping on the router and in the list.
 *
 * The last entry moves to index: delete from the last to the first in a loop.
 * It is a success when the router does not have the mapping any more. When present
 * is 0 no request is made: the port can belong to another host.
 * On an error the entry stays in the list. */
MINIUPNP_LIBSPEC int
miniupnpc_mappings_delete(struct UPNPMappings * m, int index);

/*! \brief Return the number of mappings in the list. */
MINIUPNP_LIBSPEC int miniupnpc_mappings_count(const struct UPNPMappings * m);

/*! \brief Return the seconds until the next miniupnpc_mappings_update(), or -1
 * when the list is empty. No request is made.
 *
 * It is the shortest time of all mappings. A mapping is due half of its lease
 * after the last successful update, or after the last error. It is due now (0)
 * when it was not sent yet, or when miniupnpc_mappings_verify() did not find it.
 * An application can wait less, to try the mappings that failed again. */
MINIUPNP_LIBSPEC int miniupnpc_mappings_next(const struct UPNPMappings * m);

/*! \brief Read an entry. Set st->size to sizeof(*st) first.
 * Return #UPNPCOMMAND_INVALID_ARGS for a bad index, NULL or short buffer,
 * otherwise #UPNPCOMMAND_SUCCESS. */
MINIUPNP_LIBSPEC int
miniupnpc_mappings_status(const struct UPNPMappings * m, int index,
                          struct UPNPMappingStatus * st);

#ifdef __cplusplus
}
#endif

#endif
