/* $Id: upnputils.h,v 1.13 2025/04/21 22:56:49 nanard Exp $ */
/* MiniUPnP project
 * http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * (c) 2011-2026 Thomas Bernard
 * This software is subject to the conditions detailed
 * in the LICENCE file provided within the distribution */

#ifndef UPNPUTILS_H_INCLUDED
#define UPNPUTILS_H_INCLUDED

/*! \file upnputils.h
 * \brief utility functions
 */

/*! \brief convert a struct sockaddr to a human readable string.
 * `[ipv6]:port` or `ipv4:port`
 * \param[in] addr address
 * \param[out] str buffer
 * \param[in] size buffer size
 * \return the number of characters used (as snprintf)
 */
int
sockaddr_to_string(const struct sockaddr * addr, char * str, size_t size);

/*! \brief set the file descriptor as non blocking
 * \param[in] fd file descriptor
 * \return 0 in case of failure, 1 in case of success
 */
int
set_non_blocking(int fd);

/*! \brief get the LAN which the peer belongs to
 * \param[in] peer address
 * \return NULL in case of error
 */
struct lan_addr_s *
get_lan_for_peer(const struct sockaddr * peer);

/**
 * get the time for upnp (release expiration, etc.)
 * Similar to a monotonic time(NULL)
 */
time_t upnp_time(void);

/*! \brief get either the machine or the daemon uptime
 * depending on system_uptime / -U option
 */
time_t upnp_get_uptime(void);

/**
 * get the time for upnp
 * Similar to a monotonic gettimeofday(tv, NULL)
 */
int upnp_gettimeofday(struct timeval * tv);

/*!
 * convert the string "UDP" or "TCP" to IPPROTO_UDP and IPPROTO_UDP
 * \param[in] protocol "UDP" or "TCP" (or "UDPLITE")
 * \return IPPROTO_UDP or IPPROTO_TCP (or IPPROTO_UDPLITE) or -1 for error
 */
int proto_atoi(const char * protocol);

/*!
 * convert IPPROTO_UDP, IPPROTO_UDP, etc. to "UDP", "TCP"
 * \param[in] proto IPPROTO_UDP or IPPROTO_TCP (or IPPROTO_UDPLITE)
 * \return "UDP" or "TCP" (or "UDPLITE") or "*UNKNOWN*"
 */
const char * proto_itoa(int proto);

/*!
 * check a host name (RFC 1123 2.1): one or more labels of letters, digits
 * and hyphens, no hyphen first or last in a label, a last label that starts
 * with a letter, at most 253
 * characters without the root dot. The last label rule keeps "1234" and
 * "1.2.3", which getaddrinfo() reads as IPv4 addresses, out.
 * \param[in] name the name to check
 * \return 1 if name is a host name, 0 if not
 */
int is_hostname(const char * name);

/**
 * define portability macros
 */
#if defined(__sun)
static __inline size_t _sa_len(const struct sockaddr *addr)
{
        if (addr->sa_family == AF_INET)
                return (sizeof(struct sockaddr_in));
        else if (addr->sa_family == AF_INET6)
                return (sizeof(struct sockaddr_in6));
        else
                return (sizeof(struct sockaddr));
}
# define SA_LEN(sa) (_sa_len(sa))
#else
#if !defined(SA_LEN)
# define SA_LEN(sa) ((sa)->sa_len)
#endif
#endif

#ifndef MAX
# define MAX(a,b) (((a)>(b))?(a):(b))
#endif

#ifdef NO_STRNDUP
char * strndup_impl(const char * str, size_t len);
#define strndup strndup_impl
#endif /* NO_STRNDUP */

#endif
