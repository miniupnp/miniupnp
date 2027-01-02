/* $Id: upnppermissions.h,v 1.14 2023/02/11 23:02:17 nanard Exp $ */
/* MiniUPnP project
 * http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * (c) 2006-2026 Thomas Bernard
 * This software is subject to the conditions detailed
 * in the LICENCE file provided within the distribution */

#ifndef UPNPPERMISSIONS_H_INCLUDED
#define UPNPPERMISSIONS_H_INCLUDED

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "config.h"

#ifdef ENABLE_REGEX
#include <regex.h>
#endif

extern uint16_t default_min_port;
extern uint16_t default_max_port;

/*! \file upnppermissions.h
 * \brief permissions for allowed or forbidden port mappings
 *
 * UPnP permission rule samples:
 * - allow 1024-65535 192.168.3.0/24 1024-65535
 * - deny 0-65535 192.168.1.125/32 0-65535 */

/*! \brief permission item */
struct upnpperm {
	enum {UPNPPERM_ALLOW=1, UPNPPERM_DENY=2 } type;
				/*!< is it an allow or deny permission rule ? */
	u_short eport_min, eport_max;	/*!< external port range */
	struct in_addr address, mask;	/*!< ip/mask */
	u_short iport_min, iport_max;	/*!< internal port range */
	char * re;	/*!< optional regex */
#ifdef ENABLE_REGEX
	regex_t regex;	/*! matching regex */
#endif
};

/*! \brief parse a permission line
 *
 * line samples :
 * - allow 1024-65535 192.168.3.0/24 1024-65535
 * - allow 22 192.168.4.33/32 22
 * - deny 0-65535 0.0.0.0/0 0-65535
 *
 * \param[out] perm
 * \param[in] p
 * \return 0 : line read okay, -1 : error reading line */
int
read_permission_line(struct upnpperm * perm,
                     const char * p);

/*! \brief free memory
 *
 * for instance, free all memory reserved for the regex
 * \param[in,out] perm */
void
free_permission_line(struct upnpperm * perm);

/*! \brief check a port mapping against the permissions
 * \param[in] permary array of permissions
 * \param[in] n_perms array size
 * \param[in] eport port mapping external port
 * \param[in] address port mapping internal address
 * \param[in] iport port mapping internal port
 * \param[in] desc port mapping description
 * \return 0 if the upnp rule should be rejected,
 *          1 if it could be accepted */
int
check_upnp_rule_against_permissions(const struct upnpperm * permary,
                                    int n_perms,
                                    u_short eport, struct in_addr address,
                                    u_short iport, const char * desc);

/*! \brief Build an array of all allowed external ports (for the address and internal port)
 *
 * when a rule with a description regex applies: the array ignores the regex,
 * so it is not exact and check_upnp_rule_against_permissions() decides
 * \param[out] allowed an array of 2048 32 bits unsigned ints = 65536 bits
 * \param[in] permary the array of permissions
 * \param[in] n_perms array size
 * \param[in] addr internal address
 * \param[in] iport internal port
 * \return -1 if a regex should apply or the number of allowed external ports
 */
int
get_permitted_ext_ports(uint32_t * allowed,
                        const struct upnpperm * permary, int n_perms,
                        in_addr_t addr, u_short iport);

#ifdef USE_MINIUPNPDCTL
void
write_permlist(int fd, const struct upnpperm * permary,
               int nperms);
#endif

#endif
