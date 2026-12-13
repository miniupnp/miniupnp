/* $Id: upnpsoap.h,v 1.8 2007/02/07 22:16:19 nanard Exp $ */
/* MiniUPnP project
 * http://miniupnp.free.fr/ or http://miniupnp.tuxfamily.org/
 * (c) 2006 Thomas Bernard
 * This software is subject to the conditions detailed
 * in the LICENCE file provided within the distribution */

#ifndef UPNPSOAP_H_INCLUDED
#define UPNPSOAP_H_INCLUDED

/* ExecuteSoapAction():
 * this method executes the requested Soap Action */
void
ExecuteSoapAction(struct upnphttp *, const char *, int);

/* UPnP Device Architecture 1.0, 3.2.2 Control: Action error */
#define UPNP_ERR_401_INVALID_ACTION                        401
#define UPNP_ERR_402_INVALID_ARGS                          402
#define UPNP_ERR_404_INVALID_VAR                           404
#define UPNP_ERR_501_ACTION_FAILED                         501
#define UPNP_ERR_600_ARGUMENT_VALUE_INVALID                600
#define UPNP_ERR_606_ACTION_NOT_AUTHORIZED                 606

/* WANIPv6FirewallControl:1 */
#define UPNP_ERR_701_PINHOLE_SPACE_EXHAUSTED               701
#define UPNP_ERR_702_FIREWALL_DISABLED                     702
#define UPNP_ERR_703_INBOUND_PINHOLE_NOT_ALLOWED           703
#define UPNP_ERR_704_NO_SUCH_ENTRY                         704
#define UPNP_ERR_705_PROTOCOL_NOT_SUPPORTED                705
#define UPNP_ERR_706_INTERNAL_PORT_WILDCARDING_NOT_ALLOWED 706
#define UPNP_ERR_707_PROTOCOL_WILDCARDING_NOT_ALLOWED      707
#define UPNP_ERR_708_WILDCARD_NOT_PERMITTED_IN_SRC_IP      708
#define UPNP_ERR_709_NO_TRAFFIC_RECEIVED                   709

/* WANIPConnection:1 and WANIPConnection:2 */
#define UPNP_ERR_713_SPECIFIED_ARRAY_INDEX_INVALID         713
#define UPNP_ERR_714_NO_SUCH_ENTRY_IN_ARRAY                714
#define UPNP_ERR_716_WILDCARD_NOT_PERMITTED_IN_EXT_PORT    716
#define UPNP_ERR_718_CONFLICT_IN_MAPPING_ENTRY             718
#define UPNP_ERR_726_REMOTE_HOST_ONLY_SUPPORTS_WILDCARD    726

/* WANIPConnection:2 only */
#define UPNP_ERR_728_NO_PORT_MAPS_AVAILABLE                728
#define UPNP_ERR_729_CONFLICT_WITH_OTHER_MECHANISMS        729
#define UPNP_ERR_730_PORT_MAPPING_NOT_FOUND                730
#define UPNP_ERR_731_READ_ONLY                             731
#define UPNP_ERR_733_INCONSISTENT_PARAMETER                733

/* Layer3Forwarding:1 */
#define UPNP_ERR_720_INVALID_DEVICE_UUID                   720
#define UPNP_ERR_721_INVALID_SERVICE_ID                    721

/* SoapError():
 * sends a correct SOAP error with an UPNPError code and
 * the description that goes with it */
void
SoapError(struct upnphttp * h, int errCode);

#endif

