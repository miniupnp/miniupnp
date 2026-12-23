/* vim: tabstop=4 shiftwidth=4 noexpandtab
 * Project : miniupnp
 * Web : http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * This software is subject to the conditions detailed in the
 * LICENCE file provided in this distribution.
 * */
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif
#include "upnpcommands.h"
#include "upnpmapping.h"

/* runs the UPnP commands against the canned replies of
 * "minihttptestserver" /ctl. Usage: testupnpcommands <controlURL> */

static const char wanip[] = "urn:schemas-upnp-org:service:WANIPConnection:2";
static const char wanipv6[] = "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1";

static int failures = 0;

static void check_int(const char * what, int got, int expected)
{
	if(got != expected) {
		printf("FAILED %s: got %d, expected %d\n", what, got, expected);
		failures++;
	} else {
		printf("ok %s\n", what);
	}
}

static void check_str(const char * what, const char * got, const char * expected)
{
	if(strcmp(got, expected) != 0) {
		printf("FAILED %s: got \"%s\", expected \"%s\"\n", what, got, expected);
		failures++;
	} else {
		printf("ok %s\n", what);
	}
}

int main(int argc, char * * argv)
{
	const char * url;
	struct UPNPMappings * m;
	struct UPNPMappingStatus st;
	char reservedPort[6] = "";
	char intClient[16] = "";
	char intPort[6] = "";
	char leaseDuration[16] = "";
	char uniqueID[8] = "";
	int isWorking = 0;

	if(argc < 2) {
		printf("Usage: %s <controlURL>\n", argv[0]);
		return 1;
	}
	url = argv[1];

	check_int("AddPortMapping",
	          UPNP_AddPortMapping(url, wanip, "1000", "1000", "192.168.1.10",
	                              NULL, "TCP", NULL, "3600"),
	          UPNPCOMMAND_SUCCESS);
	check_int("AddAnyPortMapping",
	          UPNP_AddAnyPortMapping(url, wanip, "1000", "1000", "192.168.1.10",
	                                 NULL, "TCP", NULL, "3600", reservedPort),
	          UPNPCOMMAND_SUCCESS);
	check_str("AddAnyPortMapping reservedPort", reservedPort, "1001");
	check_int("GetSpecificPortMappingEntry 1000",
	          UPNP_GetSpecificPortMappingEntry(url, wanip, "1000", "TCP", NULL,
	                                           intClient, intPort, NULL, NULL,
	                                           leaseDuration),
	          UPNPCOMMAND_SUCCESS);
	check_str("GetSpecificPortMappingEntry intClient", intClient, "192.168.1.10");
	check_str("GetSpecificPortMappingEntry intPort", intPort, "1000");
	check_str("GetSpecificPortMappingEntry leaseDuration", leaseDuration, "3000");
	check_int("GetSpecificPortMappingEntry 2000",
	          UPNP_GetSpecificPortMappingEntry(url, wanip, "2000", "TCP", NULL,
	                                           intClient, intPort, NULL, NULL,
	                                           leaseDuration),
	          714);
	check_int("DeletePortMapping 1000",
	          UPNP_DeletePortMapping(url, wanip, "1000", "TCP", NULL),
	          UPNPCOMMAND_SUCCESS);
	check_int("DeletePortMapping 2000",
	          UPNP_DeletePortMapping(url, wanip, "2000", "TCP", NULL),
	          714);
	check_int("DeletePortMappingRange",
	          UPNP_DeletePortMappingRange(url, wanip, "1000", "1005", "TCP", "0"),
	          UPNPCOMMAND_SUCCESS);

	check_int("AddPinhole",
	          UPNP_AddPinhole(url, wanipv6, "", "0", "2001:db8::10", "51413",
	                          "17", "3600", uniqueID),
	          UPNPCOMMAND_SUCCESS);
	check_str("AddPinhole uniqueID", uniqueID, "7");
	check_int("UpdatePinhole",
	          UPNP_UpdatePinhole(url, wanipv6, "7", "100"),
	          UPNPCOMMAND_SUCCESS);
	check_int("CheckPinholeWorking 7",
	          UPNP_CheckPinholeWorking(url, wanipv6, "7", &isWorking),
	          UPNPCOMMAND_SUCCESS);
	check_int("CheckPinholeWorking isWorking", isWorking, 1);
	check_int("CheckPinholeWorking 8",
	          UPNP_CheckPinholeWorking(url, wanipv6, "8", &isWorking),
	          704);
	check_int("DeletePinhole 7",
	          UPNP_DeletePinhole(url, wanipv6, "7"),
	          UPNPCOMMAND_SUCCESS);
	check_int("DeletePinhole 8",
	          UPNP_DeletePinhole(url, wanipv6, "8"),
	          704);

	/* the mapping list, on top of the same commands */
	m = miniupnpc_mappings_new();
	if(!m) {
		printf("miniupnpc_mappings_new() FAILED\n");
		return 1;
	}
	st.size = sizeof(st);
	check_int("mappings_setup",
	          miniupnpc_mappings_setup(m, AF_INET, url, NULL, NULL, "3600"),
	          UPNPCOMMAND_SUCCESS);
	check_int("mappings_add_port",
	          miniupnpc_mappings_add_port(m, AF_INET, "1000", "1000", "TCP", NULL,
	                                      NULL, 0),
	          UPNPCOMMAND_SUCCESS);
	check_int("mappings_update, this computer", miniupnpc_mappings_update(m, 0), UPNPCOMMAND_SUCCESS);
	check_int("mappings_status", miniupnpc_mappings_status(m, 0, &st), UPNPCOMMAND_SUCCESS);
	check_str("address of this computer", st.intClient, "127.0.0.1");
	check_str("external address", st.externalIP, "203.0.113.1");
	check_int("mappings_setup, inClient",
	          miniupnpc_mappings_setup(m, AF_INET, url, "192.168.1.10", NULL, "3600"),
	          UPNPCOMMAND_SUCCESS);
	check_int("mappings_setup, IPv6",
	          miniupnpc_mappings_setup(m, AF_INET6, url, NULL, NULL, "3600"),
	          UPNPCOMMAND_SUCCESS);
	check_int("mappings_add_port, IPv6",
	          miniupnpc_mappings_add_port(m, AF_INET6, "51413", "51413", "UDP", NULL,
	                                      NULL, 0),
	          UPNPCOMMAND_SUCCESS);
	check_int("mappings_update, no IPv6 address", miniupnpc_mappings_update(m, UPNPMAPPINGS_ALL), UPNPCOMMAND_INVALID_ARGS);
	check_int("mappings_status port", miniupnpc_mappings_status(m, 0, &st), UPNPCOMMAND_SUCCESS);
	check_int("port present", st.present, 1);
	check_int("mappings_setup, IPv6, inClient",
	          miniupnpc_mappings_setup(m, AF_INET6, url, "2001:db8::10", NULL, "3600"),
	          UPNPCOMMAND_SUCCESS);
	check_int("mappings_update", miniupnpc_mappings_update(m, UPNPMAPPINGS_ALL), UPNPCOMMAND_SUCCESS);
	check_int("mappings_status pinhole", miniupnpc_mappings_status(m, 1, &st), UPNPCOMMAND_SUCCESS);
	check_str("pinhole uniqueID", st.uniqueID, "7");
	check_int("mappings_verify port", miniupnpc_mappings_verify(m, 0), UPNPCOMMAND_SUCCESS);
	check_int("mappings_verify pinhole", miniupnpc_mappings_verify(m, 1), UPNPCOMMAND_SUCCESS);
	check_int("mappings_status port", miniupnpc_mappings_status(m, 0, &st), UPNPCOMMAND_SUCCESS);
	check_int("verified port present", st.present, 1);
	check_int("mappings_status pinhole", miniupnpc_mappings_status(m, 1, &st), UPNPCOMMAND_SUCCESS);
	check_int("verified pinhole present", st.present, 1);
	check_int("mappings_delete pinhole", miniupnpc_mappings_delete(m, 1), UPNPCOMMAND_SUCCESS);
	check_int("mappings_delete port", miniupnpc_mappings_delete(m, 0), UPNPCOMMAND_SUCCESS);
	check_int("mappings_count", miniupnpc_mappings_count(m), 0);
	miniupnpc_mappings_free(m);

	if(failures > 0) {
		printf("%d test(s) FAILED\n", failures);
		return 1;
	}
	return 0;
}
