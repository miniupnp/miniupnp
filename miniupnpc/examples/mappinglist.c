/* Project : miniupnp
 * Web : http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * This software is subject to the conditions detailed in the
 * LICENCE file provided in this distribution.
 * */

/* Interactive example of the mapping list (upnpmapping.h): adds port 8080 for
 * TCP and UDP, as IPv4 port mappings and as IPv6 pinholes. Then it reads
 * commands: see help(). The mappings are deleted at the end.
 *
 * usage: mappinglist [IPv4 router [IPv6 router]]
 * A router is its address or the URL of its description. Default: search. */
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif
#include "upnpmapping.h"
#include "upnperrors.h"

/* A return value is 0, an error of the library (negative) or the error code in
 * the SOAP reply of the router, for example 718. strupnperror() has a text for
 * all of them. */
static int check(const char * what, int ret)
{
	if(ret != UPNPCOMMAND_SUCCESS)
		(void)fprintf(stderr, "%s: error %d (%s)\n", what, ret, strupnperror(ret));
	return ret == UPNPCOMMAND_SUCCESS;
}

/* Only stores what this program wants: no error of the router here */
static void add(struct UPNPMappings * m, int family, const char * igd)
{
	/* the address of this computer, and the default lease */
	check("setup", miniupnpc_mappings_setup(m, family, igd, NULL, "example", NULL));
	check("add", miniupnpc_mappings_add_port(m, family, "8080", "8080", "TCP",
	                                         NULL, NULL, 0));
	check("add", miniupnpc_mappings_add_port(m, family, "8080", "8080", "UDP",
	                                         NULL, NULL, 0));
}

static void show(const struct UPNPMappings * m)
{
	struct UPNPMappingStatus st;
	char when[20];
	time_t t;
	int i;

	st.size = sizeof(st);
	for(i = 0; i < miniupnpc_mappings_count(m); i++) {
		if(check("status", miniupnpc_mappings_status(m, i, &st))) {
			t = (time_t)st.last_check;
			if(!t || !strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", localtime(&t)))
				strcpy(when, "never");
			printf("%d: %s %s %s port %s -> %s port %s: %s, lease %u s, %u s left, last request: %s (%s)\n",
			       i, st.family == AF_INET6 ? "IPv6" : "IPv4", st.proto,
			       st.externalIP[0] ? st.externalIP : "(not known)", st.extPort,
			       st.intClient[0] ? st.intClient : "(not known)", st.intPort,
			       st.present < 0 ? "not known if on the router" :
			       st.present ? "is on the router" : "is NOT on the router",
			       st.requested_lease, st.lease_left, st.last_error_text, when);
		}
	}
	i = miniupnpc_mappings_next(m);
	if(i > 0)
		printf("recommended: update in %d min\n", (i + 59) / 60);
	else if(i == 0)
		printf("recommended: update now\n");
}

static void help(void)
{
	printf("a      setup, add the mappings and send them (again)\n"
	       "s      status\n"
	       "u [N]  update mapping N, or all: sends it, or renews the lease\n"
	       "u f    update only the mappings that failed\n"
	       "u o    update only the mappings that are OK\n"
	       "d [N]  delete mapping N, or all\n"
	       "h      help\n"
	       "q      delete all and quit\n");
}

/* mapping n, or all of them if n is -1 */
static void delete(struct UPNPMappings * m, int n)
{
	int first = n < 0 ? 0 : n;
	int i = n < 0 ? miniupnpc_mappings_count(m) - 1 : n;

	/* last first, because a delete moves the last entry */
	for(; i >= first; i--)
		check("delete", miniupnpc_mappings_delete(m, i));
}

int main(int argc, char * * argv)
{
	const char * igd4 = argc > 1 ? argv[1] : NULL;	/* NULL: search */
	const char * igd6 = argc > 2 ? argv[2] : NULL;
	struct UPNPMappings * m;
	char line[32];
	char command = 'a';
	char arg;
	int n = UPNPMAPPINGS_ALL;
#ifdef _WIN32
	WSADATA wsaData;
	if(WSAStartup(MAKEWORD(2,2), &wsaData) != NO_ERROR) {
		fprintf(stderr, "WSAStartup() failed.\n");
		return 1;
	}
#endif

	m = miniupnpc_mappings_new();
	if(!m)
		return 1;
	help();
	while(command != 'q') {
		switch(command) {
		case 'a':
			add(m, AF_INET, igd4);
			add(m, AF_INET6, igd6);
			check("update", miniupnpc_mappings_update(m, UPNPMAPPINGS_ALL));
			show(m);
			break;
		case 's':
			show(m);
			break;
		case 'u':
			check("update", miniupnpc_mappings_update(m, n));
			show(m);
			break;
		case 'd':
			delete(m, n);
			show(m);
			break;
		default:
			help();
		}
		printf("> ");
		(void)fflush(stdout);
		n = UPNPMAPPINGS_ALL;
		arg = '\0';
		if(!fgets(line, sizeof(line), stdin))
			command = 'q';
		else if(sscanf(line, " %c %c", &command, &arg) < 1)
			command = 'h';
		else if(arg == 'f' && command != 'd')
			n = UPNPMAPPINGS_FAILED;
		else if(arg == 'o' && command != 'd')
			n = UPNPMAPPINGS_OK;
		else if(arg && (sscanf(line, " %*c %d", &n) != 1 || n < 0))
			command = 'h';
	}
	delete(m, -1);
	miniupnpc_mappings_free(m);
#ifdef _WIN32
	WSACleanup();
#endif
	return 0;
}
