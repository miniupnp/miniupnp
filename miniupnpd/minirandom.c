/* vim: tabstop=4 shiftwidth=4 noexpandtab
 * MiniUPnP project
 * http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * (c) 2026 Thomas Bernard
 * This software is subject to the conditions detailed
 * in the LICENCE file provided within the distribution */

#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <syslog.h>
#include "minirandom.h"
#include "config.h"

void seed_random(void)
{
/* arc4random_uniform() doesn't need any seed */
#ifndef HAVE_ARC4RANDOM_UNIFORM
	unsigned int seed;
#ifdef HAVE_GETENTROPY
	if(getentropy(&seed, sizeof(seed)) < 0) {
		syslog(LOG_ERROR, "getentropy(): %m");
		seed = (unsigned int)time(NULL);
	}
#else
	seed = (unsigned int)time(NULL);
#endif
	srandom(seed);
#endif
}

uint32_t random_uniform(uint32_t upper_bound)
{
#ifdef HAVE_ARC4RANDOM_UNIFORM
	return arc4random_uniform(upper_bound);
#else
	uint32_t limit = (1UL << 31) - ((1UL << 31) % upper_bound);
	uint32_t val;
	do {
		val = random();
	} while(val >= limit);
	return val % upper_bound;
#endif
}
