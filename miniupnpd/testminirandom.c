/* vim: tabstop=4 shiftwidth=4 noexpandtab
 * MiniUPnP project
 * http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * (c) 2026 Thomas Bernard
 * This software is subject to the conditions detailed
 * in the LICENCE file provided within the distribution */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "minirandom.h"
#include "config.h"

int main(int argc, char * * argv)
{
	unsigned long l;
	unsigned long upper_bound = 13;
	unsigned long rounds = 1000 * upper_bound;
	unsigned long * frequencies;
	unsigned long long ekhi2 = 0;
	unsigned long fexpected;

	if(argc > 1) {
		if(strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
			printf("Usage: %s [rounds [upper_bound]]\n", argv[0]);
			printf("default values : rounds=%lu upper_bound=%lu\n", rounds, upper_bound);
			return 0;
		}
		rounds = strtoul(argv[1], NULL, 0);
		if(argc > 2) {
			upper_bound = strtoul(argv[2], NULL, 0);
		}
	}

#ifdef HAVE_ARC4RANDOM_UNIFORM
	printf("test with arc4random_uniform()\n");
#else
	printf("test with random()\n");
#endif

	frequencies = calloc(upper_bound, sizeof(unsigned long));
	if(frequencies == NULL) {
		fprintf(stderr, "failed to allocate %lu bytes\n", upper_bound * sizeof(unsigned long));
		return 1;
	}

	printf("getting %lu values between 0 and %lu...\n", rounds, upper_bound - 1);
	for(l = rounds; l > 0; l--) {
		uint32_t r = random_uniform(upper_bound);
		if(r >= upper_bound) {
			fprintf(stderr, "ERROR : %lu >= %lu\n", (unsigned long)r, upper_bound);
			free(frequencies);
			return 1;
		}
		frequencies[r]++;
	}

	fexpected = rounds / upper_bound;
	for(l = 0; l < upper_bound; l++) {
		long d = (long)(frequencies[l] - fexpected);
		/*printf("frequency(%lu) = %lu d=%ld\n", l, frequencies[l], d);*/
		ekhi2 += (unsigned long)(d * d);
	}
	printf("khi2 = %llu / %lu = %llu\n", ekhi2, fexpected, ekhi2 / fexpected);

	free(frequencies);
	return 0;
}
