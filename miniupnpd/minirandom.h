/* vim: tabstop=4 shiftwidth=4 noexpandtab
 * MiniUPnP project
 * http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
 * (c) 2026 Thomas Bernard
 * This software is subject to the conditions detailed
 * in the LICENCE file provided within the distribution */

#ifndef MINIRANDOM_H_INCLUDED
#define MINIRANDOM_H_INCLUDED

/* for uint32_t */
#include <stdint.h>

/*! \file minirandom.h
 * \brief random function
 */

/*! \brief seed random generator if needed */
void seed_random(void);

/*! \brief get a pseudo-random value
 * \param[in] upper_bound
 * \return a uniformly-distributed value less than upper_bound */
uint32_t random_uniform(uint32_t upper_bound);

#endif
