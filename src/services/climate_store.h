#pragma once

#include <stdint.h>

#include "services/climate_rules.h"

// What the scale keeps of the room climate: the smoothed current value and
// the last 24 hours in ten minute slots, in RAM (about 600 bytes). Fed by
// the climate sensor driver from the loop task; read by the web page and the
// display from the same task.

void climateStoreAdd(float temp_c, float rh_pct, uint32_t now_ms);
// The sensor went away: the average starts over with the next reading, the
// history stays and shows the gap.
void climateStoreRestartSmoothing();
// False until there is a reading.
bool climateStoreSmoothed(float *temp_c, float *rh_pct);
const ClimateHistory &climateStoreHistory();
