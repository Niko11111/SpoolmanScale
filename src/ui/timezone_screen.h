#pragma once

#include <stdint.h>
#include "lang.h"

// Picks the zone every timestamp on this device is written in. Reached from
// the language screen, which is where the other presentation settings live.
void buildTimeZoneScreen();
// Before a rebuild after the browser changed the zone: a region list that
// does not hold the new zone turns to the one that does, so the tick shows.
void timeZoneScreenFollowZone();

// Where Back goes, and whether the screen offers a way out at all. The picker
// is reached from the language screen in the menu and from the welcome screen
// during first setup; in setup there is no main screen worth escaping to yet,
// so the close button is left off.
void setTimeZoneReturnToWelcome(bool to_welcome);

// The caption of a region (a TimeZoneRegion bit), shared with the web page so
// the two never name a region differently.
StringID timeZoneRegionCaption(uint8_t bit);
