#pragma once

#include <lvgl.h>

// The room climate chip in the header: a droplet, the humidity and the
// temperature, in a chip frame like NFC and AMS. Built the first time a
// climate sensor has a reading, so a scale without one carries no object.

// The droplet, filling `box` (a circle at the bottom, a point at the top):
// no font on the device has one. Shared by the chip and the climate screen.
void climateDrawDroplet(lv_draw_ctx_t *ctx, const lv_area_t *box, uint32_t col);

// nullptr until built.
lv_obj_t *headerClimateChip();

// Builds the chip in `hdr` when needed and sets its text from the smoothed
// reading; hides it without a sensor. Called from updateHeaderStatus().
void headerClimateUpdate(lv_obj_t *hdr);

// After a new reading: whether the shown numbers would change, so the loop
// only re-lays the header when there is something new to draw.
bool headerClimateStale();

// The row is too tight: the temperature goes first, then the whole chip.
// Returns false when there is nothing left to give.
bool headerClimateShrink();
