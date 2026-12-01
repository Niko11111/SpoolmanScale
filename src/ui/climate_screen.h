#pragma once

#include <lvgl.h>
#include <stdint.h>

// The room climate in detail: the smoothed humidity and temperature, their
// range over the shown span, and one curve for each. Opened from the header
// chip or the drying reminder, and back to where it came from.

enum ClimateScreenFrom : uint8_t {
  CLIMATE_FROM_NONE = 0,
  CLIMATE_FROM_MAIN,
  CLIMATE_FROM_DRYING
};

// From the loop only, by way of show_climate_pending.
void showClimateScreen(ClimateScreenFrom from);
// Back: deletes the screen and returns where it was opened from. From the
// loop only, by way of climate_back_pending.
void climateScreenBack();
// Deletes the screen without going anywhere; showMainScreen() calls it.
void closeClimateScreen();
// After a new reading: redraws the screen when it is open.
void climateScreenRefresh();

// The row in the drying reminder that opens this screen, at `y` in `parent`.
// Builds nothing without a climate sensor; before the first reading it
// shows a dash.
void climateEntryRow(lv_obj_t *parent, lv_coord_t y);
// The same way in without its title, for a row it shares: at `x`, `y`,
// `w` wide, as high as the row. Nothing without a climate sensor.
void climateEntryBox(lv_obj_t *parent, lv_coord_t x, lv_coord_t y, lv_coord_t w);
// Height of both, so a row beside them can match.
#define CLIMATE_ENTRY_ROW_H 44
// The live values on a menu tile (the drying reminder's), right of its
// title and before its arrow, as they are when the menu is built. Nothing
// without a climate reading.
void climateTileValues(lv_obj_t *btn);
// Droplet, humidity and temperature drawn right-aligned in `parent`, ending
// `right` px from its right edge. nullptr without a climate sensor.
lv_obj_t *climateValuesObj(lv_obj_t *parent, lv_coord_t right);
// Its height plus the gap above it: what the drying reminder gives up for it.
#define CLIMATE_ENTRY_ROW_SPACE 54
