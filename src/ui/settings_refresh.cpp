// Rebuilds the settings screen the user is looking at after the browser
// changed a setting, so the scale and the browser never show two values.
#include "ui/settings_refresh.h"

#include <lvgl.h>

#include "app/app_state.h"
#include "ui/bambuddy_options_screen.h"
#include "ui/factor_screen.h"
#include "ui/filaman_options_screen.h"
#include "ui/language_screen.h"
#include "ui/last_used_screen.h"
#include "ui/scale_menu.h"
#include "ui/spoolman_options_screen.h"
#include "ui/timezone_screen.h"
#include "ui/ui_common.h"

static bool isOpen(lv_obj_t* scr) {
  return scr && !lv_obj_has_flag(scr, LV_OBJ_FLAG_HIDDEN);
}

// The screen's list body (buildOptionList()), or null on a screen without one.
static lv_obj_t* optionListOf(lv_obj_t* scr) {
  const uint32_t n = lv_obj_get_child_cnt(scr);
  for (uint32_t i = 0; i < n; i++) {
    lv_obj_t* child = lv_obj_get_child(scr, (int32_t)i);
    if (lv_obj_has_flag(child, UI_FLAG_OPTION_LIST)) return child;
  }
  return nullptr;
}

// Deleted and built again where it was: at the same place among its
// siblings, so a popup opened over it stays over it, at the same scroll
// offset, so the row under the finger stays there, and hidden if it was.
// Deleted before the build, not released after it, so the LVGL pool never
// holds the screen twice.
static void rebuildInPlace(lv_obj_t** slot, void (*build)()) {
  const bool was_hidden = lv_obj_has_flag(*slot, LV_OBJ_FLAG_HIDDEN);
  const int32_t place = (int32_t)lv_obj_get_index(*slot);
  lv_obj_t* old_list = optionListOf(*slot);
  const lv_coord_t scroll = old_list ? lv_obj_get_scroll_y(old_list) : 0;

  lv_obj_del(*slot);
  *slot = nullptr;
  build();
  lv_obj_move_to_index(*slot, place);

  lv_obj_t* list = optionListOf(*slot);
  if (list && scroll > 0) {
    // The layout has to run first, or LVGL clamps the offset to an empty list.
    lv_obj_update_layout(list);
    lv_obj_scroll_to_y(list, scroll, LV_ANIM_OFF);
  }
  // buildOverlayScreen() makes every screen hidden; this one keeps its state.
  if (was_hidden) lv_obj_add_flag(*slot, LV_OBJ_FLAG_HIDDEN);
  else            lv_obj_clear_flag(*slot, LV_OBJ_FLAG_HIDDEN);
}

void refreshOpenSettingsScreen() {
  // Also while hidden: Last used, the AMS view and Settings show the one that
  // is there again instead of building it (last_used_screen.cpp,
  // ams_view.cpp, settings_screen.cpp), so it must not be left stale.
  if (scr_scale_sub) {
    // Its builder puts its own remembered offset back; this keeps that in step.
    scaleSubScrollRemember();
    rebuildInPlace(&scr_scale_sub, buildScaleSubScreen);
  }
  if (isOpen(scr_lastused))         rebuildInPlace(&scr_lastused, buildLastUsedScreen);
  if (isOpen(scr_spoolman_options)) rebuildInPlace(&scr_spoolman_options, buildSpoolmanOptionsScreen);
  if (isOpen(scr_filaman_options))  rebuildInPlace(&scr_filaman_options, buildFilaManOptionsScreen);
  if (isOpen(scr_bambuddy_options)) rebuildInPlace(&scr_bambuddy_options, buildBamBuddyOptionsScreen);
  // The zone: its picker moves the tick, into the new zone's region if the
  // open one does not hold it; the language screen sets its row.
  if (isOpen(scr_timezone)) {
    timeZoneScreenFollowZone();
    rebuildInPlace(&scr_timezone, buildTimeZoneScreen);
  }
  languageScreenZoneChanged();
  // The calibration's load cell row.
  factorCellSizeChanged();
}
