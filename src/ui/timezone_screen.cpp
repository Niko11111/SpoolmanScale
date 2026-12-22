#include "timezone_screen.h"
#include "navigation.h"
#include "app/app_state.h"
#include "app/deferred_actions.h"

#include <Arduino.h>
#include <lvgl.h>
#include <cstring>

#include "hardware/sd_logger.h"
#include "lang.h"
#include "services/time_service.h"
#include "ui_common.h"
#include "setup_frame.h"
#include "theme.h"

static bool tz_return_welcome = false;
// Which list the screen shows: -1 the regions, else a position of
// timeZoneRegionBit(). Kept across rebuilds, so a pick leaves the zones of its
// region on screen with the tick on the new one.
static int8_t s_tz_region = -1;

// Opening the picker starts at the regions, wherever it was left.
void setTimeZoneReturnToWelcome(bool to_welcome) {
  tz_return_welcome = to_welcome;
  s_tz_region = -1;
}

// The list body every screen of this kind uses. makeListBtn() never positions
// its button and relies on the parent's flex flow.
static lv_obj_t* buildList(lv_obj_t *parent) {
  lv_obj_t *list = lv_obj_create(parent);
  lv_obj_set_size(list, 480, 220);
  lv_obj_set_pos(list, 0, 57);
  lv_obj_set_style_bg_opa(list, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(list, 0, 0);
  lv_obj_set_style_pad_left(list, 12, 0);
  lv_obj_set_style_pad_right(list, 12, 0);
  lv_obj_set_style_pad_top(list, 6, 0);
  lv_obj_set_style_pad_bottom(list, 6, 0);
  lv_obj_set_style_pad_row(list, 6, 0);
  lv_obj_set_flex_flow(list, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_scroll_dir(list, LV_DIR_VER);
  lv_obj_set_scrollbar_mode(list, LV_SCROLLBAR_MODE_AUTO);
  lv_obj_clear_flag(list, LV_OBJ_FLAG_SCROLL_ELASTIC);
  // Rebuilt in place after a browser change, at the same scroll offset
  // (ui/settings_refresh.cpp).
  lv_obj_add_flag(list, UI_FLAG_OPTION_LIST);
  return list;
}

void timeZoneScreenFollowZone() {
  const int active = timeZoneIndex();
  if (s_tz_region < 0 || active < 0) return;
  if (TZ_LIST[active].regions & timeZoneRegionBit((uint8_t)s_tz_region)) return;
  s_tz_region = -1;
  for (uint8_t pos = 0; pos < TZ_REGION_COUNT; pos++) {
    if (TZ_LIST[active].regions & timeZoneRegionBit(pos)) { s_tz_region = (int8_t)pos; break; }
  }
}

static void openTimeZoneList(int8_t region) {
  s_tz_region = region;
  show_timezone_pending = true;
}

StringID timeZoneRegionCaption(uint8_t bit) {
  switch (bit) {
    case TZR_NAMERICA: return STR_TZ_REGION_NAMERICA;
    case TZR_SAMERICA: return STR_TZ_REGION_SAMERICA;
    case TZR_EUROPE:   return STR_TZ_REGION_EUROPE;
    case TZR_AFRICA:   return STR_TZ_REGION_AFRICA;
    case TZR_ASIA:     return STR_TZ_REGION_ASIA;
    default:           return STR_TZ_REGION_PACIFIC;
  }
}

static void pickZone(size_t i) {
  if (i >= TZ_COUNT) return;
  if ((int)i == timeZoneIndex() && !tz_return_welcome) return;
  timeZoneSetIndex(i);
  logSDf("Time zone set to %s (%s, %s)", TZ_LIST[i].name, TZ_LIST[i].id, TZ_LIST[i].tz);
  // In the setup the pick is the whole errand: straight back to the welcome
  // screen, which shows the zone just chosen.
  if (tz_return_welcome) {
    s_tz_region = -1;
    show_welcome_pending = true;
    return;
  }
  // Rebuilt from the loop rather than patched: same as the other option
  // screens, and the row whose callback runs is never deleted under it.
  show_timezone_pending = true;
}

// One zone. No icon: a tick in front of every entry would read as "all of
// them are on". The chosen one is marked on the right and by its border, the
// way the other pickers in this project do it. The towns are the title: they
// are what a user looks for, the zone's name is the detail below.
static void addZoneRow(lv_obj_t *list, size_t idx, int active_idx) {
  const bool active = ((int)idx == active_idx);
  char sub[64];
  snprintf(sub, sizeof(sub), "%s  -  %s", TZ_LIST[idx].offset, TZ_LIST[idx].name);
  lv_obj_t *btn = makeListBtn(list, "", TZ_LIST[idx].cities, sub, active);
  markListBtnChosen(btn, active);
  lv_obj_set_user_data(btn, (void *)(intptr_t)idx);
  lv_obj_add_event_cb(btn, [](lv_event_t *e) {
    pickZone((size_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e)));
  }, LV_EVENT_CLICKED, NULL);
}

// One region. The one holding the current zone is framed and names it below,
// so the way back to it needs no searching.
static void addRegionRow(lv_obj_t *list, uint8_t pos, int active_idx) {
  const uint8_t bit = timeZoneRegionBit(pos);
  const bool active = active_idx >= 0 && (TZ_LIST[active_idx].regions & bit);
  lv_obj_t *btn = makeListBtn(list, "", T(timeZoneRegionCaption(bit)),
                              active ? TZ_LIST[active_idx].cities : "", active);
  lv_obj_set_user_data(btn, (void *)(intptr_t)pos);
  lv_obj_add_event_cb(btn, [](lv_event_t *e) {
    const int8_t pos = (int8_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
    logSDf("BTN: Time zone region %d", pos);
    openTimeZoneList(pos);
  }, LV_EVENT_CLICKED, NULL);
}

// The first list: UTC on its own, picked right here, then the regions.
static void addRegionList(lv_obj_t *list, int active_idx) {
  const int utc = timeZoneFindId("Etc/UTC");
  if (utc >= 0) addZoneRow(list, (size_t)utc, active_idx);
  for (uint8_t pos = 0; pos < TZ_REGION_COUNT; pos++) addRegionRow(list, pos, active_idx);
}

static void addRegionZones(lv_obj_t *list, uint8_t pos, int active_idx) {
  const uint8_t bit = timeZoneRegionBit(pos);
  for (size_t i = 0; i < TZ_COUNT; i++)
    if (TZ_LIST[i].regions & bit) addZoneRow(list, i, active_idx);
}

// Back from a region's zones goes to the regions, from the regions to where
// the picker was opened.
static void timeZoneBack(lv_event_t *) {
  if (s_tz_region >= 0) {
    logSD("BTN: Back -> Time zone regions");
    openTimeZoneList(-1);
    return;
  }
  if (tz_return_welcome) {
    logSD("BTN: Back -> Welcome");
    show_welcome_pending = true;
    return;
  }
  logSD("BTN: Back -> Language");
  show_language_pending = true;
}

// ============================================================
//  TIME ZONE
//
//  No reboot popup, unlike the language and date format next
//  door. Those two need one because the T() strings are pulled
//  as a screen is built; a zone takes effect on the next
//  localtime_r() and the line below it is already in it.
//
//  Two steps, regions then zones, because the table has 71 rows
//  and a list that long builds its rows past the LVGL reserve in
//  PSRAM, which stutters when scrolled (hardware/lvgl_mem.h). A
//  region holds 20 at most (test/test_time_zones.py).
// ============================================================
void buildTimeZoneScreen() {
  logSDf("BUILD: TimeZoneScreen (region %d)", s_tz_region);
  releaseScreen(&scr_timezone);
  scr_timezone = buildOverlayScreen();

  char title[48];
  if (s_tz_region >= 0) copyT(title, sizeof(title), timeZoneRegionCaption(timeZoneRegionBit(s_tz_region)));
  else                  copyT(title, sizeof(title), STR_TZ_TITLE);
  if (tz_return_welcome) {
    // Header built by hand rather than through buildSubHeader(): that one
    // always adds a close button, and during first setup it would drop the
    // owner on a main screen with no network configured.
    setupHeader(scr_timezone, title, SETUP_STEP_NONE, timeZoneBack);
  } else {
    buildSubHeader(scr_timezone, title, timeZoneBack);
  }

  lv_obj_t *list = buildList(scr_timezone);
  const int active_idx = timeZoneIndex();
  if (s_tz_region >= 0) addRegionZones(list, (uint8_t)s_tz_region, active_idx);
  else                  addRegionList(list, active_idx);

  char hint_buf[160];
  copyT(hint_buf, sizeof(hint_buf), STR_TZ_HINT);
  lv_obj_t *hint = lv_label_create(scr_timezone);
  lv_label_set_text(hint, hint_buf);
  lv_obj_set_style_text_color(hint, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(hint, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(hint, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(hint, 440);
  lv_obj_align(hint, LV_ALIGN_BOTTOM_MID, 0, -6);
}
