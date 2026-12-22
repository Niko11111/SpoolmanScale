#include "scale_menu.h"
#include "navigation.h"
#include "app/app_state.h"
#include "app/deferred_actions.h"

#include <Arduino.h>
#include <lvgl.h>

#include "hardware/sd_logger.h"
// Before lang.h: it pulls in ArduinoJson, whose template parameter T
// collides with the T() macro.
#include "services/ams_presence.h"
#include "services/backend_api.h"
#include "lang.h"
#include "services/settings_registry.h"
#include "ui_common.h"

// The list of this screen, kept so the scroll position can be put back after a
// rebuild. A toggle row rebuilds the whole screen, and a freshly built flex
// container starts at the top - which threw the user back to the first row
// every time they changed something further down.
static lv_obj_t *s_scale_list = nullptr;

// The list shown: SEC_SCALE or one of the sections one level below it. Each
// keeps its own offset, so Back from a list below finds the top where it was.
static uint8_t s_page = SEC_SCALE;
static const uint8_t SCALE_PAGES = SEC_SCALE_SETUP - SEC_SCALE + 1;
static lv_coord_t s_scale_scroll[SCALE_PAGES] = {};

static lv_coord_t &pageScroll(uint8_t section) {
  return s_scale_scroll[settingSectionIsScale(section) ? section - SEC_SCALE : 0];
}

// Taken before the screen is deleted, put back after it is built. The layout
// has to have run first, otherwise the content height is still zero and LVGL
// clamps the offset away.
void scaleSubScrollRemember() {
  pageScroll(s_page) = (s_scale_list && scr_scale_sub) ? lv_obj_get_scroll_y(s_scale_list) : 0;
  // Dropped straight away: the caller deletes the screen next, and a pointer
  // to a freed list is worth nothing and dangerous to keep.
  s_scale_list = nullptr;
}

// Leaving the screen altogether also leaves the list below: the next visit
// starts at the top.
void scaleSubScrollForget() {
  s_scale_list = nullptr;
  s_page = SEC_SCALE;
  for (uint8_t i = 0; i < SCALE_PAGES; i++) s_scale_scroll[i] = 0;
}

static void scaleSubScrollRestore() {
  const lv_coord_t y = pageScroll(s_page);
  if (!s_scale_list || y <= 0) return;
  lv_obj_update_layout(s_scale_list);
  lv_obj_scroll_to_y(s_scale_list, y, LV_ANIM_OFF);
}

// The header of a list below the top: the name of the row that opens it.
static uint16_t pageTitle(uint8_t section) {
  for (size_t i = 0; i < SETTINGS_COUNT; i++) {
    if (settingPageSection(SETTINGS[i].opens) == section) return SETTINGS[i].str_name;
  }
  return STR_SCALE_TITLE;
}

void scaleMenuShowPage(uint8_t section) {
  if (!settingSectionIsScale(section)) return;
  logSDf("UI: Scale menu -> list %u", (unsigned)section);
  scaleSubScrollRemember();
  // A list below always opens at its top; the top keeps where it was.
  if (section != SEC_SCALE) pageScroll(section) = 0;
  s_page = section;
  if (scr_scale_sub) { lv_obj_del(scr_scale_sub); scr_scale_sub = nullptr; }
  buildScaleSubScreen();
  lv_obj_clear_flag(scr_scale_sub, LV_OBJ_FLAG_HIDDEN);
}

void scaleMenuResetToTop() {
  if (s_page == SEC_SCALE) return;
  scaleSubScrollForget();
  releaseScreen(&scr_scale_sub);
}

void buildScaleSubScreen() {
  logSD("BUILD: ScaleSubScreen");
  if (sd_verbose) logSD("[verbose] buildScaleSubScreen: start");
  s_scale_list = nullptr;            // the old list goes with the old screen
  releaseScreen(&scr_scale_sub);
  scr_scale_sub = buildOverlayScreen();
  if (s_page == SEC_SCALE) {
    buildSubHeader(scr_scale_sub, T(STR_SCALE_TITLE),
      [](lv_event_t *e){ logSD("BTN: Back -> Settings"); showSettingsScreen(); });
  } else {
    buildSubHeader(scr_scale_sub, T((StringID)pageTitle(s_page)),
      [](lv_event_t *e){ logSD("BTN: Back -> Spools & scale"); scale_page_pending = SEC_SCALE; });
  }

  lv_obj_t *list = buildOptionList(scr_scale_sub);
  s_scale_list = list;

  // First in the list. It is the row that gets used most on a device wired to
  // a printer, and the only one here that is not a setting but a look at
  // something live - which is why it is not in the table. The same two
  // conditions as the header chip and the zone-4 button: a backend that can
  // show an AMS, and a printer known to have one - without the second the row
  // leads to an empty page.
  if (s_page == SEC_SCALE && backendHasAmsView() && amsPresenceHasAms()) {
    char buf_t[32]; copyT(buf_t, sizeof(buf_t), STR_AMSV_BTN);
    char buf_s[40]; copyT(buf_s, sizeof(buf_s), STR_AMSV_BTN_SUB);
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_LIST, buf_t, buf_s);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> AMS view");
      show_ams_view_scale_pending = true;
    }, LV_EVENT_CLICKED, NULL);
  }

  // Everything else comes from the table, section Spools & scale
  // (services/settings_registry.cpp): the same rows in the same order as the
  // section of that name in the browser, so the two cannot drift. Order,
  // names, the load cell block and what each tap opens are decided there.
  addSettingRows(list, s_page);

  scaleSubScrollRestore();

  if (sd_verbose) logSD("[verbose] buildScaleSubScreen: done");
}
