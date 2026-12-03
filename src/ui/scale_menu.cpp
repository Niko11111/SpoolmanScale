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
static lv_coord_t s_scale_scroll = 0;

// Taken before the screen is deleted, put back after it is built. The layout
// has to have run first, otherwise the content height is still zero and LVGL
// clamps the offset away.
void scaleSubScrollRemember() {
  s_scale_scroll = (s_scale_list && scr_scale_sub) ? lv_obj_get_scroll_y(s_scale_list) : 0;
  // Dropped straight away: the caller deletes the screen next, and a pointer
  // to a freed list is worth nothing and dangerous to keep.
  s_scale_list = nullptr;
}

void scaleSubScrollForget() {
  s_scale_list   = nullptr;
  s_scale_scroll = 0;
}

static void scaleSubScrollRestore() {
  if (!s_scale_list || s_scale_scroll <= 0) return;
  lv_obj_update_layout(s_scale_list);
  lv_obj_scroll_to_y(s_scale_list, s_scale_scroll, LV_ANIM_OFF);
}

void buildScaleSubScreen() {
  logSD("BUILD: ScaleSubScreen");
  if (sd_verbose) logSD("[verbose] buildScaleSubScreen: start");
  s_scale_list = nullptr;            // the old list goes with the old screen
  releaseScreen(&scr_scale_sub);
  scr_scale_sub = buildOverlayScreen();
  buildSubHeader(scr_scale_sub, T(STR_SCALE_TITLE),
    [](lv_event_t *e){ logSD("BTN: Back -> Settings"); showSettingsScreen(); });

  lv_obj_t *list = buildOptionList(scr_scale_sub);
  s_scale_list = list;

  // First in the list. It is the row that gets used most on a device wired to
  // a printer, and the only one here that is not a setting but a look at
  // something live - which is why it is not in the table. The same two
  // conditions as the header chip and the zone-4 button: a backend that can
  // show an AMS, and a printer known to have one - without the second the row
  // leads to an empty page.
  if (backendHasAmsView() && amsPresenceHasAms()) {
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
  addSettingRows(list, SEC_SCALE);

  scaleSubScrollRestore();

  if (sd_verbose) logSD("[verbose] buildScaleSubScreen: done");
}
