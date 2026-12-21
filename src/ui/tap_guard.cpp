#include "ui/tap_guard.h"

#include "hardware/sd_logger.h"

// A press this soon after the list last moved is a finger stopping it. The
// list reports a scroll on every frame while it coasts, so the gap after the
// last one is short once it really stands.
#define TAP_GUARD_COAST_MS 120

// Marks a list that already reports its scrolling, so a list of forty rows
// registers one callback, not forty. USER_1 is the option list's mark.
#define TAP_GUARD_WATCHED LV_OBJ_FLAG_USER_2

static uint32_t s_last_scroll_tick = 0;
static bool     s_scrolled_once    = false;
// Set by the press, read by the click that follows it.
static bool     s_ignore_click     = false;

static void listScrolled(lv_event_t*) {
  s_last_scroll_tick = lv_tick_get();
  s_scrolled_once = true;
}

static bool listCoasting() {
  return s_scrolled_once && lv_tick_elaps(s_last_scroll_tick) < TAP_GUARD_COAST_MS;
}

static lv_obj_t* scrollingAncestor(lv_obj_t* obj) {
  for (lv_obj_t* p = lv_obj_get_parent(obj); p; p = lv_obj_get_parent(p)) {
    if (lv_obj_has_flag(p, LV_OBJ_FLAG_SCROLLABLE) && (lv_obj_get_scroll_dir(p) & LV_DIR_VER))
      return p;
  }
  return nullptr;
}

static void guardEvent(lv_event_t* e) {
  const lv_event_code_t code = lv_event_get_code(e);
  if (code == LV_EVENT_PRESSED) {
    s_ignore_click = listCoasting();
    return;
  }
  if ((code == LV_EVENT_SHORT_CLICKED || code == LV_EVENT_CLICKED) && s_ignore_click) {
    if (code == LV_EVENT_CLICKED) {
      s_ignore_click = false;
      logSD("UI: a press that stopped a coasting list, not a click");
    }
    lv_event_stop_processing(e);
  }
}

void uiTapGuard(lv_obj_t* btn) {
  if (!btn) return;
  lv_obj_t* list = scrollingAncestor(btn);
  if (!list) return;                  // nothing above it can scroll
  if (!lv_obj_has_flag(list, TAP_GUARD_WATCHED)) {
    lv_obj_add_flag(list, TAP_GUARD_WATCHED);
    lv_obj_add_event_cb(list, listScrolled, LV_EVENT_SCROLL, nullptr);
  }
  lv_obj_add_event_cb(btn, guardEvent, LV_EVENT_ALL, nullptr);
}
