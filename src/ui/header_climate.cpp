#include "header_climate.h"

#include <stdio.h>

#include "app/deferred_actions.h"
#include "app_config.h"
#include "hardware/climate_sensor.h"
#include "hardware/lvgl_mem.h"
#include "hardware/sd_logger.h"
#include "services/climate_store.h"
#include "services/climate_units.h"
#include "ui/climate_screen.h"
#include "ui/theme.h"

// The droplet: a circle with a triangle on top, drawn rather than a glyph
// because no font on the device has one.
#define DROP_W            9
#define DROP_H           13
#define DROP_TEXT_GAP     3
#define CHIP_RADIUS       4
#define CHIP_BORDER_W     1
#define CLIMATE_TEXT_LEN 16

static lv_obj_t *s_chip = nullptr;
static char s_text[CLIMATE_TEXT_LEN] = "";
static int s_rh = -1;
static int s_temp = -1;
// Set by headerClimateShrink(), cleared by every update: each layout pass
// starts from the full text and gives way only as far as it has to.
static bool s_short = false;

lv_obj_t *headerClimateChip() { return s_chip; }

void climateDrawDroplet(lv_draw_ctx_t *ctx, const lv_area_t *box, uint32_t col) {
  const lv_coord_t w = lv_area_get_width(box);
  const lv_coord_t h = lv_area_get_height(box);
  lv_draw_rect_dsc_t dsc;
  lv_draw_rect_dsc_init(&dsc);
  dsc.bg_color = lv_color_hex(col);
  dsc.radius = LV_RADIUS_CIRCLE;
  const lv_area_t ball = { box->x1, (lv_coord_t)(box->y2 - w + 1), box->x2, box->y2 };
  lv_draw_rect(ctx, &dsc, &ball);
  dsc.radius = 0;
  const lv_coord_t shoulder = box->y1 + h - w / 2 - 1;
  const lv_point_t tip[3] = {
    { (lv_coord_t)(box->x1 + w / 2), box->y1 },
    { box->x1, shoulder },
    { box->x2, shoulder },
  };
  lv_draw_polygon(ctx, &dsc, tip, 3);
}

static void drawFrame(lv_draw_ctx_t *ctx, const lv_area_t *box) {
  lv_draw_rect_dsc_t dsc;
  lv_draw_rect_dsc_init(&dsc);
  dsc.bg_color = lv_color_hex(lv_obj_has_state(s_chip, LV_STATE_PRESSED) ? UI_COL_PRESS_FILL : UI_COL_CHIP);
  dsc.border_width = CHIP_BORDER_W;
  dsc.border_color = lv_color_hex(UI_COL_RULE);
  dsc.radius = CHIP_RADIUS;
  lv_draw_rect(ctx, &dsc, box);
}

static void chipDrawCb(lv_event_t *e) {
  lv_draw_ctx_t *ctx = lv_event_get_draw_ctx(e);
  lv_area_t box;
  lv_obj_get_coords(lv_event_get_target(e), &box);
  drawFrame(ctx, &box);
  const lv_coord_t h = lv_area_get_height(&box);
  const lv_coord_t x = box.x1 + HDR_AMS_PAD_X;
  const lv_coord_t top = box.y1 + (h - DROP_H) / 2;
  const lv_area_t drop = { x, top, (lv_coord_t)(x + DROP_W - 1), (lv_coord_t)(top + DROP_H - 1) };
  climateDrawDroplet(ctx, &drop, UI_COL_CAPTION);

  lv_draw_label_dsc_t ld;
  lv_draw_label_dsc_init(&ld);
  ld.font = UI_FONT_CAPTION;
  ld.color = lv_color_hex(UI_COL_CAPTION);
  const lv_coord_t line_h = lv_font_get_line_height(ld.font);
  const lv_coord_t ty = box.y1 + (h - line_h) / 2;
  const lv_area_t text = { (lv_coord_t)(x + DROP_W + DROP_TEXT_GAP), ty, box.x2, (lv_coord_t)(ty + line_h - 1) };
  lv_draw_label(ctx, &ld, &text, s_text, nullptr);
}

// A bare object that draws itself, as the battery does: frame, droplet and
// text from one draw event instead of a button, an image and a label.
static void buildChip(lv_obj_t *hdr) {
  const LvMemStats before = lvMemStats();
  s_chip = lv_obj_create(hdr);
  lv_obj_remove_style_all(s_chip);
  lv_obj_clear_flag(s_chip, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_event_cb(s_chip, chipDrawCb, LV_EVENT_DRAW_MAIN, nullptr);
  // A chip cannot reach 44x44 in a 26 px header; the touch pad of NFC and AMS.
  lv_obj_set_ext_click_area(s_chip, HDR_AMS_TOUCH_PAD);
  // No style changes with the state, so the pressed fill needs a redraw.
  lv_obj_add_event_cb(s_chip, [](lv_event_t *e) { lv_obj_invalidate(lv_event_get_target(e)); },
                      LV_EVENT_PRESSED, nullptr);
  lv_obj_add_event_cb(s_chip, [](lv_event_t *e) { lv_obj_invalidate(lv_event_get_target(e)); },
                      LV_EVENT_RELEASED, nullptr);
  lv_obj_add_event_cb(s_chip, [](lv_event_t *e) { lv_obj_invalidate(lv_event_get_target(e)); },
                      LV_EVENT_PRESS_LOST, nullptr);
  lv_obj_add_event_cb(s_chip, [](lv_event_t *e) {
    logSD("UI: Header chip -> climate");
    show_climate_pending = CLIMATE_FROM_MAIN;
  }, LV_EVENT_CLICKED, nullptr);
  const LvMemStats after = lvMemStats();
  logSDf("Climate: header chip built, LVGL +%d bytes, +%d blocks",
         (int)(after.int_used - before.int_used), (int)(after.blocks - before.blocks));
}

static void setText() {
  if (s_short) snprintf(s_text, sizeof(s_text), "%d%%", s_rh);
  else         snprintf(s_text, sizeof(s_text), "%d%%  %d\xC2\xB0", s_rh, s_temp);
  lv_point_t size;
  lv_txt_get_size(&size, s_text, UI_FONT_CAPTION, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
  lv_obj_set_size(s_chip, 2 * HDR_AMS_PAD_X + DROP_W + DROP_TEXT_GAP + size.x, HDR_AMS_H);
  lv_obj_invalidate(s_chip);
}

static bool roundedReading(int *rh, int *temp) {
  float t = 0, h = 0;
  if (!climateSensorPresent() || !climateStoreSmoothed(&t, &h)) return false;
  *rh = (int)(h + 0.5f);
  const float shown = climateShowTemp(t);
  *temp = (int)(shown >= 0 ? shown + 0.5f : shown - 0.5f);
  return true;
}

bool headerClimateStale() {
  int rh = 0, temp = 0;
  if (!roundedReading(&rh, &temp)) return s_chip && !lv_obj_has_flag(s_chip, LV_OBJ_FLAG_HIDDEN);
  return !s_chip || rh != s_rh || temp != s_temp;
}

void headerClimateUpdate(lv_obj_t *hdr) {
  int rh = 0, temp = 0;
  if (!roundedReading(&rh, &temp)) {
    if (s_chip) lv_obj_add_flag(s_chip, LV_OBJ_FLAG_HIDDEN);
    return;
  }
  if (!s_chip) {
    if (!hdr) return;
    buildChip(hdr);
  }
  s_rh = rh;
  s_temp = temp;
  s_short = false;
  setText();
  lv_obj_clear_flag(s_chip, LV_OBJ_FLAG_HIDDEN);
}

bool headerClimateShrink() {
  if (!s_chip || lv_obj_has_flag(s_chip, LV_OBJ_FLAG_HIDDEN)) return false;
  if (!s_short) {
    s_short = true;
    setText();
    return true;
  }
  lv_obj_add_flag(s_chip, LV_OBJ_FLAG_HIDDEN);
  return true;
}
