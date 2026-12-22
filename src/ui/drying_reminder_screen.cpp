#include "drying_reminder_screen.h"
#include "app/app_state.h"
#include "app/deferred_actions.h"

#include <Arduino.h>
#include <lvgl.h>
#include <cstring>

#include "hardware/sd_logger.h"
#include "lang.h"
#include "ota_browser.h"
#include "scale_menu.h"
#include "services/settings_registry.h"
#include "hardware/climate_sensor.h"
#include "services/drying_climate_rules.h"
#include "services/drying_config.h"
#include "services/prefs_store.h"
#include "navigation.h"
#include "num_pad.h"
#include "climate_screen.h"
#include "ui_common.h"
#include "theme.h"


// ============================================================
//  DRYING REMINDER SCREEN
//  Modi: 0=Aus  1=Material  2=Manuell
//  Manuell-Werte per Numpad editierbar; Material-Werte per Webserver
// ============================================================

// The manual thresholds, typed on the house keypad. target: 0 yellow, 1 red.
#define DRY_INPUT_MAX_CHARS 3   // 999 days, as before
// The room climate row (climate_screen.h), clear of every mode's content.
#define DRY_CLIMATE_ROW_Y   242
// With the reminder on, the row is shared: the switch that counts the climate
// in on the left, the way into the climate screen on the right. The right
// part holds the values (124 px) and the arrow (36 px).
#define DRY_CLIMATE_X       12
#define DRY_CLIMATE_SW_W    278
#define DRY_CLIMATE_GAP     8
#define DRY_CLIMATE_BOX_W   (456 - DRY_CLIMATE_SW_W - DRY_CLIMATE_GAP)
#define DRY_CLIMATE_PAD_X   14
#define DRY_CLIMATE_RADIUS  10

// Count the room climate in: the house switch, whole button, state on the
// right, green frame while on.
static void climateSwitch(lv_obj_t *parent) {
  lv_obj_t *sw = lv_btn_create(parent);
  lv_obj_set_size(sw, DRY_CLIMATE_SW_W, CLIMATE_ENTRY_ROW_H);
  lv_obj_set_pos(sw, DRY_CLIMATE_X, DRY_CLIMATE_ROW_Y);
  lv_obj_set_style_bg_color(sw, lv_color_hex(UI_COL_ROW), 0);
  lv_obj_set_style_bg_color(sw, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_radius(sw, DRY_CLIMATE_RADIUS, 0);
  lv_obj_set_style_shadow_width(sw, 0, 0);
  lv_obj_set_style_border_width(sw, 1, 0);
  lv_obj_set_style_border_color(sw, lv_color_hex(g_dry_climate ? UI_COL_ACCENT : UI_COL_LINE), 0);
  lv_obj_set_style_pad_all(sw, 0, 0);
  lv_obj_add_event_cb(sw, [](lv_event_t *e) {
    dryingSetClimate(!g_dry_climate);
    show_drying_reminder_pending = true;
  }, LV_EVENT_CLICKED, nullptr);

  lv_obj_t *title = lv_label_create(sw);
  lv_label_set_text(title, T(STR_DRY_CLIMATE_SWITCH));
  lv_obj_set_style_text_font(title, UI_FONT_BODY, 0);
  lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_INK), 0);
  lv_obj_align(title, LV_ALIGN_LEFT_MID, DRY_CLIMATE_PAD_X, 0);

  lv_obj_t *state = lv_label_create(sw);
  lv_label_set_text(state, T(g_dry_climate ? STR_ON : STR_OFF));
  lv_obj_set_style_text_font(state, UI_FONT_SMALL, 0);
  lv_obj_set_style_text_color(state, lv_color_hex(g_dry_climate ? UI_COL_ACCENT : UI_COL_CAPTION), 0);
  lv_obj_align(state, LV_ALIGN_RIGHT_MID, -DRY_CLIMATE_PAD_X, 0);
}

// The same place in every mode: below the content, above the footnote.
// Switched off, the reminder has nothing to count the climate into.
// The switch stays while it is on, also with the sensor gone: it still
// counts the kept days in, so it must stay where it can be turned off.
static bool climateSwitchShown() {
  return g_dry_mode != DRY_MODE_OFF && (climateSensorPresent() || g_dry_climate);
}

static bool climateRowShown() {
  return climateSensorPresent() || climateSwitchShown();
}

static void climateRow() {
  if (!climateRowShown()) return;
  if (g_dry_mode == DRY_MODE_OFF) {
    climateEntryRow(scr_drying_reminder, DRY_CLIMATE_ROW_Y);
    return;
  }
  climateSwitch(scr_drying_reminder);
  if (!climateSensorPresent()) return;
  climateEntryBox(scr_drying_reminder, DRY_CLIMATE_X + DRY_CLIMATE_SW_W + DRY_CLIMATE_GAP,
                  DRY_CLIMATE_ROW_Y, DRY_CLIMATE_BOX_W);
}

static bool onDryDone(const char *text) {
  int days = atoi(text);
  if (days < 1) days = 1;
  if (s_dry_numpad_target == 0) g_dry_man_yellow = days;
  else                          g_dry_man_red    = days;
  logSDf("Drying Reminder: manual yellow=%d red=%d", g_dry_man_yellow, g_dry_man_red);
  prefsPutInt("dry_man_y", g_dry_man_yellow);
  prefsPutInt("dry_man_r", g_dry_man_red);
  show_drying_reminder_pending = true;
  return true;
}

void showDryingPad(int target) {
  s_dry_numpad_target = target;
  char initial[8];
  snprintf(initial, sizeof(initial), "%d", target == 0 ? g_dry_man_yellow : g_dry_man_red);
  NumPadSpec spec = {};
  spec.title      = T(target == 0 ? STR_DRY_NUMPAD_YELLOW_TITLE : STR_DRY_NUMPAD_RED_TITLE);
  spec.hint       = T(target == 0 ? STR_DRY_PAD_HINT_YELLOW : STR_DRY_PAD_HINT_RED);
  spec.unit       = T(STR_DRY_DAYS_UNIT);
  spec.primary    = T(STR_BTN_SAVE);
  spec.initial    = initial;
  spec.max_chars  = DRY_INPUT_MAX_CHARS;
  spec.help_title = -1;
  spec.on_done    = onDryDone;
  spec.on_leave   = [] { show_drying_reminder_pending = true; };
  spec.replaced_from_loop = true;
  hideAllOverlays();
  // Deleted, not kept under the pad: back and Save rebuild it through
  // show_drying_reminder_pending, and kept it pushed LVGL into PSRAM
  // (27.10.2026: 61 KB internal plus 11 KB PSRAM). Here on the loop, in the
  // same pass as the pad is built: released from the row's callback it was
  // still in the pool when the pad was built, and the home screen flashed for
  // the one frame in between.
  if (scr_drying_reminder) { lv_obj_del(scr_drying_reminder); scr_drying_reminder = nullptr; }
  showNumPad(spec);
}

void showDryingReminderScreen() {
  logSD("SHOW: DryingReminderScreen");
  if (scr_drying_reminder) { lv_obj_del(scr_drying_reminder); scr_drying_reminder = nullptr; }
  scr_drying_reminder = buildOverlayScreen();
  buildSubHeader(scr_drying_reminder, T(STR_DRYING_REMINDER_TITLE),
    [](lv_event_t *e){ logSD("BTN: Back -> Scale");
      if (scr_drying_reminder) { lv_obj_del(scr_drying_reminder); scr_drying_reminder = nullptr; }
      // The top list holds the drying row, also when the browser opened this
      // page over a list one level down.
      scaleMenuShowPage(SEC_SCALE);
    });

  // What the page means and how the climate counts, where there are
  // thresholds to explain.
  if (g_dry_mode != DRY_MODE_OFF) {
    addHeaderHelp(scr_drying_reminder, STR_DRYING_REMINDER_TITLE,
                  climateSwitchShown() ? STR_DRY_HELP_CLIMATE : STR_DRY_HELP);
  }

  // ── Modi-Toggle-Buttons ──────────────────────────────────
  // Drei Buttons nebeneinander: Aus / Material / Manuell
  char ml0[16],ml1[16],ml2[16];
  copyT(ml0, sizeof(ml0), STR_DRY_MODE_OFF);
  copyT(ml1, sizeof(ml1), STR_DRY_MODE_MATERIAL);
  copyT(ml2, sizeof(ml2), STR_DRY_MODE_MANUAL);
  const char* mode_labels[] = { ml0, ml1, ml2 };
  int btn_w = 144, btn_h = 36, btn_y = 64, btn_gap = 6;
  int total_w = 3*btn_w + 2*btn_gap;
  int btn_x0 = (480 - total_w) / 2;
  for (int m = 0; m < DRY_MODE_COUNT; m++) {
    bool active = (g_dry_mode == m);
    lv_obj_t *mb = lv_btn_create(scr_drying_reminder);
    lv_obj_set_size(mb, btn_w, btn_h);
    lv_obj_set_pos(mb, btn_x0 + m*(btn_w+btn_gap), btn_y);
    lv_obj_set_style_radius(mb, 8, 0);
    lv_obj_t *ml = lv_label_create(mb);
    lv_label_set_text(ml, mode_labels[m]);
    lv_obj_set_style_text_font(ml, &lv_font_montserrat_ext_16, 0);
    lv_obj_align(ml, LV_ALIGN_CENTER, 0, 0);
    uiSegmentLook(mb, active ? SEG_PICKED : SEG_OFF);
    lv_obj_set_user_data(mb, (void*)(intptr_t)m);
    lv_obj_add_event_cb(mb, [](lv_event_t *e){
      uint8_t new_mode = (uint8_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
      if (g_dry_mode == new_mode) return;
      g_dry_mode = new_mode;
      logSDf("Drying Reminder: mode set to %d", g_dry_mode);
      prefsPutUChar("dry_mode", g_dry_mode);
      show_drying_reminder_pending = true;
    }, LV_EVENT_CLICKED, NULL);
  }

  // ── Inhaltsbereich je nach Modus ────────────────────────
  int content_y = 112;

  if (g_dry_mode == DRY_MODE_OFF) {
    // Aus: Erklaerungstext
    lv_obj_t *lbl = lv_label_create(scr_drying_reminder);
    { char dbuf[200]; copyT(dbuf, sizeof(dbuf), STR_DRY_OFF_DESC);
      lv_label_set_text(lbl, dbuf); }
    lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_CAPTION), 0);
    lv_obj_set_style_text_font(lbl, &lv_font_montserrat_ext_14, 0);
    lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_width(lbl, 440);
    lv_label_set_long_mode(lbl, LV_LABEL_LONG_WRAP);
    lv_obj_align(lbl, LV_ALIGN_TOP_MID, 0, content_y);

  } else if (g_dry_mode == DRY_MODE_MATERIAL) {
    // Material: Tabelle der Schwellwerte (read-only)
    lv_obj_t *hint = lv_label_create(scr_drying_reminder);
    { char hbuf[64]; copyT(hbuf, sizeof(hbuf), STR_DRY_MAT_HINT); hbuf[sizeof(hbuf)-1]=0;
      lv_label_set_text(hint, hbuf); }
    lv_obj_set_style_text_color(hint, lv_color_hex(UI_COL_CAPTION), 0);
    lv_obj_set_style_text_font(hint, &lv_font_montserrat_ext_12, 0);
    lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_LEFT, 0);
    lv_obj_set_width(hint, 300);
    lv_obj_set_pos(hint, 12, content_y);

    // The hint said the thresholds are editable in the browser but left the
    // user to find the way there through the update menu. LVGL labels have no
    // clickable words, so the link is a small button next to the text.
    lv_obj_t *btn_web = lv_btn_create(scr_drying_reminder);
    lv_obj_set_size(btn_web, 150, 26);
    lv_obj_set_pos(btn_web, 318, content_y - 6);
    lv_obj_set_style_bg_color(btn_web, lv_color_hex(UI_COL_ROW), 0);
    lv_obj_set_style_bg_color(btn_web, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
    lv_obj_set_style_radius(btn_web, 6, 0);
    lv_obj_set_style_shadow_width(btn_web, 0, 0);
    lv_obj_set_style_border_width(btn_web, 1, 0);
    lv_obj_set_style_border_color(btn_web, lv_color_hex(UI_COL_LINE), 0);
    lv_obj_add_event_cb(btn_web, [](lv_event_t *e) {
      logSD("BTN: Drying -> Web interface");
      showOtaBrowserScreen(WEB_CTX_DRYING);
    }, LV_EVENT_CLICKED, NULL);
    lv_obj_t *lbl_web = lv_label_create(btn_web);
    { char wbuf[32]; snprintf(wbuf, sizeof(wbuf), "%s  " LV_SYMBOL_RIGHT, T(STR_BTN_OPEN_BROWSER));
      lv_label_set_text(lbl_web, wbuf); }
    lv_obj_set_style_text_color(lbl_web, lv_color_hex(UI_COL_ACCENT), 0);
    lv_obj_set_style_text_font(lbl_web, &lv_font_montserrat_ext_12, 0);
    lv_obj_center(lbl_web);

    content_y += 24;

    // Scrollbare Tabelle
    lv_obj_t *tbl_cont = lv_obj_create(scr_drying_reminder);
    // With the climate row the table scrolls in less height and leaves the
    // bottom row to it.
    lv_obj_set_size(tbl_cont, 456, climateRowShown() ? 150 - CLIMATE_ENTRY_ROW_SPACE : 150);
    lv_obj_set_pos(tbl_cont, 12, content_y + 4);
    lv_obj_set_style_bg_color(tbl_cont, lv_color_hex(UI_COL_GROUND), 0);
    lv_obj_set_style_border_color(tbl_cont, lv_color_hex(UI_COL_ROW_PRESSED), 0);
    lv_obj_set_style_border_width(tbl_cont, 1, 0);
    lv_obj_set_style_radius(tbl_cont, 8, 0);
    lv_obj_set_style_pad_all(tbl_cont, 6, 0);
    lv_obj_set_style_pad_row(tbl_cont, 3, 0);
    lv_obj_set_flex_flow(tbl_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scroll_dir(tbl_cont, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(tbl_cont, LV_SCROLLBAR_MODE_AUTO);
    // Header-Zeile
    { lv_obj_t *row = lv_obj_create(tbl_cont);
      lv_obj_set_size(row, 430, 24);
      lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
      lv_obj_set_style_border_width(row, 0, 0);
      lv_obj_set_style_pad_all(row, 0, 0);
      auto hdr = [&](const char* t, int x, int w){
        lv_obj_t *l = lv_label_create(row);
        lv_label_set_text(l, t);
        lv_obj_set_style_text_color(l, lv_color_hex(UI_COL_CAPTION), 0);
        lv_obj_set_style_text_font(l, &lv_font_montserrat_ext_12, 0);
        lv_obj_set_width(l, w);
        lv_obj_set_pos(l, x, 4);
      };
      { char h0[24],h1[24],h2[24];
      copyT(h0, sizeof(h0), STR_DRY_MAT_HDR_MAT);
      copyT(h1, sizeof(h1), STR_DRY_MAT_HDR_YELLOW);
      copyT(h2, sizeof(h2), STR_DRY_MAT_HDR_RED);
      hdr(h0,0,72); hdr(h1,80,120); hdr(h2,210,120);
      lv_obj_t *h4l = lv_label_create(row);
      lv_label_set_text(h4l, T(STR_DRY_SEALED_HDR));
      lv_obj_set_style_text_color(h4l, lv_color_hex(UI_COL_CAPTION), 0);
      lv_obj_set_style_text_font(h4l, &lv_font_montserrat_ext_12, 0);
      lv_obj_set_width(h4l, 90); lv_obj_set_pos(h4l, 340, 4); }
    }
    // Daten-Zeilen
    for (int i = 0; i < DRY_MAT_COUNT; i++) {
      lv_obj_t *row = lv_obj_create(tbl_cont);
      lv_obj_set_size(row, 430, 24);
      lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
      lv_obj_set_style_border_width(row, 0, 0);
      lv_obj_set_style_pad_all(row, 0, 0);
      auto cell = [&](const char* t, int x, int w, uint32_t col){
        lv_obj_t *l = lv_label_create(row);
        lv_label_set_text(l, t);
        lv_obj_set_style_text_color(l, lv_color_hex(col), 0);
        lv_obj_set_style_text_font(l, &lv_font_montserrat_ext_14, 0);
        lv_obj_set_width(l, w);
        lv_obj_set_pos(l, x, 2);
      };
      // Effektive Schwellwerte (mit Multiplikator wenn sealed)
      float eff_mult = g_dry_mat_sealed[i] ? g_dry_mult_sealed : 1.0f;
      int eff_y = (int)(g_dry_mat_yellow[i] * eff_mult);
      int eff_r = (int)(g_dry_mat_red[i]    * eff_mult);
      char y_buf[10], r_buf[10];
      snprintf(y_buf, sizeof(y_buf), T(STR_DAYS_ABBR_FMT), eff_y);
      snprintf(r_buf, sizeof(r_buf), T(STR_DAYS_ABBR_FMT), eff_r);
      cell(DRY_MAT_NAMES[i], 0,  72, UI_COL_INK);
      cell(y_buf,            80, 120, UI_COL_WARN);
      cell(r_buf,           210, 120, UI_COL_BAD);
      // Sealed-Symbol
      lv_obj_t *seal_lbl = lv_label_create(row);
      lv_label_set_text(seal_lbl, g_dry_mat_sealed[i] ? LV_SYMBOL_OK : "-");
      lv_obj_set_style_text_color(seal_lbl, g_dry_mat_sealed[i] ? lv_color_hex(UI_COL_ACCENT) : lv_color_hex(UI_COL_INK_FAINT), 0);
      lv_obj_set_style_text_font(seal_lbl, &lv_font_montserrat_ext_14, 0);
      lv_obj_set_pos(seal_lbl, 350, 2);
    }
    // Fussnote
    lv_obj_t *fn = lv_label_create(scr_drying_reminder);
    { char fnbuf[80]; snprintf(fnbuf, sizeof(fnbuf), T(STR_DRY_MAT_EFF_NOTE), g_dry_mult_sealed); lv_label_set_text(fn, fnbuf); }
    lv_obj_set_style_text_color(fn, lv_color_hex(UI_COL_CAPTION), 0);
    lv_obj_set_style_text_font(fn, &lv_font_montserrat_ext_12, 0);
    lv_obj_align(fn, LV_ALIGN_BOTTOM_MID, 0, -6);

  } else {
    // Manuell: zwei Zeilen, Gelb + Rot, per Numpad editierbar
    auto makeThreshRow = [&](const char* label, int value, uint32_t color, int y, int target){
      lv_obj_t *row_btn = lv_btn_create(scr_drying_reminder);
      lv_obj_set_size(row_btn, 456, 56);
      lv_obj_set_pos(row_btn, 12, y);
      lv_obj_set_style_bg_color(row_btn, lv_color_hex(UI_COL_ROW), 0);
      lv_obj_set_style_bg_color(row_btn, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
      lv_obj_set_style_radius(row_btn, 10, 0);
      lv_obj_set_style_shadow_width(row_btn, 0, 0);
      lv_obj_set_style_border_width(row_btn, 1, 0);
      lv_obj_set_style_border_color(row_btn, lv_color_hex(color), 0);
      lv_obj_set_style_pad_all(row_btn, 0, 0);
      // Farbindikator-Balken links
      lv_obj_t *bar = lv_obj_create(row_btn);
      lv_obj_set_size(bar, 6, 40);
      lv_obj_set_pos(bar, 8, 8);
      lv_obj_set_style_bg_color(bar, lv_color_hex(color), 0);
      lv_obj_set_style_border_width(bar, 0, 0);
      lv_obj_set_style_radius(bar, 3, 0);
      // Label
      lv_obj_t *lbl = lv_label_create(row_btn);
      lv_label_set_text(lbl, label);
      lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_INK), 0);
      lv_obj_set_style_text_font(lbl, &lv_font_montserrat_ext_16, 0);
      lv_obj_align(lbl, LV_ALIGN_LEFT_MID, 24, -8);
      // Untertitel
      lv_obj_t *slbl = lv_label_create(row_btn);
      { char ehbuf[32]; copyT(ehbuf, sizeof(ehbuf), STR_DRY_MAN_EDIT_HINT); lv_label_set_text(slbl, ehbuf); }
      lv_obj_set_style_text_color(slbl, lv_color_hex(UI_COL_INK_FAINT), 0);
      lv_obj_set_style_text_font(slbl, &lv_font_montserrat_ext_12, 0);
      lv_obj_align(slbl, LV_ALIGN_LEFT_MID, 24, 10);
      // Wert rechts
      char vbuf[16]; snprintf(vbuf, sizeof(vbuf), "%d %s", value, T(STR_DRY_DAYS_UNIT));
      lv_obj_t *vlbl = lv_label_create(row_btn);
      lv_label_set_text(vlbl, vbuf);
      lv_obj_set_style_text_color(vlbl, lv_color_hex(color), 0);
      lv_obj_set_style_text_font(vlbl, &lv_font_montserrat_ext_20, 0);
      lv_obj_align(vlbl, LV_ALIGN_RIGHT_MID, -16, 0);
      lv_obj_set_user_data(row_btn, (void*)(intptr_t)target);
      lv_obj_add_event_cb(row_btn, [](lv_event_t *e){
        // The loop replaces this screen with the pad (dry_pad_pending).
        dry_pad_pending = (int8_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
      }, LV_EVENT_CLICKED, NULL);
    };
    { char ybuf[16]; copyT(ybuf, sizeof(ybuf), STR_DRY_MAN_YELLOW_LBL); makeThreshRow(ybuf, g_dry_man_yellow, UI_COL_WARN, content_y,      0); }
    { char rbuf[16]; copyT(rbuf, sizeof(rbuf), STR_DRY_MAN_RED_LBL); makeThreshRow(rbuf, g_dry_man_red,    UI_COL_BAD, content_y + 68, 1); }

    // Info-Text
    lv_obj_t *info = lv_label_create(scr_drying_reminder);
    { char ibuf[64]; copyT(ibuf, sizeof(ibuf), STR_DRY_MAN_INFO); lv_label_set_text(info, ibuf); }
    lv_obj_set_style_text_color(info, lv_color_hex(UI_COL_INK_FAINT), 0);
    lv_obj_set_style_text_font(info, &lv_font_montserrat_ext_12, 0);
    lv_obj_set_style_text_align(info, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_width(info, 440);
    lv_obj_align(info, LV_ALIGN_BOTTOM_MID, 0, -4);
  }

  climateRow();
}
