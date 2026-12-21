#include "language_screen.h"
#include "navigation.h"

#include <Arduino.h>
#include <lvgl.h>

#include "hardware/climate_sensor.h"
#include "hardware/sd_logger.h"
#include "lang.h"
#include "services/climate_units.h"
#include "services/prefs_store.h"
#include "reboot_popup.h"
#include "app/deferred_actions.h"
#include "services/time_service.h"
#include "timezone_screen.h"
#include "theme.h"
#include "ui/buttons.h"


// The screen manages itself rather than living in app_state: it is created
// on demand and deleted by its own buttons. The pointer exists so the time
// zone screen can take its place without leaving it alive underneath.
static lv_obj_t *scr_language = nullptr;

// What a button picked, held until the restart is confirmed and written to
// NVS only then. The buttons used to save and set g_lang on the spot, so
// cancelling the restart left a half translated screen and the new language
// on the next boot anyway. Each button clears the other's pick: a cancelled
// choice must not ride along with the next one.
static int s_pick_lang = -1;   // 0 DE, 1 EN, 2 FR, -1 untouched
static int s_pick_date = -1;   // a DateFormat, -1 untouched
// The room temperature unit's two buttons, while the screen stands: a pick
// repaints both rather than rebuilding the screen and losing its scroll.
static lv_obj_t *s_unit_c = nullptr;
static lv_obj_t *s_unit_f = nullptr;
// The zone's name on its row, set again when the browser changes the zone.
static lv_obj_t *s_tz_value = nullptr;

static void commitLanguageChoice() {
  if (s_pick_lang >= 0) prefsPutUChar("lang", (uint8_t)s_pick_lang);
  if (s_pick_date >= 0) prefsPutUChar("date_fmt", (uint8_t)s_pick_date);
  logSDf("Language: committed lang=%d date_fmt=%d", s_pick_lang, s_pick_date);
  s_pick_lang = s_pick_date = -1;
}

void languageScreenZoneChanged() {
  if (!scr_language || !s_tz_value) return;
  lv_label_set_text(s_tz_value, timeZoneName());
}

void hideLanguageScreen() {
  if (scr_language) lv_obj_add_flag(scr_language, LV_OBJ_FLAG_HIDDEN);
}

void closeLanguageScreen() {
  if (!scr_language) return;
  lv_obj_del_async(scr_language);
  scr_language = nullptr;
}

// One of the three date format buttons, side by side under their caption.
#define DATE_BTN_W 148
#define DATE_BTN_H 52
#define DATE_BTN_Y 130
static void dateFormatButton(lv_obj_t* parent, int x, DateFormat fmt, StringID caption) {
  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_size(btn, DATE_BTN_W, DATE_BTN_H);
  lv_obj_set_pos(btn, x, DATE_BTN_Y);
  const bool active = (g_date_fmt == fmt);
  lv_obj_set_style_radius(btn, 10, 0);
  lv_obj_t *lbl = lv_label_create(btn);
  lv_label_set_text(lbl, T(caption));
  lv_obj_set_style_text_font(lbl, &lv_font_montserrat_ext_16, 0);
  lv_obj_center(lbl);
  uiSegmentLook(btn, active ? SEG_PICKED : SEG_OFF);
  lv_obj_add_event_cb(btn, [](lv_event_t *e){
    s_pick_date = (int)(intptr_t)lv_event_get_user_data(e); s_pick_lang = -1;
    showRebootPopup(commitLanguageChoice);
  }, LV_EVENT_CLICKED, (void*)(intptr_t)fmt);
}

// The room temperature unit, below the time zone and only with a climate
// sensor: the body then scrolls, as it is full to y = 254 without it.
// Independent of the language (English is read in Celsius in most of the
// world), and without a restart: the next draw takes it.
#define UNIT_CAPTION_Y   270
#define UNIT_BTN_Y       290
#define UNIT_BTN_H        52
#define UNIT_BTN_W       227
#define UNIT_BTN_X_C       8
#define UNIT_BTN_X_F     245
#define UNIT_BOTTOM_PAD   12

static void paintUnitButtons() {
  const bool f = climateFahrenheit();
  if (s_unit_c) uiSegmentLook(s_unit_c, f ? SEG_OFF : SEG_PICKED);
  if (s_unit_f) uiSegmentLook(s_unit_f, f ? SEG_PICKED : SEG_OFF);
}

static lv_obj_t *unitButton(lv_obj_t *parent, int x, StringID caption, bool fahrenheit) {
  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_size(btn, UNIT_BTN_W, UNIT_BTN_H);
  lv_obj_set_pos(btn, x, UNIT_BTN_Y);
  lv_obj_set_style_radius(btn, 10, 0);
  lv_obj_t *lbl = lv_label_create(btn);
  lv_label_set_text(lbl, T(caption));
  lv_obj_set_style_text_font(lbl, &lv_font_montserrat_ext_16, 0);
  lv_obj_center(lbl);
  lv_obj_add_event_cb(btn, [](lv_event_t *e){
    climateSetFahrenheit(lv_event_get_user_data(e) != nullptr);
    paintUnitButtons();
    header_redraw_pending = true;   // the chip in the header
  }, LV_EVENT_CLICKED, fahrenheit ? (void*)1 : nullptr);
  return btn;
}

static void addClimateUnitRow(lv_obj_t *body) {
  lv_obj_t *cap = lv_label_create(body);
  lv_label_set_text(cap, T(STR_CLIMATE_UNIT_LABEL));
  lv_obj_set_style_text_color(cap, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(cap, &lv_font_montserrat_ext_14, 0);
  lv_obj_set_pos(cap, 12, UNIT_CAPTION_Y);
  s_unit_c = unitButton(body, UNIT_BTN_X_C, STR_UNIT_CELSIUS, false);
  s_unit_f = unitButton(body, UNIT_BTN_X_F, STR_UNIT_FAHRENHEIT, true);
  paintUnitButtons();
  lv_obj_set_style_pad_bottom(body, UNIT_BOTTOM_PAD, 0);
  lv_obj_add_flag(body, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_scroll_dir(body, LV_DIR_VER);
}

// Everything below the header, so back, title and close stay where they
// are when the content scrolls. Positions inside are from its top.
#define LANG_BODY_TOP 48
static lv_obj_t *buildBody(lv_obj_t *scr) {
  lv_obj_t *body = lv_obj_create(scr);
  lv_obj_remove_style_all(body);
  lv_obj_set_pos(body, 0, LANG_BODY_TOP);
  lv_obj_set_size(body, 480, 320 - LANG_BODY_TOP);
  lv_obj_clear_flag(body, LV_OBJ_FLAG_SCROLLABLE);
  return body;
}

void showLanguageScreen() {
  logSD("SHOW: LanguageScreen");
  logSD("UI: Screen -> Language");
  closeLanguageScreen();
  s_pick_lang = s_pick_date = -1;
  s_tz_value  = nullptr;   // the old one's label goes with it
  lv_obj_t *scr = lv_obj_create(lv_scr_act());
  scr_language = scr;
  // Whoever deletes it, the pointer stops pointing at it. The back and close
  // buttons below delete the screen directly, so clearing the pointer in one
  // place beats remembering it in three.
  //
  // Only when it is still this object. closeLanguageScreen() deletes
  // asynchronously, so opening the screen twice in quick succession builds the
  // replacement before the old one is destroyed - and an unconditional clear
  // would then null the pointer to the screen that is now up.
  lv_obj_add_event_cb(scr, [](lv_event_t *e){
    if (scr_language != lv_event_get_target(e)) return;
    scr_language = nullptr;
    s_unit_c = s_unit_f = nullptr;
  }, LV_EVENT_DELETE, NULL);
  lv_obj_set_size(scr, 480, 320);
  lv_obj_set_pos(scr, 0, 0);
  lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_GROUND), 0);
  lv_obj_set_style_border_width(scr, 0, 0);
  lv_obj_set_style_radius(scr, 0, 0);
  lv_obj_set_style_pad_all(scr, 0, 0);
  lv_obj_clear_flag(scr, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *btn_back = lv_btn_create(scr);
  lv_obj_set_size(btn_back, 44, 44);
  lv_obj_set_pos(btn_back, 4, 2);
  lv_obj_set_style_bg_color(btn_back, lv_color_hex(UI_COL_SURFACE), 0);
  lv_obj_set_style_bg_color(btn_back, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_radius(btn_back, 8, 0);
  lv_obj_set_style_shadow_width(btn_back, 0, 0);
  lv_obj_set_style_border_width(btn_back, 0, 0);
  lv_obj_t *lbl_bk = lv_label_create(btn_back);
  lv_label_set_text(lbl_bk, LV_SYMBOL_LEFT);
  lv_obj_set_style_text_color(lbl_bk, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(lbl_bk, &lv_font_montserrat_ext_18, 0);
  lv_obj_center(lbl_bk);
  lv_obj_add_event_cb(btn_back, [](lv_event_t *e){
    closeLanguageScreen();      // asynchronous: this button sits on it
  }, LV_EVENT_CLICKED, NULL);

  lv_obj_t *hdr = lv_label_create(scr);
  lv_label_set_text(hdr, T(STR_LANG_SCREEN_TITLE));
  lv_obj_set_style_text_color(hdr, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(hdr, &lv_font_montserrat_ext_18, 0);
  lv_obj_align(hdr, LV_ALIGN_TOP_MID, 0, 12);

  lv_obj_t *btn_x = lv_btn_create(scr);
  lv_obj_set_size(btn_x, 44, 44);
  lv_obj_align(btn_x, LV_ALIGN_TOP_RIGHT, -4, 2);
  lv_obj_set_style_radius(btn_x, 8, 0);
  lv_obj_t *lbl_x = lv_label_create(btn_x);
  lv_label_set_text(lbl_x, LV_SYMBOL_CLOSE);
  lv_obj_set_style_text_font(lbl_x, &lv_font_montserrat_ext_18, 0);
  lv_obj_center(lbl_x);
  uiBtnRole(btn_x, BTN_CLOSE);
  lv_obj_add_event_cb(btn_x, [](lv_event_t *e){
    closeLanguageScreen();
    showMainScreen();
  }, LV_EVENT_CLICKED, NULL);

  lv_obj_t *body = buildBody(scr);

  lv_obj_t *hint = lv_label_create(body);
  lv_label_set_text(hint, T(STR_LANG_HINT));
  lv_obj_set_style_text_color(hint, lv_color_hex(UI_COL_INK_FAINT), 0);
  lv_obj_set_style_text_font(hint, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(hint, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(hint, 440);
  lv_obj_align(hint, LV_ALIGN_TOP_MID, 0, 4);

  // Three buttons on the one row this screen has: 8 px margins as before, two
  // 10 px gaps, so (480 - 16 - 20) / 3 = 148. Nothing below y = 42 of the
  // body moves, which matters - the time zone row already ends at 254 of 272. The labels
  // lose their "DE " / "EN " prefix to make room; "Deutsch" measures 69 px at
  // this font, "Français" 68, so 148 is comfortable.
  const int LB_W = 148, LB_H = 52, LB_Y0 = 42;
  const int LB_X_DE = 8, LB_X_EN = 166, LB_X_FR = 324;

  lv_obj_t *btn_de = lv_btn_create(body);
  lv_obj_set_size(btn_de, LB_W, LB_H);
  lv_obj_set_pos(btn_de, LB_X_DE, LB_Y0);
  bool de_active = (g_lang == LANG_DE);
  lv_obj_set_style_radius(btn_de, 10, 0);
  lv_obj_t *lbl_de = lv_label_create(btn_de);
  lv_label_set_text(lbl_de, "Deutsch");
  lv_obj_set_style_text_font(lbl_de, &lv_font_montserrat_ext_16, 0);
  lv_obj_center(lbl_de);
  uiSegmentLook(btn_de, de_active ? SEG_PICKED : SEG_OFF);
  lv_obj_add_event_cb(btn_de, [](lv_event_t *e){
    s_pick_lang = 0; s_pick_date = -1;
    Serial.println("Language: German -> Reboot");
    showRebootPopup(commitLanguageChoice);
  }, LV_EVENT_CLICKED, NULL);

  lv_obj_t *btn_en = lv_btn_create(body);
  lv_obj_set_size(btn_en, LB_W, LB_H);
  lv_obj_set_pos(btn_en, LB_X_EN, LB_Y0);
  bool en_active = (g_lang == LANG_EN);
  lv_obj_set_style_radius(btn_en, 10, 0);
  lv_obj_t *lbl_en = lv_label_create(btn_en);
  lv_label_set_text(lbl_en, "English");
  lv_obj_set_style_text_font(lbl_en, &lv_font_montserrat_ext_16, 0);
  lv_obj_center(lbl_en);
  uiSegmentLook(btn_en, en_active ? SEG_PICKED : SEG_OFF);
  lv_obj_add_event_cb(btn_en, [](lv_event_t *e){
    s_pick_lang = 1; s_pick_date = -1;
    Serial.println("Language: English -> Reboot");
    showRebootPopup(commitLanguageChoice);
  }, LV_EVENT_CLICKED, NULL);

  // The cedilla comes from the Latin-1 supplement reached through the font's
  // fallback, so this label needs src/fonts/lv_font_fr_supp_16.c to be present.
  lv_obj_t *btn_fr = lv_btn_create(body);
  lv_obj_set_size(btn_fr, LB_W, LB_H);
  lv_obj_set_pos(btn_fr, LB_X_FR, LB_Y0);
  bool fr_active = (g_lang == LANG_FR);
  lv_obj_set_style_radius(btn_fr, 10, 0);
  lv_obj_t *lbl_fr = lv_label_create(btn_fr);
  lv_label_set_text(lbl_fr, "Français");
  lv_obj_set_style_text_font(lbl_fr, &lv_font_montserrat_ext_16, 0);
  lv_obj_center(lbl_fr);
  uiSegmentLook(btn_fr, fr_active ? SEG_PICKED : SEG_OFF);
  lv_obj_add_event_cb(btn_fr, [](lv_event_t *e){
    s_pick_lang = 2; s_pick_date = -1;
    Serial.println("Language: French -> Reboot");
    showRebootPopup(commitLanguageChoice);
  }, LV_EVENT_CLICKED, NULL);

  lv_obj_t *lbl_date = lv_label_create(body);
  lv_label_set_text(lbl_date, T(STR_DATE_FMT_LABEL));
  lv_obj_set_style_text_color(lbl_date, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(lbl_date, &lv_font_montserrat_ext_14, 0);
  lv_obj_set_pos(lbl_date, 12, 110);

  dateFormatButton(body, 8, DATE_FMT_DMY, STR_DATE_FMT_DMY);
  dateFormatButton(body, 166, DATE_FMT_ISO, STR_DATE_FMT_ISO);
  dateFormatButton(body, 324, DATE_FMT_US, STR_DATE_FMT_US);

  // Time zone. A row rather than a pair of buttons, because there are too many
  // of them: the button carries the current zone so the setting can be read
  // without opening the picker.
  //
  // The hint that used to sit here was a second copy of the one at the top of
  // the screen, word for word.
  lv_obj_t *lbl_tz = lv_label_create(body);
  { char buf[32]; copyT(buf, sizeof(buf), STR_TZ_TITLE);
    lv_label_set_text(lbl_tz, buf); }
  lv_obj_set_style_text_color(lbl_tz, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(lbl_tz, &lv_font_montserrat_ext_14, 0);
  lv_obj_set_pos(lbl_tz, 12, 190);

  lv_obj_t *btn_tz = lv_btn_create(body);
  lv_obj_set_size(btn_tz, 464, 44);
  lv_obj_set_pos(btn_tz, 8, 210);
  lv_obj_set_style_bg_color(btn_tz, lv_color_hex(UI_COL_ROW), 0);
  lv_obj_set_style_bg_color(btn_tz, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_radius(btn_tz, 10, 0);
  lv_obj_set_style_shadow_width(btn_tz, 0, 0);
  lv_obj_set_style_border_width(btn_tz, 1, 0);
  lv_obj_set_style_border_color(btn_tz, lv_color_hex(UI_COL_ROW_PRESSED), 0);

  lv_obj_t *lbl_tz_val = lv_label_create(btn_tz);
  s_tz_value = lbl_tz_val;
  { char buf[48]; strncpy(buf, timeZoneName(), sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    lv_label_set_text(lbl_tz_val, buf); }
  lv_obj_set_style_text_color(lbl_tz_val, lv_color_hex(UI_COL_INK), 0);
  lv_obj_set_style_text_font(lbl_tz_val, &lv_font_montserrat_ext_16, 0);
  lv_obj_align(lbl_tz_val, LV_ALIGN_LEFT_MID, 14, 0);

  lv_obj_t *lbl_tz_arr = lv_label_create(btn_tz);
  lv_label_set_text(lbl_tz_arr, LV_SYMBOL_RIGHT);
  lv_obj_set_style_text_color(lbl_tz_arr, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(lbl_tz_arr, &lv_font_montserrat_ext_16, 0);
  lv_obj_align(lbl_tz_arr, LV_ALIGN_RIGHT_MID, -14, 0);

  // No reboot popup: unlike the language and the date format above, a zone
  // takes effect on the next localtime_r().
  lv_obj_add_event_cb(btn_tz, [](lv_event_t *e){
    logSD("BTN: Language -> Time zone");
    // The setup's welcome screen leaves the picker set to return there, and
    // it no longer restarts behind it: from the menu it goes back here.
    setTimeZoneReturnToWelcome(false);
    show_timezone_pending = true;
  }, LV_EVENT_CLICKED, NULL);

  if (climateSensorPresent()) addClimateUnitRow(body);
}
