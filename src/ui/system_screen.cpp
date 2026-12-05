#include "system_screen.h"
#include "services/prefs_store.h"
#include "navigation.h"
#include "app/app_state.h"
#include "app/deferred_actions.h"

#include <Arduino.h>
#include <SD.h>
#include <lvgl.h>
#include <nvs_flash.h>

#include "hardware/climate_sensor.h"
#include "hardware/display.h"
#include "hardware/sd_logger.h"
#include "lang.h"
#include "services/nfc_reset.h"
#include "services/backend.h"
#include "services/ota_state.h"
#include "ui_common.h"
#include "update_badges.h"
#include "web_screen.h"
#include "reboot_popup.h"
#include "theme.h"


void showLanguageScreen();

// Wipes every setting, so it asks first. Lifted out of the button callback
// unchanged when the screen became a list - the dialog itself is the same one
// that has always been there.
static lv_obj_t *s_reset_pop = nullptr;
void closeFactoryResetPopup() { releaseScreen(&s_reset_pop); }

static void showFactoryResetPopup() {
  releaseScreen(&s_reset_pop);
  lv_obj_t *pop = lv_obj_create(lv_scr_act());
  s_reset_pop = pop;
  lv_obj_set_size(pop, 480, 320);
  lv_obj_set_pos(pop, 0, 0);
  lv_obj_set_style_bg_color(pop, lv_color_hex(UI_COL_SCRIM), 0);
  lv_obj_set_style_bg_opa(pop, UI_OPA_SCRIM, 0);
  lv_obj_set_style_border_width(pop, 0, 0);
  lv_obj_set_style_radius(pop, 0, 0);
  lv_obj_set_style_pad_all(pop, 0, 0);
  lv_obj_clear_flag(pop, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *box = lv_obj_create(pop);
  lv_obj_set_size(box, 440, 240);
  lv_obj_align(box, LV_ALIGN_CENTER, 0, 0);
  lv_obj_set_style_bg_color(box, lv_color_hex(UI_COL_DANGER_ROW), 0);
  lv_obj_set_style_border_color(box, lv_color_hex(UI_COL_BAD_BG_PRESSED), 0);
  lv_obj_set_style_border_width(box, 2, 0);
  lv_obj_set_style_radius(box, 12, 0);
  lv_obj_set_style_pad_all(box, 0, 0);
  lv_obj_clear_flag(box, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *lbl_t = lv_label_create(box);
  char buf_t[48]; copyT(buf_t, sizeof(buf_t), STR_FACTORY_RESET_TITLE);
  lv_label_set_text(lbl_t, buf_t);
  lv_obj_set_style_text_color(lbl_t, lv_color_hex(UI_COL_DANGER_TEXT), 0);
  lv_obj_set_style_text_font(lbl_t, &lv_font_montserrat_ext_18, 0);
  lv_obj_align(lbl_t, LV_ALIGN_TOP_MID, 0, 16);

  lv_obj_t *lbl_m = lv_label_create(box);
  char buf_m[256]; backendText(T(STR_FACTORY_RESET_MSG), buf_m, sizeof(buf_m));
  lv_label_set_text(lbl_m, buf_m);
  lv_obj_set_style_text_color(lbl_m, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(lbl_m, &lv_font_montserrat_ext_14, 0);
  lv_obj_set_style_text_align(lbl_m, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(lbl_m, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(lbl_m, 400);
  lv_obj_align(lbl_m, LV_ALIGN_TOP_MID, 0, 50);

  // Cancel, left
  lv_obj_t *btn_c = lv_btn_create(box);
  lv_obj_set_size(btn_c, 180, 44);
  lv_obj_set_pos(btn_c, 12, 184);
  lv_obj_set_style_radius(btn_c, 8, 0);
  lv_obj_set_style_shadow_width(btn_c, 0, 0);
  lv_obj_add_event_cb(btn_c, [](lv_event_t *e){
    releaseScreen(&s_reset_pop);
  }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_c = lv_label_create(btn_c);
  char buf_c[32]; copyT(buf_c, sizeof(buf_c), STR_CANCEL);
  lv_label_set_text(lbl_c, buf_c);
  lv_obj_set_style_text_font(lbl_c, &lv_font_montserrat_ext_14, 0);
  lv_obj_align(lbl_c, LV_ALIGN_CENTER, 0, 0);
  styleLeaveButton(btn_c);

  // Confirm, right, red
  lv_obj_t *btn_ok = lv_btn_create(box);
  lv_obj_set_size(btn_ok, 228, 44);
  lv_obj_set_pos(btn_ok, 200, 184);
  lv_obj_set_style_radius(btn_ok, 8, 0);
  lv_obj_add_event_cb(btn_ok, [](lv_event_t *e){
    logSD("Factory Reset: erasing NVS flash partition");
    Serial.println("Factory Reset: erasing NVS flash partition");
    // Nothing parked in this pass may be written back after the erase.
    prefsDiscardWrites();
    // Close SD logging before erase to avoid corruption
    if (sd_available) SD.end();
    delay(100);
    // Full NVS partition erase - more reliable than p.clear()
    nvs_flash_erase();
    nvs_flash_init();
    delay(200);
    ESP.restart();
  }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_ok = lv_label_create(btn_ok);
  char buf_ok[48]; copyT(buf_ok, sizeof(buf_ok), STR_FACTORY_RESET_CONFIRM);
  lv_label_set_text(lbl_ok, buf_ok);
  lv_obj_set_style_text_font(lbl_ok, &lv_font_montserrat_ext_14, 0);
  lv_obj_align(lbl_ok, LV_ALIGN_CENTER, 0, 0);
  uiBtnRole(btn_ok, BTN_DANGER);
}


// One row of the list. All six entries differ only in icon, text and what
// they do, so the row is built once instead of six times by hand. The toned
// rows replace the separate pair of half width buttons that used to sit at
// the bottom and made this screen end at y=313 of 320.
static lv_obj_t* addRow(lv_obj_t *list, const char *ico, const char *title,
                        const char *sub, lv_event_cb_t cb,
                        ListTone tone = TONE_PLAIN) {
  char buf_t[40]; strncpy(buf_t, title, sizeof(buf_t) - 1); buf_t[sizeof(buf_t)-1] = '\0';
  char buf_s[48]; strncpy(buf_s, sub,   sizeof(buf_s) - 1); buf_s[sizeof(buf_s)-1] = '\0';

  lv_obj_t *btn = makeListBtn(list, ico, buf_t, buf_s);
  listBtnTone(btn, tone);
  lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, NULL);
  return btn;
}

// The picture turned by 180 degrees, for a scale mounted the other way up.
// A switch drawn the way the option lists draw theirs: ON/OFF where the arrow
// sits, green while on. The tap only parks the request - the loop turns the
// panel, stores it and rebuilds this screen, which must not be deleted under
// its own callback (display_flip_pending).
static void addFlipRow(lv_obj_t *list) {
  const bool on = displayIsFlipped();
  char buf_t[40]; copyT(buf_t, sizeof(buf_t), STR_DISP_FLIP);
  char buf_s[48]; copyT(buf_s, sizeof(buf_s), STR_DISP_FLIP_SUB);
  lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_LOOP, buf_t, buf_s, on);
  lv_obj_t *arr = lv_obj_get_child(btn, -1);
  if (arr) {
    char buf_v[8]; copyT(buf_v, sizeof(buf_v), on ? STR_ON : STR_OFF);
    lv_label_set_text(arr, buf_v);
    lv_obj_set_style_text_color(arr, lv_color_hex(on ? UI_COL_ACCENT : UI_COL_CAPTION), 0);
    lv_obj_set_style_text_font(arr, &lv_font_montserrat_ext_14, 0);
  }
  lv_obj_add_event_cb(btn, [](lv_event_t *e) {
    pending_display_flip = !displayIsFlipped();
    display_flip_pending = true;
    logSDf("BTN: System -> Display %s", pending_display_flip ? "turned" : "normal");
  }, LV_EVENT_CLICKED, NULL);
}

void buildSystemScreen() {
  logSD("BUILD: SystemScreen");
  if (sd_verbose) logSD("[verbose] buildSystemScreen: start");
  releaseScreen(&scr_system);
  scr_system = buildOverlayScreen();
  buildSubHeader(scr_system, T(STR_SYSTEM_TITLE),
    [](lv_event_t *e){ logSD("BTN: Back -> Settings"); showSettingsScreen(); });

  // The list body every settings screen uses. This screen used to build its
  // own 52 px buttons, which left the content exactly as tall as the button
  // and the screen ending at y=313 of 320 - no room for a seventh entry and
  // none to spare for a longer translation. A scrolling list has neither
  // problem, and the order below is a choice rather than what still fitted.
  lv_obj_t *list = lv_obj_create(scr_system);
  lv_obj_set_size(list, 480, 263);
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
  // So refreshSystemScreen() finds it and keeps the row under the finger.
  lv_obj_add_flag(list, UI_FLAG_OPTION_LIST);

  // Ordered by how often it is reached, with the two that cannot be taken
  // back at the bottom behind their own styling.
  addRow(list, LV_SYMBOL_WIFI, T(STR_WEB_TITLE), T(STR_BTN_WEB_SUB),
    [](lv_event_t *e){ logSD("BTN: System -> Web"); showWebScreen(); });

  lv_obj_t *row_fw =
  addRow(list, LV_SYMBOL_DOWNLOAD, T(STR_BTN_FW_UPDATE), T(STR_BTN_FW_SUB),
    [](lv_event_t *e){ logSD("BTN: -> OTA"); show_ota_pending = true; });

  // What the screen holds, not the three languages: the room temperature's
  // unit only shows there with a climate sensor, so only then here.
  addRow(list, LV_SYMBOL_LIST, T(STR_LANG_TITLE),
         T(climateSensorPresent() ? STR_BTN_LANG_SUB_TEMP : STR_BTN_LANG_SUB),
    [](lv_event_t *e){ logSD("BTN: System -> Language"); showLanguageScreen(); });

  // Next to the language: both set once, when the scale is put where it stays.
  addFlipRow(list);

  addRow(list, LV_SYMBOL_BELL, T(STR_BTN_INFO), T(STR_BTN_INFO_SUB),
    [](lv_event_t *e){ logSD("BTN: System -> Info"); show_info_pending = true; });

  // Always present, unlike the popup that points at it. A row is pulled, not
  // pushed: whoever has just moved the wire comes here to confirm it, and
  // hiding the confirmation from the person who did the work would be exactly
  // backwards.
  { char rst_sub[40];
    copyT(rst_sub, sizeof(rst_sub), nfcResetVerified() ? STR_NFCRST_ROW_DONE : STR_NFCRST_ROW_SUB);
    addRow(list, LV_SYMBOL_CHARGE, T(STR_NFCRST_ROW), rst_sub,
      [](lv_event_t *e){
        logSD("BTN: System -> NFC reset probe");
        nfc_reset_probe_pending = true;
      });
  }

  // Own colours chosen in the web interface, taken back on the device: an
  // accent that cannot be read here could otherwise only be undone in a
  // browser. Written by the restart button, like a language change, so a
  // cancelled question leaves them as they were. The follow switch stays.
  if (uiThemeCustomIsSet(uiThemeCustomStored())) {
    addRow(list, LV_SYMBOL_IMAGE, T(STR_THEME_RESET_OWN), T(STR_THEME_RESET_OWN_SUB),
      [](lv_event_t *e){
        logSD("BTN: System -> Reset own colours");
        showRebootPopup([]() {
          UiThemeCustom c = uiThemeCustomStored();
          c.has_accent = false;
          c.accent = 0;
          c.tone = UI_TONE_NONE;
          c.strength = UI_TONE_STRENGTH_SAME;
          if (uiThemeCustomStore(c)) logSD("Theme: own colours reset on the device");
          else logSD("Theme: resetting the own colours failed");
        });
      });
  }

  addRow(list, LV_SYMBOL_REFRESH, T(STR_BTN_REBOOT), T(STR_BTN_REBOOT_SUB),
    [](lv_event_t *e){
      logSD("BTN: System -> Reboot");
      prefsFlush();
      if (sd_available) SD.end();
      delay(100);
      ESP.restart();
    }, TONE_WARN);

  addRow(list, LV_SYMBOL_TRASH, T(STR_BTN_FACTORY_RESET), T(STR_BTN_FACTORY_RESET_SUB),
    [](lv_event_t *e){ showFactoryResetPopup(); }, TONE_DANGER);

  // The badge is placed with lv_obj_align_to(), which reads the anchor's
  // coordinates as they are right now. Under a flex layout those are not
  // computed until the layout runs, so without this the dot would sit at the
  // list's origin instead of on the firmware row.
  lv_obj_update_layout(list);
  lbl_fw_badge = createUpdateBadge(row_fw);

  if (sd_verbose) logSD("[verbose] buildSystemScreen: done");
}
