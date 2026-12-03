#include "scale_menu.h"
#include "navigation.h"
#include "app/app_state.h"
#include "app/deferred_actions.h"

#include <Arduino.h>
#include <lvgl.h>
#include <cstring>

#include "climate_screen.h"
#include "confirm_popup.h"
#include "hardware/scale_state.h"
#include "hardware/sd_logger.h"
#include "services/auto_weight_state.h"
#include "services/backend.h"
// Before lang.h: it pulls in ArduinoJson, whose template parameter T
// collides with the T() macro.
#include "services/ams_presence.h"
#include "services/backend_api.h"
#include "lang.h"
#include "services/drying_config.h"
#include "services/prefs_store.h"
#include "services/tag_write.h"
#include "services/user_options.h"
#include "info_popup.h"
#include "ui_common.h"
#include "tag_settings_screen.h"
#include "tare_mark.h"
#include "weight_button.h"
#include "theme.h"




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

  // The shared list, not fourteen hand-copied lines of the same thing - this
  // screen was the one the de-duplication in beta.106 missed.
  lv_obj_t *list = buildOptionList(scr_scale_sub);
  s_scale_list = list;

  // First in the list. It is the row that gets used most on a device wired to
  // a printer, and the only one here that is not a setting but a look at
  // something live. The same two conditions as the header chip and the zone-4
  // button: a backend that can show an AMS, and a printer known to have one -
  // without the second the row leads to an empty page.
  if (backendHasAmsView() && amsPresenceHasAms()) {
    char buf_t[32]; copyT(buf_t, sizeof(buf_t), STR_AMSV_BTN);
    char buf_s[40]; copyT(buf_s, sizeof(buf_s), STR_AMSV_BTN_SUB);
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_LIST, buf_t, buf_s);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> AMS view");
      show_ams_view_scale_pending = true;
    }, LV_EVENT_CLICKED, NULL);
  }


  { char buf_t[40]; copyT(buf_t, sizeof(buf_t), STR_BTN_DRYING_REMINDER);
    char buf_s[24];
    const char* mode_lbl[] = { T(STR_DRY_MODE_OFF), T(STR_DRY_MODE_MATERIAL), T(STR_DRY_MODE_MANUAL) };
    strncpy(buf_s, mode_lbl[g_dry_mode < 3 ? g_dry_mode : 0], sizeof(buf_s)-1);
    buf_s[sizeof(buf_s)-1] = '\0';
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_WARNING, buf_t, buf_s);
    climateTileValues(btn);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Drying Reminder");
      show_drying_reminder_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  { char buf_t[40]; copyT(buf_t, sizeof(buf_t), STR_BTN_AUTO_LOC_POPUP);
    char buf_s[8]; copyT(buf_s, sizeof(buf_s), g_auto_loc_popup ? STR_ON : STR_OFF);
    // No subtitle: the state stands on the right like on every other switch,
    // and it used to stand twice.
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_GPS, buf_t, "", g_auto_loc_popup);
    lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
    if (arr_lbl) {
      lv_label_set_text(arr_lbl, buf_s);
      lv_obj_set_style_text_color(arr_lbl, g_auto_loc_popup ? lv_color_hex(UI_COL_ACCENT) : lv_color_hex(UI_COL_CAPTION), 0);
      lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_14, 0);
    }
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Auto Location Popup Toggle");
      g_auto_loc_popup = !g_auto_loc_popup;
      prefsPutBool("auto_loc_popup", g_auto_loc_popup);
      // Through the flag like the two rows below, not deleting the screen this
      // button sits on from inside its own callback.
      scale_sub_rebuild_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // The tag settings, backend independent: what goes on a tag is an agreement
  // between the tag and whoever reads it, and none of the backends ever sees
  // it. Two rows, writing and reading, each with its state as the subtitle
  // (ui/tag_settings_screen.h).
  { char buf_s[64];
    tagWriteSummary(buf_s, sizeof(buf_s));
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_EDIT, T(STR_TW_OPT_ASK), buf_s,
                                g_tagwrite_mode != TAGWRITE_OFF);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Tag write");
      show_tagwrite_pending = true;
    }, LV_EVENT_CLICKED, NULL); }
  { char buf_s[64];
    tagReadSummary(buf_s, sizeof(buf_s));
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_DOWNLOAD, T(STR_TAGS_READ_TITLE), buf_s, false);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Tag read");
      show_tagread_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  { char buf_t[32]; copyT(buf_t, sizeof(buf_t), STR_BTN_LASTUSED_MODE);
    // The subtitle names the two sources, and they differ per backend.
    char buf_s[48];
    copyT(buf_s, sizeof(buf_s),
          backendIsFilaMan()  ? STR_BTN_LASTUSED_MODE_SUB_FM
        : backendIsBamBuddy() ? STR_BTN_LASTUSED_MODE_SUB_BB
                              : STR_BTN_LASTUSED_MODE_SUB);
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_SAVE, buf_t, buf_s);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Last Used Mode");
      show_lastused_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // From here down the hardware block, only with a load cell. The bag weight
  // opens it: the one row that says how the user weighs, not what the device
  // has. 0 g is how a user says there is no bag.
  if (g_scale_fitted)
  { char bag_sub[32];
    if (bagInUse()) snprintf(bag_sub, sizeof(bag_sub), T(STR_BAG_CURRENT), bag_weight_g);
    else            copyT(bag_sub, sizeof(bag_sub), STR_BAG_OFF_SUB);
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_DRIVE, T(STR_BTN_BAGWEIGHT), bag_sub);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Bag Weight");
      show_bag_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // Sending the weight on its own. Also a switch in the weight popup, where
  // it is wanted on the spot; here is where it is looked for as a setting.
  if (g_scale_fitted)
  { char buf_s[8]; copyT(buf_s, sizeof(buf_s), g_auto_weight ? STR_ON : STR_OFF);
    lv_obj_t *help = nullptr;
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_REFRESH, T(STR_WP_AUTO_ROW), T(STR_WP_AUTO_SUB),
                                g_auto_weight, &help);
    if (help) lv_obj_add_event_cb(help, infoPopupEventCb, LV_EVENT_CLICKED,
                                  INFO_POPUP_ARG(STR_WP_AUTO_ROW, STR_AUTO_WEIGHT_INFO));
    lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
    if (arr_lbl) {
      lv_label_set_text(arr_lbl, buf_s);
      lv_obj_set_style_text_color(arr_lbl, g_auto_weight ? lv_color_hex(UI_COL_ACCENT) : lv_color_hex(UI_COL_CAPTION), 0);
      lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_14, 0);
    }
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Auto-weight Toggle");
      autoWeightSwitch(!g_auto_weight);
      scale_sub_rebuild_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // Only with a load cell, like the bag weight above it.
  if (g_scale_fitted)
  { char buf_t[40]; copyT(buf_t, sizeof(buf_t), STR_BTN_AUTO_TARE);
    char buf_s[8]; copyT(buf_s, sizeof(buf_s), g_auto_tare ? STR_ON : STR_OFF);
    lv_obj_t *help = nullptr;
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_REFRESH, buf_t, "", g_auto_tare, &help);
    if (help) lv_obj_add_event_cb(help, infoPopupEventCb, LV_EVENT_CLICKED,
                                  INFO_POPUP_ARG(STR_BTN_AUTO_TARE, STR_BTN_AUTO_TARE_INFO));
    lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
    if (arr_lbl) {
      lv_label_set_text(arr_lbl, buf_s);
      lv_obj_set_style_text_color(arr_lbl, g_auto_tare ? lv_color_hex(UI_COL_ACCENT) : lv_color_hex(UI_COL_CAPTION), 0);
      lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_14, 0);
    }
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Auto-tare Toggle");
      g_auto_tare = !g_auto_tare;
      prefsPutBool("auto_tare", g_auto_tare);
      tareMarkShow(g_auto_tare);
      logSDf("Auto-tare switched %s", g_auto_tare ? "on" : "off");
      scale_sub_rebuild_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // Right above the switch that says whether there is a scale at all:
  // calibration is set up once, with the hardware.
  if (g_scale_fitted)
  { char cal_sub[32]; snprintf(cal_sub, sizeof(cal_sub), T(STR_CAL_FACTOR_SHORT), cal_factor);
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_EDIT, T(STR_BTN_CALIBRATE), cal_sub);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Calibration");
      show_factor_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // How the weight is shown, set once and then left alone: it sat on the
  // calibration screen, where it had nothing to do with calibrating.
  if (g_scale_fitted)
  { char buf_s[8]; copyT(buf_s, sizeof(buf_s), g_whole_gram ? STR_ON : STR_OFF);
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_EYE_OPEN, T(STR_WHOLE_GRAM), T(STR_WHOLE_GRAM_SUB),
                                g_whole_gram);
    lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
    if (arr_lbl) {
      lv_label_set_text(arr_lbl, buf_s);
      lv_obj_set_style_text_color(arr_lbl, g_whole_gram ? lv_color_hex(UI_COL_ACCENT)
                                                        : lv_color_hex(UI_COL_CAPTION), 0);
      lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_14, 0);
    }
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Whole grams Toggle");
      g_whole_gram = !g_whole_gram;
      prefsPutBool("whole_gram", g_whole_gram);
      scale_sub_rebuild_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // The way back from a calibration taken while the ADC was off the bus:
  // every reading was -1 then, the stored factor is arithmetic on nonsense,
  // and no amount of re-tareing fixes it. Asks first; the reset runs on the
  // loop (cal_reset_pending) and rebuilds this screen with the new factor.
  if (g_scale_fitted)
  { lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_TRASH, T(STR_CAL_RESET_ROW), T(STR_CAL_RESET_ROW_SUB));
    listBtnTone(btn, TONE_DANGER);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Reset calibration");
      char ask[64]; copyT(ask, sizeof(ask), STR_CAL_RESET_CONFIRM);
      showConfirmPopup(ask, 6);
    }, LV_EVENT_CLICKED, NULL); }

  // Last, because it is the row that decides what the rest of this screen even
  // shows - and because on a device that has a scale nobody ever needs it.
  // It stays visible with the scale off: this is where it gets turned back on.
  { char buf_t[40]; copyT(buf_t, sizeof(buf_t), STR_SCALE_FITTED);
    char buf_s[8]; copyT(buf_s, sizeof(buf_s), g_scale_fitted ? STR_ON : STR_OFF);
    lv_obj_t *help = nullptr;
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_SETTINGS, buf_t, "", g_scale_fitted, &help);
    if (help) lv_obj_add_event_cb(help, infoPopupEventCb, LV_EVENT_CLICKED,
                                  INFO_POPUP_ARG(STR_SCALE_FITTED, STR_SCALE_FITTED_INFO));
    lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
    if (arr_lbl) {
      lv_label_set_text(arr_lbl, buf_s);
      lv_obj_set_style_text_color(arr_lbl, g_scale_fitted ? lv_color_hex(UI_COL_ACCENT)
                                                          : lv_color_hex(UI_COL_CAPTION), 0);
      lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_14, 0);
    }
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      // Through setScaleFitted(), not by hand: it also drops the readings and
      // the frozen scl_ok, which is what left a green SCL in the header when
      // the restart below was dismissed.
      setScaleFitted(!g_scale_fitted);
      logSDf("BTN: Scale-Sub -> scale fitted %s", g_scale_fitted ? "on" : "off");
      // The row first, so it shows the new state, then the popup. Both through
      // flags: the rebuild deletes the screen this button sits on, and it runs
      // hideAllOverlays() - a popup opened here would go down with it.
      scale_sub_rebuild_pending = true;
      show_reboot_pending = true;
    }, LV_EVENT_CLICKED, NULL); }

  // No reset row here any more: the same action sits as a red button on the
  // calibration screen itself, which is where somebody is standing when they
  // find out they need it.

  scaleSubScrollRestore();

  if (sd_verbose) logSD("[verbose] buildScaleSubScreen: done");
}
