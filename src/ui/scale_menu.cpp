#include "scale_menu.h"
#include "navigation.h"
#include "app/app_state.h"
#include "app/deferred_actions.h"

#include <Arduino.h>
#include <lvgl.h>
#include <cstring>

#include "climate_screen.h"
#include "confirm_popup.h"
#include "hardware/nfc.h"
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

  // Writing the tag after a link, and in which format. Backend independent, so
  // it sits here rather than in one of the three backend option screens: what
  // goes on a tag is an agreement between the tag and whoever reads it, and
  // none of the backends ever sees it. One row, because two of them were two
  // rebuilds of this list and it jumped back to the top on every tap.
  { char buf_t[40]; copyT(buf_t, sizeof(buf_t), STR_TW_OPT_ASK);
    // The subtitle carries the state, so the sub screen does not have to be
    // opened to see it: off, or what happens and in which format.
    char buf_s[48];
    if (g_tagwrite_mode == TAGWRITE_OFF) {
      copyT(buf_s, sizeof(buf_s), STR_OFF);
    } else {
      char mode[24];
      copyT(mode, sizeof(mode), g_tagwrite_mode == TAGWRITE_ALWAYS ? STR_TW_MODE_ALWAYS
                                                         : STR_TW_MODE_ASK);
      snprintf(buf_s, sizeof(buf_s), "%s - %s", mode, tagFormatLabel(g_tagwrite_fmt));
    }
    buf_s[sizeof(buf_s)-1] = '\0';
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_EDIT, buf_t, buf_s,
                                g_tagwrite_mode != TAGWRITE_OFF);
    lv_obj_add_event_cb(btn, [](lv_event_t *e){
      logSD("BTN: Scale-Sub -> Tag write");
      show_tagwrite_pending = true;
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

// ============================================================
//  WRITING A TAG AFTER A LINK
//
//  One switch and a three way choice on one screen, because
//  they only make sense together: the format answers a question
//  that the switch has to have asked first.
//
//  Backend independent, unlike the option screens next door -
//  what a tag holds is an agreement between the tag and
//  whoever reads it later, and no backend ever sees it.
// ============================================================

// Indexed the way the rows are ordered, not by TagFormat value: OpenSpool
// first because it is what the filament managers read, ACE last because it
// only ever talks to the printer.
static const uint8_t TW_FMT_ORDER[3] = {
  TAG_FMT_OPENSPOOL, TAG_FMT_FILAMAN, TAG_FMT_ACE
};
static const StringID TW_FMT_NAME[3] = {
  STR_TW_FMT_OPENSPOOL, STR_TW_FMT_FILAMAN, STR_TW_FMT_ACE
};

static void addTagFormatRow(lv_obj_t *list, uint8_t idx) {
  const uint8_t value  = TW_FMT_ORDER[idx];
  const bool    active = (g_tagwrite_fmt == value);

  char buf_t[40];
  copyT(buf_t, sizeof(buf_t), TW_FMT_NAME[idx]);

  lv_obj_t *btn = makeListBtn(list, "", buf_t, "", active);

  // Last child is the arrow, which here marks the chosen entry.
  lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
  if (arr_lbl) {
    lv_label_set_text(arr_lbl, active ? LV_SYMBOL_OK : "");
    lv_obj_set_style_text_color(arr_lbl, lv_color_hex(UI_COL_ACCENT), 0);
    lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_16, 0);
  }

  lv_obj_set_user_data(btn, (void *)(intptr_t)value);
  lv_obj_add_event_cb(btn, [](lv_event_t *e) {
    const uint8_t v = (uint8_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
    if (v == g_tagwrite_fmt) return;
    g_tagwrite_fmt = v;
    prefsPutUChar("tagwrite_fmt", g_tagwrite_fmt);
    logSDf("BTN: Tag write -> format %s", tagFormatLabel(g_tagwrite_fmt));
    // Through the flag, never deleting the screen this button sits on.
    show_tagwrite_pending = true;
  }, LV_EVENT_CLICKED, NULL);
}

// The three states of "write after linking", one row each - the same shape as
// the format rows below them, because it is the same kind of choice.
static const StringID TW_MODE_NAME[3] = {
  STR_TW_MODE_OFF, STR_TW_MODE_ASK, STR_TW_MODE_ALWAYS
};

static void addTagModeRow(lv_obj_t *list, uint8_t value) {
  const bool active = (g_tagwrite_mode == value);

  char buf_t[40];
  copyT(buf_t, sizeof(buf_t), TW_MODE_NAME[value]);

  lv_obj_t *btn = makeListBtn(list, "", buf_t, "", active);

  lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
  if (arr_lbl) {
    lv_label_set_text(arr_lbl, active ? LV_SYMBOL_OK : "");
    lv_obj_set_style_text_color(arr_lbl, lv_color_hex(UI_COL_ACCENT), 0);
    lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_16, 0);
  }

  lv_obj_set_user_data(btn, (void *)(intptr_t)value);
  lv_obj_add_event_cb(btn, [](lv_event_t *e) {
    const uint8_t v = (uint8_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
    if (v == g_tagwrite_mode) return;
    g_tagwrite_mode = v;
    prefsPutUChar("tagwr_mode", g_tagwrite_mode);
    logSDf("BTN: Tag write -> mode %u", (unsigned)g_tagwrite_mode);
    show_tagwrite_pending = true;
  }, LV_EVENT_CLICKED, NULL);
}

// The three texts of a switch row: title, subtitle, and the help behind its "?".
struct TagSwitchText {
  int title;
  int sub;
  int info;
};

// A row that turns one setting on and off, its state in the place of the arrow.
static void addTagSwitchRow(lv_obj_t *list, const char *symbol, const TagSwitchText &txt, bool on,
                            lv_event_cb_t on_tap) {
  char buf_t[40]; copyT(buf_t, sizeof(buf_t), txt.title);
  char buf_s[48]; copyT(buf_s, sizeof(buf_s), txt.sub);
  lv_obj_t *help = nullptr;
  lv_obj_t *btn = makeListBtn(list, symbol, buf_t, buf_s, on, &help);
  if (help) lv_obj_add_event_cb(help, infoPopupEventCb, LV_EVENT_CLICKED,
                                INFO_POPUP_ARG(txt.title, txt.info));
  lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
  if (arr_lbl) {
    char on_off[8]; copyT(on_off, sizeof(on_off), on ? STR_ON : STR_OFF);
    lv_label_set_text(arr_lbl, on_off);
    lv_obj_set_style_text_color(arr_lbl, on ? lv_color_hex(UI_COL_ACCENT)
                                            : lv_color_hex(UI_COL_CAPTION), 0);
    lv_obj_set_style_text_font(arr_lbl, &lv_font_montserrat_ext_14, 0);
  }
  lv_obj_add_event_cb(btn, on_tap, LV_EVENT_CLICKED, NULL);
}

void buildTagWriteScreen() {
  logSD("BUILD: TagWriteScreen");
  releaseScreen(&scr_tagwrite);
  scr_tagwrite = buildOverlayScreen();
  buildSubHeader(scr_tagwrite, T(STR_TW_OPT_ASK),
    [](lv_event_t *e){
      logSD("BTN: Back -> Scale");
      // Rebuilt rather than just unhidden: the row that leads here carries the
      // format in its subtitle, and a kept screen would still show the old
      // one. The scroll position is remembered across that rebuild, so the row
      // stays where the finger left it.
      hideAllOverlays();
      scale_sub_rebuild_pending = true;
    });

  // The explanation sits in the header. It used to be a heading row that
  // repeated the title word for word and carried nothing but the "?".
  addHeaderHelp(scr_tagwrite, STR_TW_OPT_ASK, STR_TW_OPT_ASK_INFO);

  lv_obj_t *list = buildOptionList(scr_tagwrite);

  // The choice first: without it the format below decides nothing.
  for (uint8_t i = 0; i <= TAGWRITE_ALWAYS; i++) addTagModeRow(list, i);

  // The second question the scale can ask about a tag, and its own switch: this
  // one is not about a link that just happened but about a tag that has been
  // lying around since something changed, and wanting one is not wanting both.
  addTagSwitchRow(list, LV_SYMBOL_REFRESH, { STR_TW_OPT_MISM, STR_TW_OPT_MISM_SUB, STR_TW_OPT_MISM_INFO },
                  g_tagmismatch_ask, [](lv_event_t *e){
    g_tagmismatch_ask = !g_tagmismatch_ask;
    prefsPutBool("tagmism_ask", g_tagmismatch_ask);
    logSDf("BTN: Tag mismatch -> ask %s", g_tagmismatch_ask ? "on" : "off");
    show_tagwrite_pending = true;
  });

  // The remaining weight onto an OpenPrintTag. Only where a PN7160 can read
  // one at all: on a PN532 the switch would do nothing.
  if (nfcChip() == NFC_CHIP_PN7160) {
    addTagSwitchRow(list, LV_SYMBOL_UPLOAD, { STR_TW_OPT_OPTW, STR_TW_OPT_OPTW_SUB, STR_TW_OPT_OPTW_INFO },
                    g_opt_write_weight, [](lv_event_t *e){
      g_opt_write_weight = !g_opt_write_weight;
      prefsPutBool("opt_wr_weight", g_opt_write_weight);
      logSDf("BTN: OpenPrintTag weight -> %s", g_opt_write_weight ? "on" : "off");
      show_tagwrite_pending = true;
    });
  }

  // The format, with its own help. Shown even while the switch is off: it is
  // also what the tag page in the browser writes when nothing else is chosen,
  // and hiding it would make that setting unreachable from the device.
  { char buf_t[32]; copyT(buf_t, sizeof(buf_t), STR_TW_OPT_FMT);
    lv_obj_t *help = nullptr;
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_SD_CARD, buf_t, "", false, &help);
    if (help) lv_obj_add_event_cb(help, infoPopupEventCb, LV_EVENT_CLICKED,
                                  INFO_POPUP_ARG(STR_TW_OPT_FMT, STR_TW_OPT_FMT_INFO));
    lv_obj_clear_flag(btn, LV_OBJ_FLAG_CLICKABLE);   // a heading, not a choice
    lv_obj_t *arr_lbl = lv_obj_get_child(btn, -1);
    if (arr_lbl) lv_label_set_text(arr_lbl, ""); }

  for (uint8_t i = 0; i < 3; i++) addTagFormatRow(list, i);
}
