// SpoolmanScale main screen - two layouts in one screen:
//   "Detail" = the original v0.9.3 main screen, built unchanged by buildDetailUI()
//   "Slim"   = the two-card layout, a layer drawn on top of it (buildSlimLayer())
// The Detail widgets are always built and always updated by the other modules,
// so switching (Settings > Display > Layout) only shows or hides the Slim layer.

#include "main_screen.h"
#include "navigation.h"
#include "app/app_state.h"
#include "services/backend.h"
#include "services/ble_service.h"

#include <Arduino.h>
#include <lvgl.h>
#include <cstdio>
#include <cstring>

#include "app_config.h"
#include "app/deferred_actions.h"
#include "bambu/bambu_scan.h"
#include "bambu/bambu_tag.h"
#include "hardware/scale.h"
#include "hardware/scale_state.h"
#include "hardware/sd_logger.h"
#include "lang.h"
#include "services/ams_assign.h"
#include "services/auto_weight_state.h"
#include "services/spool_temp_rules.h"
#include "services/tag_write.h"
#include "services/user_options.h"
#include "services/wifi_manager.h"
#include "ui/confirm_popup.h"
#include "ui/weight_button.h"
#include "ui/weight_popup.h"
#include "ui/diag_banner.h"
#include "ui/dried_action.h"
#include "ui/update_badges.h"
#include "ui/ota_github.h"
#include "ui/tare_mark.h"
#include "ui/fair_card_hold.h"
#include "ui/tare_offset.h"
#include "ui/live_zone.h"
#include "ui/header_status.h"
#include "ui/main_screen_helpers.h"
#include "ui/more_info_screen.h"
#include "ui/settings_screen.h"
#include "ui/spool_flow.h"
#include "ui/spool_id_pad.h"
#include "ui/status_scroll.h"
#include "ui/copy_tagless.h"
#include "ui/db_pick_screen.h"
#include "ui/theme.h"
#include "app/id_spool.h"
#include "app/spool_hold.h"
#include "services/prefs_store.h"
#include "services/ota_state.h"
#include "services/spool_color.h"
#include "ui/spoolman_lookup.h"
#include "ui_common.h"

// How far past the 42 px colour swatch a tap still opens the colour tile.
// Upwards the status bar ends it at y=48, see below; what is left is 64 px
// wide, from the panel edge to the ID column, and 57 px high.
#define MAIN_SWATCH_TAP_EXT_PX  14

// ============================================================
//  FILL DISPLAY WITH TAG DATA
// ============================================================
// Slim layer hooks, defined further down.
static void slimRefreshIfVisible();

void updateDisplay() {
  scan_count++;
  updateHeaderStatus();

  // Status bar: green dot + tag found
  lv_label_set_text(lbl_nfc_dot, LV_SYMBOL_BULLET);
  lv_obj_set_style_text_color(lbl_nfc_dot, lv_color_hex(UI_COL_GOOD), 0);
  lv_label_set_text(lbl_status, T(STR_TAG_FOUND));
  lv_obj_set_style_text_color(lbl_status, lv_color_hex(UI_COL_GOOD), 0);

  // Material (Zone 3 Row A)
  lv_label_set_text(lbl_material,
    strlen(g_tag.material) > 0 ? g_tag.material : T(STR_UNKNOWN));

  // SM-ID: shown as "?" until querySpoolman fills it
  lv_label_set_text(lbl_spoolman_id, "?");
  lv_obj_set_style_text_color(lbl_spoolman_id, lv_color_hex(UI_COL_WARN), 0);

  // Filament name: cleared until Spoolman responds
  lv_label_set_text(lbl_filament_name, "");

  // Colour swatch + hex text, alpha included: the tag's own colour until the
  // backend answers, which may still tint a clear spool.
  char tag_hex[SPOOL_COLOR_HEX_MAX];
  spoolColorFormat(g_tag.color, tag_hex, sizeof(tag_hex));
  lv_label_set_text(lbl_color, tag_hex[0] ? tag_hex : "-");
  if (g_tag.color.valid) mainSwatchPaint(g_tag.color, tagSecondColor(g_tag.color));

  // Temp (Zone 3 Row B)
  char temp_str[24];
  if (g_tag.temp_min > 0 && g_tag.temp_max > 0) {
    snprintf(temp_str, sizeof(temp_str), "%d - %d °C", g_tag.temp_min, g_tag.temp_max);
  } else {
    copyT(temp_str, sizeof(temp_str), STR_UNKNOWN);
  }
  mainTempSet(temp_str, false);

  bool is_bambu = (strlen(g_tag.tray_uuid) == 32) || (countBambuDataBlocksRead(g_tag) > 0);

  // Vendor (Zone 3 Row B)
  lv_label_set_text(lbl_vendor,
    strlen(g_tag.vendor) > 0 ? g_tag.vendor : (is_bambu ? BAMBU_VENDOR_NAME : "-"));

  // Hidden labels still written for More Info screen compatibility
  lv_label_set_text(lbl_uid, g_tag.uid_str);
  lv_label_set_text(lbl_tray_uuid,
    strlen(g_tag.tray_uuid) == 32 ? g_tag.tray_uuid : (is_bambu ? T(STR_NOT_READABLE) : "-"));
  lv_label_set_text(lbl_date,
    strlen(g_tag.production_date) > 4 ? g_tag.production_date : T(STR_UNKNOWN));
  lv_label_set_text(lbl_detail, sm_article_nr[0] ? sm_article_nr : "-");

  // (lbl_raw_info is now used for SM diff display, updated in loop)
  slimRefreshIfVisible();
}

// ============================================================
//  FILL DISPLAY FROM THE TAG ITSELF (NTAG, before the backend answers)
// ============================================================
void showTagInfoOnDisplay(const TagInfo *ti) {
  if (!ti) return;

  if (ti->material[0]) lv_label_set_text(lbl_material, ti->material);
  if (ti->brand[0])    lv_label_set_text(lbl_vendor, ti->brand);

  if (ti->has_color) {
    const SpoolColor c = spoolColorFromRgba(ti->r, ti->g, ti->b, SPOOL_ALPHA_OPAQUE);
    char hex[SPOOL_COLOR_HEX_MAX];
    spoolColorFormat(c, hex, sizeof(hex));
    lv_label_set_text(lbl_color, hex);
    mainSwatchPaint(c, nullptr);
  }

  // Both ends or neither: a range printed from a single value would read as a
  // temperature the tag never carried.
  // A tag written with one value carries it as both ends and reads "240 °C".
  if (ti->et_lo > 0 && ti->et_hi > 0) {
    char temp_str[24];
    spoolTempFormat(spoolTempRange(ti->et_lo, ti->et_hi), false, temp_str, sizeof(temp_str));
    mainTempSet(temp_str, false);
  }

  logSDf("Tag: showing %s record from the tag, %s %s",
         ti->fmt, ti->brand[0] ? ti->brand : "?",
         ti->material[0] ? ti->material : "?");
  slimRefreshIfVisible();
}

//  Zone 1: Header      y=0..25   (26px)  Name/Version | WiFi NFC
//  Zone 2: Status      y=26..47  (22px)  dot + status text | #scans
//  Zone 3: Spool Info  y=48..183 (136px) full width: swatch/id/mat/name | vendor/temp | dates/more
//  Zone 4: Weights     y=184..263 (80px) Spoolman(+bar) | Scale(+diff) | TARE btn
//  Zone 5: Buttons     y=264..319 (56px) [Update Weight] [Dried today] [Settings]
//
//  The grid every coordinate below answers to:
//    - 8 px outer margin, left and right, in every zone
//    - one baseline per row, whatever font size the values happen to be
//    - 18 px from a caption's baseline to its value's baseline, everywhere
//    - captions are font 12 in 0x4a6fa0; 0x2a4060 is 1.7:1 on this background
//      and is a shape colour, not a text colour
//    - zone 3 splits the width in half at 8 / 244; zones 4 and 5 have to keep
//      a slot free on the right for TARE and the burger, so they sit on
//      8 / 218 with the divider at 210. That is the one break in the grid.
//    - reserved widths never overlap, even where today's text is short
// ============================================================
static void buildDetailUI() {
  lv_obj_set_style_bg_color(lv_scr_act(), lv_color_hex(UI_COL_GROUND), 0);

  // ── ZONE 1: Header y=0..25 (26px) ───────────────────────
  // Name+Version left | WiFi NFC right - scan counter moved to status bar
  lv_obj_t *hdr = lv_obj_create(lv_scr_act());
  lv_obj_set_size(hdr, 480, 26);
  lv_obj_set_pos(hdr, 0, 0);
  lv_obj_set_style_bg_color(hdr, lv_color_hex(UI_COL_GROUND), 0);
  lv_obj_set_style_border_width(hdr, 0, 0);
  lv_obj_set_style_radius(hdr, 0, 0);
  lv_obj_set_style_pad_all(hdr, 0, 0);
  lv_obj_clear_flag(hdr, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *hdr_lbl = lv_label_create(hdr);
  lv_label_set_text(hdr_lbl, "SpoolmanScale " FW_VERSION);
  lv_obj_set_style_text_color(hdr_lbl, lv_color_hex(UI_COL_INK_FAINT), 0);
  lv_obj_set_style_text_font(hdr_lbl, &lv_font_montserrat_ext_12, 0);
  lv_obj_align(hdr_lbl, LV_ALIGN_LEFT_MID, 8, 0);
  lbl_hdr_title = hdr_lbl;

  // SD card indicator in header - only visible when sd_available.
  // Positions of this and the five chips right of it come from
  // layoutHeaderChips() at the end of this function, not from fixed offsets.
  lbl_hdr_sd = lv_label_create(hdr);
  lv_label_set_text(lbl_hdr_sd, LV_SYMBOL_SD_CARD);
  lv_obj_set_style_text_color(lbl_hdr_sd, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_hdr_sd, &lv_font_montserrat_ext_12, 0);
  if (!sd_available) lv_obj_add_flag(lbl_hdr_sd, LV_OBJ_FLAG_HIDDEN);

  lbl_hdr_wifi = lv_label_create(hdr);
  lv_label_set_text(lbl_hdr_wifi, LV_SYMBOL_WIFI);
  lv_obj_set_style_text_color(lbl_hdr_wifi, lv_color_hex(UI_COL_HDR_OFF), 0);
  lv_obj_set_style_text_font(lbl_hdr_wifi, &lv_font_montserrat_ext_12, 0);

  // No battery here: header_battery.cpp builds it the first time a fuel gauge
  // answers, so a scale without one carries no object for it.

  // Bluetooth, left of WiFi. Hidden while the master switch is off, so a
  // device that never uses BLE never shows it; updateHeaderStatus() follows
  // the switch. Quiet by design: on means allowed, not connected.
  lbl_hdr_bt = lv_label_create(hdr);
  lv_label_set_text(lbl_hdr_bt, LV_SYMBOL_BLUETOOTH);
  lv_obj_set_style_text_color(lbl_hdr_bt, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_hdr_bt, UI_FONT_CAPTION, 0);
  if (!bleEnabled()) lv_obj_add_flag(lbl_hdr_bt, LV_OBJ_FLAG_HIDDEN);

  // A button like the AMS chip, and built the same way: it opens the tag
  // view. The label inside is still the reader's state - green "NFC", red
  // "NFC!" - and updateHeaderStatus() colours the border to match, so the
  // chip says the same thing it always said and can now also be pressed.
  btn_hdr_nfc = lv_btn_create(hdr);
  lv_obj_set_width(btn_hdr_nfc, LV_SIZE_CONTENT);
  lv_obj_set_height(btn_hdr_nfc, HDR_AMS_H);
  lv_obj_set_style_pad_hor(btn_hdr_nfc, HDR_AMS_PAD_X, 0);
  lv_obj_set_style_pad_ver(btn_hdr_nfc, 0, 0);
  lv_obj_set_style_bg_color(btn_hdr_nfc, lv_color_hex(UI_COL_CHIP), 0);
  lv_obj_set_style_bg_color(btn_hdr_nfc, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn_hdr_nfc, 1, 0);
  lv_obj_set_style_border_color(btn_hdr_nfc, lv_color_hex(UI_COL_RULE), 0);
  lv_obj_set_style_radius(btn_hdr_nfc, 4, 0);
  lv_obj_set_style_shadow_width(btn_hdr_nfc, 0, 0);
  // The AMS chip's touch pad, for the same reason and with the same ceiling.
  lv_obj_set_ext_click_area(btn_hdr_nfc, HDR_AMS_TOUCH_PAD);
  lv_obj_add_event_cb(btn_hdr_nfc, [](lv_event_t *e) {
    logSD("UI: Header chip -> tag view");
    show_tag_view_pending = true;
  }, LV_EVENT_CLICKED, NULL);
  lbl_hdr_nfc = lv_label_create(btn_hdr_nfc);
  lv_label_set_text(lbl_hdr_nfc, "NFC");
  lv_obj_set_style_text_color(lbl_hdr_nfc, lv_color_hex(UI_COL_HDR_OFF), 0);
  lv_obj_set_style_text_font(lbl_hdr_nfc, &lv_font_montserrat_ext_12, 0);
  lv_obj_center(lbl_hdr_nfc);

  // Not built at all without a load cell, rather than built and hidden. The
  // packing does skip hidden objects now, so this is no longer load bearing -
  // it simply saves an object that could never say anything.
  if (g_scale_fitted) {
    lbl_hdr_scl = lv_label_create(hdr);
    lv_label_set_text(lbl_hdr_scl, "SCL");
    lv_obj_set_style_text_color(lbl_hdr_scl, lv_color_hex(UI_COL_HDR_OFF), 0);
    lv_obj_set_style_text_font(lbl_hdr_scl, &lv_font_montserrat_ext_12, 0);
  }

  // One of the two chips that are buttons. Bordered and filled where its
  // neighbours are bare text, because it does something when pressed and they
  // do not - among five status labels that difference has to be visible.
  //
  // Sized to its content so the packing can measure it, 18 px tall so it sits
  // inside the 26 px header with room above and below. Built in both modes and
  // shown by updateAmsAffordance() when the backend has a view to open.
  btn_hdr_ams = lv_btn_create(hdr);
  lv_obj_set_width(btn_hdr_ams, LV_SIZE_CONTENT);
  lv_obj_set_height(btn_hdr_ams, HDR_AMS_H);
  lv_obj_set_style_pad_hor(btn_hdr_ams, HDR_AMS_PAD_X, 0);
  lv_obj_set_style_pad_ver(btn_hdr_ams, 0, 0);
  lv_obj_set_style_bg_color(btn_hdr_ams, lv_color_hex(UI_COL_CHIP), 0);
  lv_obj_set_style_bg_color(btn_hdr_ams, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn_hdr_ams, 1, 0);
  lv_obj_set_style_border_color(btn_hdr_ams, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_radius(btn_hdr_ams, 4, 0);
  lv_obj_set_style_shadow_width(btn_hdr_ams, 0, 0);
  lv_obj_add_flag(btn_hdr_ams, LV_OBJ_FLAG_HIDDEN);
  // A chip cannot reach 44x44 inside a 26 px header, so the touch area is
  // grown instead of the chip. 8 px is the ceiling: the diagnosis banner is a
  // clickable strip across y=26..47 and anything more starts competing with it.
  lv_obj_set_ext_click_area(btn_hdr_ams, HDR_AMS_TOUCH_PAD);
  lv_obj_add_event_cb(btn_hdr_ams, [](lv_event_t *e) {
    logSD("UI: Header chip -> AMS view");
    show_ams_view_pending = true;
  }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_hdr_ams = lv_label_create(btn_hdr_ams);
  lv_label_set_text(lbl_hdr_ams, "AMS");
  lv_obj_set_style_text_color(lbl_hdr_ams, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(lbl_hdr_ams, &lv_font_montserrat_ext_12, 0);
  lv_obj_center(lbl_hdr_ams);

  // Fix 10: Spoolman reachability indicator
  lbl_hdr_sm = lv_label_create(hdr);
  lv_label_set_text(lbl_hdr_sm, backendBadge());
  lv_obj_set_style_text_color(lbl_hdr_sm, lv_color_hex(UI_COL_HDR_OFF), 0);
  lv_obj_set_style_text_font(lbl_hdr_sm, &lv_font_montserrat_ext_12, 0);

  // ── ZONE 2: Status bar y=26..47 (22px) ──────────────────
  // dot + status text left | optional address right
  // Fix 9: status bar same color as background - no odd contrast stripe
  lv_obj_t *status_bar = lv_obj_create(lv_scr_act());
  lv_obj_set_size(status_bar, 480, 22);
  lv_obj_set_pos(status_bar, 0, 26);
  lv_obj_set_style_bg_color(status_bar, lv_color_hex(UI_COL_GROUND), 0);
  lv_obj_set_style_border_width(status_bar, 0, 0);
  lv_obj_set_style_radius(status_bar, 0, 0);
  lv_obj_set_style_pad_all(status_bar, 0, 0);
  lv_obj_clear_flag(status_bar, LV_OBJ_FLAG_SCROLLABLE);

  // The diagnosis strip lives inside this bar and is built only when there is
  // something to report. Registering the parent costs nothing and keeps the
  // strip below every overlay screen for free.
  diagBannerInit(status_bar);

  lbl_nfc_dot = lv_label_create(status_bar);
  lv_label_set_text(lbl_nfc_dot, LV_SYMBOL_BULLET);
  lv_obj_set_style_text_color(lbl_nfc_dot, lv_color_hex(UI_COL_WARN), 0);
  lv_obj_set_style_text_font(lbl_nfc_dot, &lv_font_montserrat_ext_14, 0);
  lv_obj_align(lbl_nfc_dot, LV_ALIGN_LEFT_MID, 8, 0);

  lbl_status = lv_label_create(status_bar);
  lv_label_set_text(lbl_status, T(STR_BOOTING));
  lv_obj_set_style_text_color(lbl_status, lv_color_hex(UI_COL_STATUS_BLUE), 0);
  lv_obj_set_style_text_font(lbl_status, &lv_font_montserrat_ext_14, 0);
  lv_obj_align(lbl_status, LV_ALIGN_LEFT_MID, HDR_STATUS_X, 0);
  // Bounded so it can never run into the address on the right; the address
  // narrows it while it is shown (HDR_STATUS_W_BESIDE). One line high: LVGL
  // dots a label only where its text is taller than the label, and with the
  // height left to the text a long message wrapped into the 22 px bar instead
  // (reported in #87). A message still too long scrolls (status_scroll.h).
  lv_obj_set_width(lbl_status, HDR_STATUS_W_FULL);
  lv_obj_set_height(lbl_status, lv_font_get_line_height(&lv_font_montserrat_ext_14));
  statusScrollAttach(lbl_status);
  tagSpoolViewAttach(lbl_status);

  // Optional address at the right end of the bar. Filled by updateHeaderStatus()
  // according to g_ip_bar_mode, hidden while the mode is off.
  lbl_hdr_ip = lv_label_create(status_bar);
  lv_label_set_text(lbl_hdr_ip, "");
  lv_obj_set_style_text_color(lbl_hdr_ip, lv_color_hex(UI_COL_INK_FAINT), 0);
  lv_obj_set_style_text_font(lbl_hdr_ip, &lv_font_montserrat_ext_12, 0);
  // Placed by layoutHeaderChips(), flush with the right end of the row.
  // Bounded and one line high like lbl_status above it. A device name is user
  // supplied, so unlike an IP address its width is not something to leave to
  // chance.
  lv_label_set_long_mode(lbl_hdr_ip, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_hdr_ip, HDR_IP_W);
  lv_obj_set_height(lbl_hdr_ip, lv_font_get_line_height(&lv_font_montserrat_ext_12));
  // A fixed width makes the label a box, and text sits left in a box. Without
  // this the address would drift away from the right edge instead of staying
  // flush with it.
  lv_obj_set_style_text_align(lbl_hdr_ip, LV_TEXT_ALIGN_RIGHT, 0);
  lv_obj_add_flag(lbl_hdr_ip, LV_OBJ_FLAG_HIDDEN);

  // Thin separator line
  lv_obj_t *sep1 = lv_obj_create(lv_scr_act());
  lv_obj_set_size(sep1, 480, 1);
  lv_obj_set_pos(sep1, 0, 48);
  lv_obj_set_style_bg_color(sep1, lv_color_hex(UI_COL_LINE), 0);
  lv_obj_set_style_border_width(sep1, 0, 0);
  lv_obj_set_style_radius(sep1, 0, 0);
  lv_obj_set_style_pad_all(sep1, 0, 0);

  // ── ZONE 3: Spool Info y=49..184 (136px) full width ─────
  // Row A: [swatch] [#ID] [Material] [FilamentName]
  // Row B: Vendor / Temp + More info btn top-right
  // separator
  // Row C: Last used / Last dried

  // Swatch (42x42) - centred on the text line beside it, which runs 53..88.
  // It used to sit at y=54 and hang 10 px below that line, leaving 2 px to
  // the vendor caption underneath.
  lbl_color_swatch = lv_obj_create(lv_scr_act());
  lv_obj_set_size(lbl_color_swatch, 42, 42);
  lv_obj_set_pos(lbl_color_swatch, 8, 50);
  lv_obj_set_style_bg_color(lbl_color_swatch, lv_color_hex(UI_COL_SWATCH_NONE), 0);
  lv_obj_set_style_radius(lbl_color_swatch, 6, 0);
  lv_obj_set_style_border_color(lbl_color_swatch, lv_color_hex(UI_COL_RULE), 0);
  lv_obj_set_style_border_width(lbl_color_swatch, 1, 0);
  lv_obj_set_style_pad_all(lbl_color_swatch, 0, 0);
  lv_obj_clear_flag(lbl_color_swatch, LV_OBJ_FLAG_SCROLLABLE);
  colorTileAttach(lbl_color_swatch, mainSwatchTileSpec, MAIN_SWATCH_TAP_EXT_PX);
  // Behind everything else on the screen, so the header and the status bar,
  // whose line switches between tag and spool, keep their taps where the
  // wider touch area reaches into them. Nothing is drawn over the swatch.
  lv_obj_move_to_index(lbl_color_swatch, 0);

  // Cap: ID (x=58, y=53)
  lv_obj_t *lbl_id_cap = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_id_cap, "ID");
  lv_obj_set_style_text_color(lbl_id_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_id_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_id_cap, 58, 53);

  // SM-ID value (x=58, y=69) - 54 px, all there is up to "Material" at 112.
  // Five digits take up to 53.4 px, "00000"; 46 px held 16388 but cut 16400.
  lbl_spoolman_id = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_spoolman_id, "?");
  lv_obj_set_style_text_color(lbl_spoolman_id, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(lbl_spoolman_id, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_pos(lbl_spoolman_id, 58, 69);
  lv_label_set_long_mode(lbl_spoolman_id, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_spoolman_id, 54);

  // Cap: Material (x=112, y=53)
  lv_obj_t *lbl_mat_cap = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_mat_cap, T(STR_LBL_MATERIAL));
  lv_obj_set_style_text_color(lbl_mat_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_mat_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_mat_cap, 112, 53);

  // Material value (x=112, y=65) - 124 px, ending at 236 where column A ends.
  // At width 160 it reached 252 and overlapped the filament column at 232.
  lbl_material = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_material, "-");
  lv_obj_set_style_text_color(lbl_material, lv_color_hex(UI_COL_INK_BRIGHT), 0);
  lv_obj_set_style_text_font(lbl_material, &lv_font_montserrat_ext_18, 0);
  lv_obj_set_pos(lbl_material, 112, 65);
  lv_label_set_long_mode(lbl_material, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_material, 124);

  // Cap: Filament (x=244, y=53) - column B
  lv_obj_t *lbl_fil_cap = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_fil_cap, "Filament");
  lv_obj_set_style_text_color(lbl_fil_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_fil_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_fil_cap, 244, 53);

  // Filament Name value (x=244, y=69) - column B, full width to 472
  lbl_filament_name = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_filament_name, "-");
  lv_obj_set_style_text_color(lbl_filament_name, lv_color_hex(UI_COL_INK_BRIGHT), 0);  // Fix 8: same as material
  lv_obj_set_style_text_font(lbl_filament_name, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_pos(lbl_filament_name, 244, 69);
  lv_label_set_long_mode(lbl_filament_name, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_filament_name, 228);

  // Hex color: hidden dummy (only shown in More Info screen)
  lbl_color = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_color, "");
  lv_obj_add_flag(lbl_color, LV_OBJ_FLAG_HIDDEN);

  // Row B: Vendor (x=8, y=100) | Temp (x=244, y=100) | More info btn top right
  lv_obj_t *lbl_vendor_cap = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_vendor_cap, T(STR_LBL_VENDOR));
  lv_obj_set_style_text_color(lbl_vendor_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_vendor_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_vendor_cap, 8, 100);

  lbl_vendor = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_vendor, "-");
  lv_obj_set_style_text_color(lbl_vendor, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(lbl_vendor, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_pos(lbl_vendor, 8, 116);
  lv_label_set_long_mode(lbl_vendor, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_vendor, 228);

  lv_obj_t *lbl_temp_cap = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_temp_cap, T(STR_LBL_TEMP));
  lv_obj_set_style_text_color(lbl_temp_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_temp_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_temp_cap, 244, 100);

  lbl_temp = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_temp, "-");
  lv_obj_set_style_text_color(lbl_temp, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(lbl_temp, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_pos(lbl_temp, 244, 116);
  // Bounded so it stops before the More info button at x=388
  lv_label_set_long_mode(lbl_temp, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_temp, 132);

  // "More info" button - Fix 4: more prominent, teal border
  lv_obj_t *btn_more = lv_btn_create(lv_scr_act());
  lv_obj_set_size(btn_more, 84, 34);
  lv_obj_set_pos(btn_more, 388, 100);
  lv_obj_set_style_bg_color(btn_more, lv_color_hex(UI_COL_EMPTY), 0);
  lv_obj_set_style_bg_color(btn_more, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn_more, 1, 0);
  lv_obj_set_style_border_color(btn_more, lv_color_hex(UI_COL_ACCENT), 0);  // teal border
  lv_obj_set_style_radius(btn_more, 6, 0);
  lv_obj_set_style_shadow_width(btn_more, 0, 0);
  lv_obj_add_event_cb(btn_more, [](lv_event_t *e){
    if (fairCardHoldTookClick()) return;   // Formnext 2026 only
    logSD("BTN: Main -> MoreInfo");
    showMoreInfoScreen();
  }, LV_EVENT_CLICKED, NULL);
  fairCardHoldAttach(btn_more);   // Formnext 2026 only, removed with 0.8.5
  lv_obj_t *lbl_more = lv_label_create(btn_more);
  char more_buf[24]; copyT(more_buf, sizeof(more_buf), STR_BTN_MORE_INFO);
  lv_label_set_text(lbl_more, more_buf);
  lv_obj_set_style_text_color(lbl_more, lv_color_hex(UI_COL_ACCENT), 0);  // teal text
  lv_obj_set_style_text_font(lbl_more, &lv_font_montserrat_ext_12, 0);
  lv_obj_center(lbl_more);

  // Inner separator - 6 px below Row B, 6 px above Row C
  lv_obj_t *sep_inner = lv_obj_create(lv_scr_act());
  lv_obj_set_size(sep_inner, 464, 1);
  lv_obj_set_pos(sep_inner, 8, 140);
  lv_obj_set_style_bg_color(sep_inner, lv_color_hex(UI_COL_DIVIDER), 0);
  lv_obj_set_style_border_width(sep_inner, 0, 0);
  lv_obj_set_style_radius(sep_inner, 0, 0);
  lv_obj_set_style_pad_all(sep_inner, 0, 0);

  // Row C: Last used / Last dried - caps y=146, values y=162
  lbl_lu_cap = lv_label_create(lv_scr_act());
  // Cap text depends on last_used_mode
  char lu_cap_buf[32];
  // The weighed variant reuses the option label, which carries no colon
  if (last_used_mode == 1)
    copyT(lu_cap_buf, sizeof(lu_cap_buf), STR_LASTUSED_OPT_WEIGHED);
  else
    copyT(lu_cap_buf, sizeof(lu_cap_buf), STR_LBL_LAST_USED);
  lv_label_set_text(lbl_lu_cap, lu_cap_buf);
  lv_obj_set_style_text_color(lbl_lu_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_lu_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_lu_cap, 8, 146);

  lbl_last_used = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_last_used, "-");
  lv_obj_set_style_text_color(lbl_last_used, lv_color_hex(UI_COL_VALUE_BLUE), 0);
  lv_obj_set_style_text_font(lbl_last_used, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_pos(lbl_last_used, 8, 162);
  lv_label_set_long_mode(lbl_last_used, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_last_used, 228);

  lv_obj_t *lbl_ld_cap = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_ld_cap, T(STR_LBL_LAST_DRIED));
  lv_obj_set_style_text_color(lbl_ld_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_ld_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_ld_cap, 244, 146);

  lbl_spoolman_dried_val = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_spoolman_dried_val, "-");
  lv_obj_set_style_text_color(lbl_spoolman_dried_val, lv_color_hex(UI_COL_STATUS_BLUE), 0);
  lv_obj_set_style_text_font(lbl_spoolman_dried_val, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_pos(lbl_spoolman_dried_val, 244, 162);
  // 204 px, so it stops before the warning symbol at x=456
  lv_label_set_long_mode(lbl_spoolman_dried_val, LV_LABEL_LONG_DOT);
  lv_obj_set_width(lbl_spoolman_dried_val, 204);
  // lbl_spoolman_dried is NOT aimed here. It belongs to the live total in
  // zone 4 and was overwritten there a hundred lines further down, so the
  // assignment that used to stand here never survived anyway. Without a scale
  // zone 4 is not built, and it would have survived - pointing four callers
  // that mean "clear the total" at the last-dried value instead.
  // Ampel-Symbol (WARNING) rechts vom Datum, standardmaessig versteckt
  lbl_dried_sym = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_dried_sym, LV_SYMBOL_WARNING);
  lv_obj_set_style_text_color(lbl_dried_sym, lv_color_hex(UI_COL_WARN), 0);
  lv_obj_set_style_text_font(lbl_dried_sym, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_pos(lbl_dried_sym, 456, 162);
  lv_obj_add_flag(lbl_dried_sym, LV_OBJ_FLAG_HIDDEN);

  // Unused labels still needed by updateDisplay / querySpoolman
  // lbl_uid, lbl_tray_uuid, lbl_detail, lbl_date - hidden dummy labels
  lbl_uid = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_uid, "");
  lv_obj_add_flag(lbl_uid, LV_OBJ_FLAG_HIDDEN);

  lbl_tray_uuid = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_tray_uuid, "");
  lv_obj_add_flag(lbl_tray_uuid, LV_OBJ_FLAG_HIDDEN);

  lbl_detail = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_detail, "");
  lv_obj_add_flag(lbl_detail, LV_OBJ_FLAG_HIDDEN);

  lbl_date = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_date, "");
  lv_obj_add_flag(lbl_date, LV_OBJ_FLAG_HIDDEN);

  // Separator zone 3/4
  lv_obj_t *sep2 = lv_obj_create(lv_scr_act());
  lv_obj_set_size(sep2, 480, 1);
  lv_obj_set_pos(sep2, 0, 184);
  lv_obj_set_style_bg_color(sep2, lv_color_hex(UI_COL_LINE), 0);
  lv_obj_set_style_border_width(sep2, 0, 0);
  lv_obj_set_style_radius(sep2, 0, 0);
  lv_obj_set_style_pad_all(sep2, 0, 0);

  // ── ZONE 4: Weights y=185..263 (79px) ───────────────────
  // Column 1 (x=8..202):   backend remaining (big) + % + bar
  // divider x=210
  // Column 2 (x=218..400): scale netto (big) + diff | total | w/o bag
  // divider x=408
  // TARE     (x=416..472), vertically centred in the zone
  // Caption baseline 202, big-value baseline 220, then 238 and 256.

  // Backend section - caption. Kept in a global so the text can follow a
  // backend switch without rebuilding the main screen. The product names are
  // not translated, and STR_LBL_SPOOLMAN is identical in both languages.
  lbl_sm_cap = lv_label_create(lv_scr_act());
  { char cap_buf[16]; backendCaption(cap_buf, sizeof(cap_buf));
    lv_label_set_text(lbl_sm_cap, cap_buf); }
  lv_obj_set_style_text_color(lbl_sm_cap, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_sm_cap, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_pos(lbl_sm_cap, 8, 189);

  // Spoolman filament remaining - BIG
  lbl_spoolman_weight = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_spoolman_weight, wifi_ok ? "..." : T(STR_NO_WIFI));
  lv_obj_set_style_text_color(lbl_spoolman_weight, lv_color_hex(UI_COL_GOOD), 0);
  lv_obj_set_style_text_font(lbl_spoolman_weight, &lv_font_montserrat_ext_18, 0);
  lv_obj_set_pos(lbl_spoolman_weight, 8, 201);

  // Percent - Fix 3: right of weight, same row
  lbl_spoolman_pct = lv_label_create(lv_scr_act());
  lv_label_set_text(lbl_spoolman_pct, "");
  lv_obj_set_style_text_color(lbl_spoolman_pct, lv_color_hex(UI_COL_GOOD), 0);
  lv_obj_set_style_text_font(lbl_spoolman_pct, &lv_font_montserrat_ext_14, 0);
  lv_obj_set_pos(lbl_spoolman_pct, 88, 207);  // shares baseline 220 with the weight

  // Progress bar - bottom edge on the last baseline of column 2
  lv_obj_t *bar_bg = lv_obj_create(lv_scr_act());
  lv_obj_set_size(bar_bg, MAIN_BAR_W, 8);
  lv_obj_set_pos(bar_bg, 8, 248);
  lv_obj_set_style_bg_color(bar_bg, lv_color_hex(UI_COL_SURFACE), 0);
  lv_obj_set_style_border_width(bar_bg, 0, 0);
  lv_obj_set_style_radius(bar_bg, 4, 0);
  lv_obj_set_style_pad_all(bar_bg, 0, 0);
  lv_obj_clear_flag(bar_bg, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *bar_fill = lv_obj_create(bar_bg);
  lv_obj_set_size(bar_fill, 0, 8);
  lv_obj_set_pos(bar_fill, 0, 0);
  lv_obj_set_style_bg_color(bar_fill, lv_color_hex(UI_COL_GOOD), 0);
  lv_obj_set_style_border_width(bar_fill, 0, 0);
  lv_obj_set_style_radius(bar_fill, 4, 0);
  lv_obj_set_style_pad_all(bar_fill, 0, 0);
  lv_obj_clear_flag(bar_fill, LV_OBJ_FLAG_SCROLLABLE);
  lbl_scale_diff = (lv_obj_t*)bar_fill;

  // Vertical divider, column 1 / column 2
  lv_obj_t *vdiv1 = lv_obj_create(lv_scr_act());
  lv_obj_set_size(vdiv1, 1, 70);
  lv_obj_set_pos(vdiv1, 210, 189);
  lv_obj_set_style_bg_color(vdiv1, lv_color_hex(UI_COL_DIVIDER), 0);
  lv_obj_set_style_border_width(vdiv1, 0, 0);
  lv_obj_set_style_radius(vdiv1, 0, 0);
  lv_obj_set_style_pad_all(vdiv1, 0, 0);

  // Everything from here to the button bar belongs to the load cell: the live
  // netto, the two diffs, the total, the bag line, the second divider and the
  // TARE key. Built only when there is a scale to feed them.
  //
  // Built, not hidden. buildUI() runs once, so a device with a scale carries
  // no extra objects for this and a device without one carries a dozen fewer -
  // which is the whole reason the switch asks for a restart instead of
  // rearranging this zone while the user is looking at it.
  if (g_scale_fitted) {
    buildLiveZone();

    // Vertical divider, column 2 / TARE. This was a 0 x 0 object for a while,
    // which drew nothing and left the zone looking open to the right.
    lv_obj_t *vdiv2 = lv_obj_create(lv_scr_act());
    lv_obj_set_size(vdiv2, 1, 70);
    lv_obj_set_pos(vdiv2, 408, 189);
    lv_obj_set_style_bg_color(vdiv2, lv_color_hex(UI_COL_DIVIDER), 0);
    lv_obj_set_style_border_width(vdiv2, 0, 0);
    lv_obj_set_style_radius(vdiv2, 0, 0);
    lv_obj_set_style_pad_all(vdiv2, 0, 0);

    // TARE button - right edge on the 8 px margin, centred in the zone (4 px
    // above and below). 71 px, because the zone is 79 rows and 79 is odd.
    lv_obj_t *btn_tare = lv_btn_create(lv_scr_act());
    lv_obj_set_size(btn_tare, 56, 71);
    lv_obj_set_pos(btn_tare, 416, 189);
    lv_obj_set_style_bg_color(btn_tare, lv_color_hex(UI_COL_AMBER_BG), 0);
    lv_obj_set_style_bg_color(btn_tare, lv_color_hex(UI_COL_AMBER_BG_PRESSED), LV_STATE_PRESSED);
    lv_obj_set_style_border_width(btn_tare, 1, 0);
    lv_obj_set_style_border_color(btn_tare, lv_color_hex(UI_COL_AMBER_LINE), 0);
    lv_obj_set_style_radius(btn_tare, 8, 0);
    lv_obj_set_style_shadow_width(btn_tare, 0, 0);
    lv_obj_add_event_cb(btn_tare, [](lv_event_t *e) {
      if (tareOffsetTookClick()) return;   // the hold opened the empty spool lists
      // With an empty spool set, a tap only removes it and keeps the zero:
      // zeroing here took the empty spool still on the pad as the new zero,
      // and with the spool lifted the pad read minus a spool (05.12.2026).
      if (tareOffsetClearByTap()) return;
      logSD("UI: Button -> TARE (main)");
      // Presence as well as scale_ready: an ADC that left the bus reads back as
      // all ones, and tare would store -1 as the zero point.
      if (scale_ready && scaleHardwarePresent()) {
        int32_t raw = scaleHardwareReadRaw();
        saveTareOffset(raw, "TARE button");
        scale_weight_g = 0.0f;
        resetScaleFilter();
        lv_label_set_text(lbl_scale_weight, "0 g");
        Serial.println("TARE (main)");
        logSDf("TARE applied (raw=%d)", raw);
      } else {
        logSD("TARE: scale not ready");
      }
    }, LV_EVENT_CLICKED, NULL);
    // Icon top, text bottom - both centered
    lv_obj_t *lbl_tare_icon = lv_label_create(btn_tare);
    lv_label_set_text(lbl_tare_icon, LV_SYMBOL_REFRESH);
    lv_obj_set_style_text_color(lbl_tare_icon, lv_color_hex(UI_COL_WARN), 0);
    lv_obj_set_style_text_font(lbl_tare_icon, &lv_font_montserrat_ext_18, 0);
    lv_obj_align(lbl_tare_icon, LV_ALIGN_CENTER, 0, -10);
    lv_obj_t *lbl_tare_txt = lv_label_create(btn_tare);
    lv_label_set_text(lbl_tare_txt, "TARE");
    lv_obj_set_style_text_color(lbl_tare_txt, lv_color_hex(UI_COL_WARN), 0);
    lv_obj_set_style_text_font(lbl_tare_txt, &lv_font_montserrat_ext_12, 0);
    lv_obj_align(lbl_tare_txt, LV_ALIGN_CENTER, 0, 12);
    tareMarkCreate(btn_tare);   // the "A" while auto-tare is on
    tareOffsetAttach(btn_tare);   // hold: an empty spool taken off by hand
  } else {
    // The right half of the zone. Left half untouched: remaining, percent and
    // the bar come out of the database and are just as true without a load
    // cell.
    //
    // The note is an aside now, not the message - font 12 on #4a6fa0, the
    // caption scale of the grid. Not #2a4060: that is a shape colour for rules
    // and inactive bars, and at 1.7:1 on this background it is not text.
    lbl_no_scale = lv_label_create(lv_scr_act());
    char ns_buf[48];
    copyT(ns_buf, sizeof(ns_buf), STR_NO_SCALE);
    lv_label_set_text(lbl_no_scale, ns_buf);
    lv_obj_set_style_text_color(lbl_no_scale, lv_color_hex(UI_COL_CAPTION), 0);
    lv_obj_set_style_text_font(lbl_no_scale, &lv_font_montserrat_ext_12, 0);
    lv_obj_set_style_text_align(lbl_no_scale, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(lbl_no_scale, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lbl_no_scale, MAIN_NOSCALE_W);

    // The way into the AMS view, in the space the live weights used to have.
    // Built here and shown or hidden by updateAmsAffordance(): it belongs to
    // FilaMan and BamBuddy only, and the backend can be switched while this
    // screen exists. Same colours as the location button in zone 5, so a
    // display-only device speaks one language.
    //
    // Only offered where there is room for it. A device with a load cell
    // reaches the same view through Settings > Scale.
    btn_ams_main = lv_btn_create(lv_scr_act());
    lv_obj_set_size(btn_ams_main, MAIN_NOSCALE_W, MAIN_AMS_BTN_H);
    lv_obj_set_pos(btn_ams_main, MAIN_NOSCALE_X, MAIN_AMS_BTN_Y);
    lv_obj_set_style_bg_color(btn_ams_main, lv_color_hex(UI_COL_CHIP), 0);
    lv_obj_set_style_bg_color(btn_ams_main, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
    lv_obj_set_style_border_width(btn_ams_main, 1, 0);
    lv_obj_set_style_border_color(btn_ams_main, lv_color_hex(UI_COL_LINE), 0);
    lv_obj_set_style_radius(btn_ams_main, 8, 0);
    lv_obj_set_style_shadow_width(btn_ams_main, 0, 0);
    lv_obj_add_flag(btn_ams_main, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_event_cb(btn_ams_main, [](lv_event_t *e) {
      // A tap on a running countdown ends it. FilaMan closes the window by
      // itself once the spool is loaded, so after that only this countdown
      // stood between the user and the next spool. The view stays one tap
      // away on the header chip. A tap right after the window opened belongs
      // to the tap that opened it and is ignored.
      if (amsWindowOpen()) {
        if (amsWindowJustOpened()) {
          logSD("UI: Button -> AMS tap ignored, window just opened (main)");
          return;
        }
        logSD("UI: Button -> AMS countdown stopped (main)");
        amsWindowEnd("tap");
        return;
      }
      // The same test the caption was written from, so a tap does what the
      // button says.
      if (amsMainCanAssign()) {
        logSDf("UI: Button -> AMS assign (main), id=%d", sm_id);
        ams_main_assign_pending = true;
        return;
      }
      logSD("UI: Button -> AMS view (main)");
      // No WiFi check here on purpose: the view reports a missing connection
      // itself, which is better than a button that does nothing.
      show_ams_view_pending = true;
    }, LV_EVENT_CLICKED, NULL);
    // Behind the caption and not clickable, so a tap anywhere still lands on
    // the button. Zero wide until a window opens. No padding on the button,
    // so the fill starts at its edge; the caption is centred either way.
    lv_obj_set_style_pad_all(btn_ams_main, 0, 0);
    bar_ams_main_fill = lv_obj_create(btn_ams_main);
    lv_obj_remove_style_all(bar_ams_main_fill);
    lv_obj_set_size(bar_ams_main_fill, 0, MAIN_AMS_FILL_H);
    lv_obj_set_pos(bar_ams_main_fill, 0, 0);
    lv_obj_set_style_bg_color(bar_ams_main_fill, lv_color_hex(UI_COL_AMBER_BG), 0);
    lv_obj_set_style_bg_opa(bar_ams_main_fill, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(bar_ams_main_fill, UI_RADIUS_BTN, 0);
    lv_obj_clear_flag(bar_ams_main_fill, LV_OBJ_FLAG_CLICKABLE);
    lbl_ams_main = lv_label_create(btn_ams_main);
    lv_label_set_text(lbl_ams_main, T(STR_AMSV_BTN));
    lv_obj_set_style_text_color(lbl_ams_main, lv_color_hex(UI_COL_ACCENT), 0);
    lv_obj_set_style_text_font(lbl_ams_main, &lv_font_montserrat_ext_16, 0);
    lv_obj_set_style_text_align(lbl_ams_main, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(lbl_ams_main, LV_ALIGN_CENTER, 0, 0);

    // Places the note, and decides whether the button is there at all.
    updateAmsAffordance();
  }

  // Separator zone 4/5
  lv_obj_t *sep3 = lv_obj_create(lv_scr_act());
  lv_obj_set_size(sep3, 480, 1);
  lv_obj_set_pos(sep3, 0, 264);
  lv_obj_set_style_bg_color(sep3, lv_color_hex(UI_COL_LINE), 0);
  lv_obj_set_style_border_width(sep3, 0, 0);
  lv_obj_set_style_radius(sep3, 0, 0);
  lv_obj_set_style_pad_all(sep3, 0, 0);

  // ── ZONE 5: Button bar y=265..319 (55px) ────────────────
  // 8 | 202 | 8 | 202 | 8 | 44 | 8 across, 8 px above and below the buttons.
  // The pair keeps equal widths, as the design guide requires.
  // When no link: Update/Dried are replaced by Link/Copy in the same slots.
  lv_obj_t *btn_bar = lv_obj_create(lv_scr_act());
  lv_obj_set_size(btn_bar, 480, 55);
  lv_obj_set_pos(btn_bar, 0, 265);
  lv_obj_set_style_bg_color(btn_bar, lv_color_hex(UI_COL_GROUND), 0);
  lv_obj_set_style_border_width(btn_bar, 0, 0);
  lv_obj_set_style_radius(btn_bar, 0, 0);
  lv_obj_set_style_pad_all(btn_bar, 0, 0);
  lv_obj_clear_flag(btn_bar, LV_OBJ_FLAG_SCROLLABLE);

  // Slot 1 of the pair. With a scale it updates the weight; without one there
  // is no weight to send, and the slot goes to the location instead - which is
  // what a display-and-reader device is for: see the spool, put it on a shelf.
  if (g_scale_fitted) {
    // "Update Weight" button (x=6, w=204)
    btn_weight_main = lv_btn_create(btn_bar);
    lv_obj_set_size(btn_weight_main, 202, 39);
    lv_obj_set_pos(btn_weight_main, 8, 8);
    lv_obj_set_style_bg_color(btn_weight_main, lv_color_hex(UI_COL_WEIGHT_BG), 0);
    lv_obj_set_style_bg_color(btn_weight_main, lv_color_hex(UI_COL_WEIGHT_BG_PRESSED), LV_STATE_PRESSED);
    lv_obj_set_style_border_width(btn_weight_main, 1, 0);
    lv_obj_set_style_border_color(btn_weight_main, lv_color_hex(UI_COL_WEIGHT_BG_PRESSED), 0);
    lv_obj_set_style_radius(btn_weight_main, 8, 0);
    lv_obj_set_style_shadow_width(btn_weight_main, 0, 0);
    lv_obj_add_event_cb(btn_weight_main, [](lv_event_t *e) {
      logSD("UI: Button -> Update Weight");
      showWeightPopup();
    }, LV_EVENT_CLICKED, NULL);
    lv_obj_t *lbl_wm = lv_label_create(btn_weight_main);
    lbl_weight_main_lbl = lbl_wm;
    lv_obj_set_style_text_font(lbl_wm, &lv_font_montserrat_ext_16, 0);
    lv_obj_set_style_text_align(lbl_wm, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(lbl_wm, LV_ALIGN_CENTER, 0, 0);
    // Caption, colours and the countdown fill: see weight_button.h.
    weightButtonAttach(btn_weight_main, lbl_wm);
  } else {
    // Same geometry as the button it stands in for. The colours are the ones
    // the location button in More Info already wears, so the two read as one
    // function rather than as two things that happen to open the same list.
    btn_location = lv_btn_create(btn_bar);
    lv_obj_set_size(btn_location, 202, 39);
    lv_obj_set_pos(btn_location, 8, 8);
    lv_obj_set_style_bg_color(btn_location, lv_color_hex(UI_COL_CHIP), 0);
    lv_obj_set_style_bg_color(btn_location, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
    lv_obj_set_style_border_width(btn_location, 1, 0);
    lv_obj_set_style_border_color(btn_location, lv_color_hex(UI_COL_LINE), 0);
    lv_obj_set_style_radius(btn_location, 8, 0);
    lv_obj_set_style_shadow_width(btn_location, 0, 0);
    lv_obj_add_event_cb(btn_location, [](lv_event_t *e) {
      logSD("UI: Button -> Location (main)");
      // The list is fetched over HTTP, so this only ever asks. true says the
      // picker was opened from here, which is what sends its exits back to the
      // main screen instead of to More Info.
      if (!wifiManagerIsConnected()) return;
      tapLocationButton(true);
    }, LV_EVENT_CLICKED, NULL);
    lv_obj_t *lbl_loc = lv_label_create(btn_location);
    char locbuf[32];
    copyT(locbuf, sizeof(locbuf), STR_BTN_LOCATION);
    lv_label_set_text(lbl_loc, locbuf);
    lv_obj_set_style_text_color(lbl_loc, lv_color_hex(UI_COL_ACCENT), 0);
    lv_obj_set_style_text_font(lbl_loc, &lv_font_montserrat_ext_16, 0);
    lv_obj_set_style_text_align(lbl_loc, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(lbl_loc, LV_ALIGN_CENTER, 0, 0);
  }

  // "Dried today" button (x=216, w=204)
  btn_dried = lv_btn_create(btn_bar);
  lv_obj_set_size(btn_dried, 202, 39);
  lv_obj_set_pos(btn_dried, 218, 8);
  lv_obj_set_style_bg_color(btn_dried, lv_color_hex(UI_COL_CHIP), 0);
  lv_obj_set_style_bg_color(btn_dried, lv_color_hex(UI_COL_POPUP_BORDER), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn_dried, 1, 0);
  lv_obj_set_style_border_color(btn_dried, lv_color_hex(UI_COL_POPUP_BORDER), 0);
  lv_obj_set_style_radius(btn_dried, 8, 0);
  lv_obj_set_style_shadow_width(btn_dried, 0, 0);
  lv_obj_add_event_cb(btn_dried, [](lv_event_t *e) {
    logSD("UI: Button -> Dried (popup)");
    if (!sm_found || sm_id == 0) { btn_dried_cb(nullptr); return; }
    showConfirmPopup(T(STR_POPUP_DRIED_Q), 1);
  }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_dr = lv_label_create(btn_dried);
  lv_label_set_text(lbl_dr, T(STR_BTN_DRIED));
  lv_obj_set_style_text_color(lbl_dr, lv_color_hex(UI_COL_STATUS_BLUE), 0);
  lv_obj_set_style_text_font(lbl_dr, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_style_text_align(lbl_dr, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(lbl_dr, LV_ALIGN_CENTER, 0, 0);

  // "Link spool" button - same slot, initially hidden
  // Link button - 204px, olive-green, matches Update Weight style
  // ID= >100 spools recommended | List= <100 spools recommended
  btn_link = lv_btn_create(btn_bar);
  lv_obj_set_size(btn_link, 202, 39);
  lv_obj_set_pos(btn_link, 8, 8);
  lv_obj_set_style_bg_color(btn_link, lv_color_hex(UI_COL_LINK_BG), 0);
  lv_obj_set_style_bg_color(btn_link, lv_color_hex(UI_COL_LINK_BG_PRESSED), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn_link, 1, 0);
  lv_obj_set_style_border_color(btn_link, lv_color_hex(UI_COL_LINK_LINE), 0);
  lv_obj_set_style_radius(btn_link, 8, 0);
  lv_obj_set_style_shadow_width(btn_link, 0, 0);
  lv_obj_add_flag(btn_link, LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_event_cb(btn_link, [](lv_event_t *e) {
    logSD("UI: Button -> Link Spool");
    link_popup_dismissed = false;
    showLinkEntryPopup(strlen(g_tag.tray_uuid) == 32);
  }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_lk = lv_label_create(btn_link);
  char lbl_lk_buf[32]; copyT(lbl_lk_buf, sizeof(lbl_lk_buf), STR_BTN_LINK);
  lv_label_set_text(lbl_lk, lbl_lk_buf);
  lv_obj_set_style_text_color(lbl_lk, lv_color_hex(UI_COL_LINK_TEXT), 0);
  lv_obj_set_style_text_font(lbl_lk, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_style_text_align(lbl_lk, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(lbl_lk, LV_ALIGN_CENTER, 0, 0);

  // Copy spool button - 204px, teal, matches Dried Today style
  // ID= >100 spools recommended | List= <100 spools recommended
  btn_copy = lv_btn_create(btn_bar);
  lv_obj_set_size(btn_copy, 202, 39);
  lv_obj_set_pos(btn_copy, 218, 8);
  lv_obj_set_style_bg_color(btn_copy, lv_color_hex(UI_COL_COPY_BG), 0);
  lv_obj_set_style_bg_color(btn_copy, lv_color_hex(UI_COL_COPY_BG_PRESSED), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn_copy, 1, 0);
  lv_obj_set_style_border_color(btn_copy, lv_color_hex(UI_COL_COPY_LINE), 0);
  lv_obj_set_style_radius(btn_copy, 8, 0);
  lv_obj_set_style_shadow_width(btn_copy, 0, 0);
  lv_obj_add_flag(btn_copy, LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_event_cb(btn_copy, [](lv_event_t *e) {
    logSD("UI: Button -> Copy Spool");
    copyTaglessEnd("a tag's flow");
    showCopyEntryPopup();
  }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_cp = lv_label_create(btn_copy);
  char lbl_cp_buf[32]; copyT(lbl_cp_buf, sizeof(lbl_cp_buf), STR_BTN_COPY_SPOOL);
  lv_label_set_text(lbl_cp, lbl_cp_buf);
  lv_obj_set_style_text_color(lbl_cp, lv_color_hex(UI_COL_COPY_TEXT), 0);
  lv_obj_set_style_text_font(lbl_cp, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_style_text_align(lbl_cp, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(lbl_cp, LV_ALIGN_CENTER, 0, 0);

  btn_by_id = buildSpoolByIdButton(btn_bar);

  // Settings/Burger button (x=428, w=44)
  lv_obj_t *btn_menu = lv_btn_create(btn_bar);
  lv_obj_set_size(btn_menu, 44, 39);
  lv_obj_set_pos(btn_menu, 428, 8);
  lv_obj_set_style_bg_color(btn_menu, lv_color_hex(UI_COL_SURFACE), 0);
  lv_obj_set_style_bg_color(btn_menu, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn_menu, 1, 0);
  lv_obj_set_style_border_color(btn_menu, lv_color_hex(UI_COL_LINE_SOFT), 0);
  lv_obj_set_style_radius(btn_menu, 8, 0);
  lv_obj_set_style_shadow_width(btn_menu, 0, 0);
  lv_obj_add_event_cb(btn_menu, [](lv_event_t *e){ logSD("UI: Button -> Burger Menu"); showSettingsScreen(); }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_menu = lv_label_create(btn_menu);
  lv_label_set_text(lbl_menu, LV_SYMBOL_LIST);
  lv_obj_set_style_text_color(lbl_menu, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_menu, &lv_font_montserrat_ext_16, 0);
  lv_obj_center(lbl_menu);

  // Notification dot on the burger button, a child of the button itself:
  // createUpdateBadge() lets the button stop clipping, and the dot's centre
  // on the button's corner still lies inside the button bar, so the bar's own
  // clipping never reaches it.
  lbl_burger_badge = createUpdateBadge(btn_menu);

  // Header chips and the status bar address are packed from their real
  // widths, so this has to run after every label above exists.
  layoutHeaderChips();

  page_main = lv_scr_act();
  // lbl_raw_info points to SM diff label on main screen (see above)
}

namespace {

// Slim layer root (480x319) plus a 1 px strip below it. Two objects instead of
// one 480x320 container on purpose: uiMainScreenCovered() treats any visible
// full-screen child of the active screen as an overlay over the main screen.
lv_obj_t *s_slim_root   = nullptr;
lv_obj_t *s_slim_strip  = nullptr;
lv_obj_t *s_slim_badge  = nullptr;   // update dot on the gear
lv_obj_t *s_detail_badge = nullptr;  // update dot on the original burger

bool slimVisible() {
  return s_slim_root && !lv_obj_has_flag(s_slim_root, LV_OBJ_FLAG_HIDDEN);
}

// Palette matching the approved dark two-card layout
constexpr uint32_t COL_BG          = 0x000000;
constexpr uint32_t COL_CARD        = 0x181b22;
constexpr uint32_t COL_CARD_PRESS  = 0x222630;
constexpr uint32_t COL_LINE        = 0x2a2f3a;
constexpr uint32_t COL_TEXT        = 0xf3f4f6;
constexpr uint32_t COL_MUTED       = 0x8b92a0;
constexpr uint32_t COL_OK          = 0x22c55e;
constexpr uint32_t COL_OK_PRESS    = 0x16a34a;
constexpr uint32_t COL_ERR         = 0xef4444;
constexpr uint32_t COL_ERR_BG      = 0x3b1618;
constexpr uint32_t COL_ERR_TEXT    = 0xf87171;
constexpr uint32_t COL_WARN        = 0xf59e0b;
constexpr uint32_t COL_WARN_BG     = 0x3a2a0e;
constexpr uint32_t COL_WARN_PRESS  = 0x6b4a14;
constexpr uint32_t COL_WARN_TEXT   = 0xffc266;
constexpr uint32_t COL_PILL_BLUE   = 0x172a4d;
constexpr uint32_t COL_PILL_BLUE_T = 0x93c5fd;
constexpr uint32_t COL_PILL_AMB    = 0x4a3410;
constexpr uint32_t COL_PILL_AMB_T  = 0xffc266;
constexpr uint32_t COL_ACCENT      = 0x3b82f6;
constexpr uint32_t COL_ID_PILL     = 0x1a1d24;
constexpr uint32_t COL_INK_DARK    = 0x111418;
constexpr uint32_t COL_SUB_DARK    = 0x3d4652;
constexpr uint32_t COL_INK_LIGHT   = 0xffffff;
constexpr uint32_t COL_SUB_LIGHT   = 0xd8e0ea;

constexpr int CARD_Y = 54;
constexpr int CARD_W = 222;
constexpr int CARD_H = 254;
constexpr int CARD_LX = 12;
constexpr int CARD_RX = 246;
constexpr int BAR_W   = 190;

constexpr unsigned long TARE_TOAST_MS = 1400UL;

enum CardUiState : uint8_t {
  UI_ST_NONE = 0,
  UI_ST_EMPTY,
  UI_ST_NO_TAG,
  UI_ST_UNKNOWN_TAG,
  UI_ST_RECOGNIZED
};

// Header error badges + gear
lv_obj_t *s_badge_wifi      = nullptr;
lv_obj_t *s_badge_bt        = nullptr;
lv_obj_t *s_badge_backend   = nullptr;
lv_obj_t *s_lbl_badge_be    = nullptr;
lv_obj_t *s_btn_gear        = nullptr;
lv_obj_t *s_lbl_clock       = nullptr;   // HH:MM, top centre of the Slim header
// "Update" shortcut in the badge row: only on State 1 (no spool), only while an
// update is waiting. Tapping it opens the GitHub update screen.
lv_obj_t *s_btn_update      = nullptr;
bool      s_upd_show        = false;   // last answer of the update check
bool      s_upd_btn_shown   = false;   // what the button currently does

// Two main cards
lv_obj_t *s_card_left       = nullptr;
lv_obj_t *s_card_right      = nullptr;

// Left card sub-views (one visible per state)
lv_obj_t *s_left_empty      = nullptr;
lv_obj_t *s_left_notag      = nullptr;
lv_obj_t *s_left_unknown    = nullptr;
lv_obj_t *s_left_recog      = nullptr;

// Left unknown dynamic widgets
lv_obj_t *s_lbl_unk_title   = nullptr;
lv_obj_t *s_pill_unk_link   = nullptr;
lv_obj_t *s_lbl_unk_uid     = nullptr;

// Left recognized dynamic widgets
lv_obj_t *s_lbl_rec_vendor  = nullptr;
lv_obj_t *s_lbl_rec_mat     = nullptr;
lv_obj_t *s_lbl_rec_name    = nullptr;
lv_obj_t *s_lbl_rec_id      = nullptr;
lv_obj_t *s_lbl_rec_db      = nullptr;

// Right card sub-views
lv_obj_t *s_right_empty     = nullptr;
lv_obj_t *s_right_gross     = nullptr;
lv_obj_t *s_right_recog     = nullptr;

// Right empty dynamic widgets
lv_obj_t *s_lbl_re_weight   = nullptr;
lv_obj_t *s_lbl_re_hint     = nullptr;

// Right gross dynamic widgets
lv_obj_t *s_lbl_rg_weight   = nullptr;
lv_obj_t *s_lbl_rg_hint     = nullptr;

// Right "spool removed" card, shown while the hold time of a lifted spool runs
lv_obj_t *s_right_lifted    = nullptr;
lv_obj_t *s_lbl_lf_sub      = nullptr;
lv_obj_t *s_lbl_ns_title    = nullptr;   // "NO SPOOL", its font follows the language

// Right recognized dynamic widgets
lv_obj_t *s_lbl_rr_weight   = nullptr;
lv_obj_t *s_bar_rr_fill     = nullptr;
lv_obj_t *s_lbl_rr_pct      = nullptr;
lv_obj_t *s_strip_save      = nullptr;
lv_obj_t *s_lbl_save         = nullptr;   // text on that strip: "Save weight", or "Saved" for a moment
unsigned long s_saved_until  = 0;         // millis() end of the "Saved" confirmation, 0 = none
bool          s_saved_shown  = false;
constexpr unsigned long SAVED_FEEDBACK_MS = 1500;
constexpr uint32_t COL_OK_CALM = 0x16803c;   // the strip's green, a shade calmer while it confirms

// Cached state to avoid unnecessary LVGL repaints
CardUiState   s_cur_state        = UI_ST_NONE;
bool          s_lifted_on        = false;   // the "spool removed" card replaces the right card
unsigned long s_prev_lift_s      = 0xFFFFFFFFUL;
int           s_lang_applied     = -1;
unsigned long s_tare_toast_until = 0;
bool          s_prev_wifi_err    = false;
bool          s_prev_bt_err      = false;
bool          s_prev_be_err      = false;
bool          s_prev_badges_init = false;
bool          s_prev_lookup_pend = false;
bool          s_prev_toast       = false;
int           s_prev_sm_id       = -1;
int           s_prev_weight_i    = -99999;
int           s_prev_gross_i     = -99999;
int           s_prev_db_i        = -99999;
int           s_prev_pct_x10     = -1;
uint32_t      s_prev_card_rgb    = 0xFFFFFFFFUL;
char          s_prev_uid[24]     = "";
char          s_prev_mat[32]     = "";
char          s_prev_name[32]    = "";
char          s_prev_vendor[32]  = "";
bool          s_prev_archived    = false;

float relativeLuminance(uint32_t rgb) {
  auto lin = [](uint8_t ch) -> float {
    const float c = ch / 255.0f;
    return (c <= 0.03928f) ? (c / 12.92f) : powf((c + 0.055f) / 1.055f, 2.4f);
  };
  const uint8_t r = (rgb >> 16) & 0xFF;
  const uint8_t g = (rgb >> 8)  & 0xFF;
  const uint8_t b =  rgb        & 0xFF;
  return 0.2126f * lin(r) + 0.7152f * lin(g) + 0.0722f * lin(b);
}

lv_obj_t *makeLayer(lv_obj_t *parent) {
  lv_obj_t *o = lv_obj_create(parent);
  lv_obj_remove_style_all(o);
  lv_obj_set_size(o, CARD_W, CARD_H);
  lv_obj_set_pos(o, 0, 0);
  lv_obj_clear_flag(o, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(o, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(o, LV_OBJ_FLAG_HIDDEN);
  return o;
}

lv_obj_t *makeLabel(lv_obj_t *parent, const char *txt, const lv_font_t *font, uint32_t color) {
  lv_obj_t *l = lv_label_create(parent);
  lv_label_set_text(l, txt);
  lv_obj_set_style_text_font(l, font, 0);
  lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
  lv_obj_clear_flag(l, LV_OBJ_FLAG_CLICKABLE);
  return l;
}

// A weight as the number in the big font with the unit beside it, smaller and
// muted, sitting on the same baseline. The two labels are placed together, so
// a centred weight stays centred and a left-aligned one keeps its left edge.
struct WeightLabel { lv_obj_t *num; lv_obj_t *unit; lv_coord_t x, y, w; bool center; };
WeightLabel s_wl_re = {}, s_wl_rg = {}, s_wl_rr = {};
const lv_font_t *const WEIGHT_NUM_FONT  = &lv_font_montserrat_ext_48;
const lv_font_t *const WEIGHT_UNIT_FONT = &lv_font_montserrat_ext_22;
constexpr lv_coord_t WEIGHT_UNIT_GAP = 5;

void setWeight(WeightLabel &wl, const char *digits, bool with_unit) {
  if (!wl.num) return;
  lv_label_set_text(wl.num, digits);
  const lv_coord_t wn = uiTextWidth(digits, WEIGHT_NUM_FONT);
  const lv_coord_t wu = with_unit ? uiTextWidth("g", WEIGHT_UNIT_FONT) : 0;
  const lv_coord_t total = wn + (with_unit ? WEIGHT_UNIT_GAP + wu : 0);
  const lv_coord_t x0 = wl.center ? wl.x + (wl.w - total) / 2 : wl.x;
  lv_obj_set_pos(wl.num, x0, wl.y);
  if (with_unit) {
    const lv_coord_t base_num  = WEIGHT_NUM_FONT->line_height  - WEIGHT_NUM_FONT->base_line;
    const lv_coord_t base_unit = WEIGHT_UNIT_FONT->line_height - WEIGHT_UNIT_FONT->base_line;
    lv_obj_set_pos(wl.unit, x0 + wn + WEIGHT_UNIT_GAP, wl.y + base_num - base_unit);
    lv_obj_clear_flag(wl.unit, LV_OBJ_FLAG_HIDDEN);
  } else {
    lv_obj_add_flag(wl.unit, LV_OBJ_FLAG_HIDDEN);
  }
}

void makeWeight(WeightLabel &wl, lv_obj_t *parent, lv_coord_t x, lv_coord_t y, lv_coord_t w, bool center) {
  wl.x = x; wl.y = y; wl.w = w; wl.center = center;
  wl.num  = makeLabel(parent, "0", WEIGHT_NUM_FONT, COL_TEXT);
  wl.unit = makeLabel(parent, "g", WEIGHT_UNIT_FONT, COL_MUTED);
  setWeight(wl, "0", true);
}

// Labels whose text is a table string. Registered when built, so a change of
// the language (Settings > Language) reaches them without a rebuild:
// refreshTwoCardUI() notices g_lang moving and calls relocalizeSlim().
struct TLabel { lv_obj_t *obj; uint16_t id; const char *prefix; };
TLabel s_tlabels[24];
int    s_tlabel_n = 0;

void applyTLabel(const TLabel &t) {
  if (t.prefix) {
    char buf[96];
    snprintf(buf, sizeof(buf), "%s%s", t.prefix, T(t.id));
    lv_label_set_text(t.obj, buf);
  } else {
    lv_label_set_text(t.obj, T(t.id));
  }
}

lv_obj_t *makeTLabel(lv_obj_t *parent, int id, const lv_font_t *font, uint32_t color,
                     const char *prefix = nullptr) {
  lv_obj_t *l = makeLabel(parent, "", font, color);
  if (s_tlabel_n < (int)(sizeof(s_tlabels) / sizeof(s_tlabels[0]))) {
    s_tlabels[s_tlabel_n] = { l, (uint16_t)id, prefix };
    applyTLabel(s_tlabels[s_tlabel_n]);
    s_tlabel_n++;
  } else {
    lv_label_set_text(l, T(id));
  }
  return l;
}

// The language changed: set the registered labels again, and have the dynamic
// ones repainted by forgetting the card state.
void relocalizeSlim() {
  s_lang_applied = (int)g_lang;
  for (int i = 0; i < s_tlabel_n; i++) applyTLabel(s_tlabels[i]);
  if (s_lbl_ns_title) {
    // 22 px for the short titles; the long French one needs 20 px to fit the card.
    lv_obj_set_style_text_font(s_lbl_ns_title,
        strlen(T(STR_SLIM_NO_SPOOL)) > 11 ? &lv_font_montserrat_ext_18
                                          : &lv_font_montserrat_ext_22, 0);
  }
  s_cur_state   = UI_ST_NONE;
  s_prev_lift_s = 0xFFFFFFFFUL;
}

lv_obj_t *makeErrorBadge(lv_obj_t *parent, const char *txt, uint32_t bg, uint32_t border,
                         uint32_t fg, lv_obj_t **out_lbl = nullptr) {
  lv_obj_t *b = lv_obj_create(parent);
  lv_obj_set_size(b, LV_SIZE_CONTENT, 24);
  lv_obj_set_style_bg_color(b, lv_color_hex(bg), 0);
  lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0);
  lv_obj_set_style_border_color(b, lv_color_hex(border), 0);
  lv_obj_set_style_border_width(b, 1, 0);
  lv_obj_set_style_radius(b, 12, 0);
  lv_obj_set_style_pad_hor(b, 10, 0);
  lv_obj_set_style_pad_ver(b, 3, 0);
  lv_obj_clear_flag(b, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(b, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(b, LV_OBJ_FLAG_HIDDEN);

  lv_obj_t *l = makeLabel(b, txt, &lv_font_montserrat_ext_12, fg);
  lv_obj_center(l);
  if (out_lbl) *out_lbl = l;
  return b;
}

// Shows the shortcut on State 1 ("Keine Spule") while an update is waiting,
// hides it everywhere else. Cached, so the 50 ms refresh does not invalidate
// the header every tick.
void applyUpdateShortcut() {
  if (!s_btn_update) return;
  const bool want = s_upd_show && s_cur_state == UI_ST_EMPTY && slimVisible();
  if (want == s_upd_btn_shown) return;
  s_upd_btn_shown = want;
  if (want) lv_obj_clear_flag(s_btn_update, LV_OBJ_FLAG_HIDDEN);
  else      lv_obj_add_flag(s_btn_update, LV_OBJ_FLAG_HIDDEN);
}

CardUiState computeUiState() {
  if (sm_found && sm_id > 0) return UI_ST_RECOGNIZED;
  if (tag_present) return UI_ST_UNKNOWN_TAG;
  if (g_scale_fitted && scale_ready && scale_weight_g >= ID_SPOOL_LOAD_MIN_G) {
    return UI_ST_NO_TAG;
  }
  return UI_ST_EMPTY;
}

void updateErrorBadges() {
  const bool wifi_err = !wifi_ok;
  const bool bt_err   = bleEnabled() && (!bleStackAvailable() || bleStackStuck());
  const bool be_err   = backendIsConfigured() && !sm_reachable;

  if (s_prev_badges_init &&
      wifi_err == s_prev_wifi_err &&
      bt_err   == s_prev_bt_err &&
      be_err   == s_prev_be_err) {
    return;
  }
  s_prev_badges_init = true;
  s_prev_wifi_err = wifi_err;
  s_prev_bt_err   = bt_err;
  s_prev_be_err   = be_err;

  if (s_badge_wifi) {
    if (wifi_err) lv_obj_clear_flag(s_badge_wifi, LV_OBJ_FLAG_HIDDEN);
    else          lv_obj_add_flag(s_badge_wifi, LV_OBJ_FLAG_HIDDEN);
  }
  if (s_badge_bt) {
    if (bt_err) lv_obj_clear_flag(s_badge_bt, LV_OBJ_FLAG_HIDDEN);
    else        lv_obj_add_flag(s_badge_bt, LV_OBJ_FLAG_HIDDEN);
  }
  if (s_badge_backend) {
    if (be_err) {
      if (s_lbl_badge_be) {
        char buf[32];
        snprintf(buf, sizeof(buf), LV_SYMBOL_WARNING " %s", backendName());
        lv_label_set_text(s_lbl_badge_be, buf);
      }
      lv_obj_clear_flag(s_badge_backend, LV_OBJ_FLAG_HIDDEN);
    } else {
      lv_obj_add_flag(s_badge_backend, LV_OBJ_FLAG_HIDDEN);
    }
  }
}

void applyCardChrome(CardUiState st) {
  lv_obj_add_flag(s_left_empty,   LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_flag(s_left_notag,   LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_flag(s_left_unknown, LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_flag(s_left_recog,   LV_OBJ_FLAG_HIDDEN);

  lv_obj_add_flag(s_right_empty,  LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_flag(s_right_gross,  LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_flag(s_right_recog,  LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_flag(s_right_lifted, LV_OBJ_FLAG_HIDDEN);

  switch (st) {
    case UI_ST_EMPTY:
      lv_obj_clear_flag(s_left_empty,  LV_OBJ_FLAG_HIDDEN);
      lv_obj_clear_flag(s_right_empty, LV_OBJ_FLAG_HIDDEN);

      lv_obj_clear_flag(s_card_left,  LV_OBJ_FLAG_CLICKABLE);
      lv_obj_add_flag(s_card_right,   LV_OBJ_FLAG_CLICKABLE);

      lv_obj_set_style_bg_color(s_card_left, lv_color_hex(COL_CARD), 0);
      lv_obj_set_style_bg_color(s_card_left, lv_color_hex(COL_CARD), LV_STATE_PRESSED);
      lv_obj_set_style_border_color(s_card_left, lv_color_hex(COL_LINE), 0);
      lv_obj_set_style_border_width(s_card_left, 1, 0);

      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD), 0);
      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD_PRESS), LV_STATE_PRESSED);
      lv_obj_set_style_border_color(s_card_right, lv_color_hex(COL_LINE), 0);
      lv_obj_set_style_border_width(s_card_right, 1, 0);
      break;

    case UI_ST_NO_TAG:
      lv_obj_clear_flag(s_left_notag,  LV_OBJ_FLAG_HIDDEN);
      lv_obj_clear_flag(s_right_gross, LV_OBJ_FLAG_HIDDEN);

      lv_obj_add_flag(s_card_left,     LV_OBJ_FLAG_CLICKABLE);
      lv_obj_clear_flag(s_card_right,  LV_OBJ_FLAG_CLICKABLE);

      lv_obj_set_style_bg_color(s_card_left, lv_color_hex(COL_CARD), 0);
      lv_obj_set_style_bg_color(s_card_left, lv_color_hex(COL_CARD_PRESS), LV_STATE_PRESSED);
      lv_obj_set_style_border_color(s_card_left, lv_color_hex(COL_MUTED), 0);
      lv_obj_set_style_border_width(s_card_left, 2, 0);

      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD), 0);
      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD), LV_STATE_PRESSED);
      lv_obj_set_style_border_color(s_card_right, lv_color_hex(COL_LINE), 0);
      lv_obj_set_style_border_width(s_card_right, 1, 0);
      lv_label_set_text(s_lbl_rg_hint, T(STR_SLIM_SELECT_SPOOL));
      break;

    case UI_ST_UNKNOWN_TAG:
      lv_obj_clear_flag(s_left_unknown, LV_OBJ_FLAG_HIDDEN);
      lv_obj_clear_flag(s_right_gross,  LV_OBJ_FLAG_HIDDEN);

      lv_obj_add_flag(s_card_left,      LV_OBJ_FLAG_CLICKABLE);
      lv_obj_clear_flag(s_card_right,   LV_OBJ_FLAG_CLICKABLE);

      lv_obj_set_style_bg_color(s_card_left, lv_color_hex(COL_CARD), 0);
      lv_obj_set_style_bg_color(s_card_left, lv_color_hex(0x2a241a), LV_STATE_PRESSED);
      lv_obj_set_style_border_color(s_card_left, lv_color_hex(COL_WARN), 0);
      lv_obj_set_style_border_width(s_card_left, 2, 0);

      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD), 0);
      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD), LV_STATE_PRESSED);
      lv_obj_set_style_border_color(s_card_right, lv_color_hex(COL_LINE), 0);
      lv_obj_set_style_border_width(s_card_right, 1, 0);
      lv_label_set_text(s_lbl_rg_hint, T(STR_SLIM_LINK_TAG));
      break;

    case UI_ST_RECOGNIZED:
      lv_obj_clear_flag(s_left_recog,  LV_OBJ_FLAG_HIDDEN);
      lv_obj_clear_flag(s_right_recog, LV_OBJ_FLAG_HIDDEN);

      lv_obj_add_flag(s_card_left,     LV_OBJ_FLAG_CLICKABLE);
      if (g_scale_fitted) lv_obj_add_flag(s_card_right, LV_OBJ_FLAG_CLICKABLE);
      else                lv_obj_clear_flag(s_card_right, LV_OBJ_FLAG_CLICKABLE);

      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD), 0);
      lv_obj_set_style_bg_color(s_card_right, lv_color_hex(COL_CARD_PRESS), LV_STATE_PRESSED);
      lv_obj_set_style_border_color(s_card_right, lv_color_hex(COL_LINE), 0);
      lv_obj_set_style_border_width(s_card_right, 1, 0);
      if (s_strip_save) {
        if (g_scale_fitted) lv_obj_clear_flag(s_strip_save, LV_OBJ_FLAG_HIDDEN);
        else                lv_obj_add_flag(s_strip_save, LV_OBJ_FLAG_HIDDEN);
      }
      if (s_lifted_on) {
        // Spool lifted: the right card says so, and a tap on it goes home.
        lv_obj_add_flag(s_right_recog,     LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(s_right_lifted,  LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(s_card_right,      LV_OBJ_FLAG_CLICKABLE);
      }
      break;

    default:
      break;
  }
}

// The bottom strip of State 3's right card: "Save weight" normally, a calm
// green "Saved" with a tick for 1.5 s after a weight went through to the
// backend. `in_state3` is false anywhere else (and on the "spool removed" card),
// which drops the confirmation at once. `force` repaints after a state or
// language change.
void applySavedFeedback(bool in_state3, bool force) {
  if (!in_state3) s_saved_until = 0;
  const bool on = s_saved_until != 0 && (long)(millis() - s_saved_until) < 0;
  if (!on) s_saved_until = 0;
  if (on == s_saved_shown && !force) return;
  s_saved_shown = on;
  if (!s_lbl_save || !s_strip_save) return;
  if (on) {
    char buf[48];
    snprintf(buf, sizeof(buf), LV_SYMBOL_OK "  %s", T(STR_W_SAVED));
    lv_label_set_text(s_lbl_save, buf);
    lv_obj_set_style_bg_color(s_strip_save, lv_color_hex(COL_OK_CALM), 0);
    lv_obj_set_style_text_color(s_lbl_save, lv_color_hex(COL_INK_LIGHT), 0);
  } else {
    lv_label_set_text(s_lbl_save, T(STR_SLIM_SAVE_WEIGHT));
    lv_obj_set_style_bg_color(s_strip_save, lv_color_hex(COL_OK), 0);
    lv_obj_set_style_text_color(s_lbl_save, lv_color_hex(COL_INK_DARK), 0);
  }
  lv_obj_center(s_lbl_save);
}

// ---- Clock (top centre) ----
static bool s_clock_pref        = true;
static bool s_clock_pref_loaded = false;

static bool clockPref() {
  if (!s_clock_pref_loaded) {
    s_clock_pref        = prefsGetBool(SHOW_CLOCK_PREF_KEY, true);
    s_clock_pref_loaded = true;
  }
  return s_clock_pref;
}

// True when a visible status pill of the top-left row reaches into the
// clock's column (about x 205..275): with three pills up, the clock gives way.
static bool clockCollidesWithBadges() {
  lv_obj_t *const pills[] = { s_badge_wifi, s_badge_bt, s_badge_backend, s_btn_update };
  for (lv_obj_t *p : pills) {
    if (!p || lv_obj_has_flag(p, LV_OBJ_FLAG_HIDDEN)) continue;
    lv_area_t a;
    lv_obj_get_coords(p, &a);
    if (a.x2 > 205) return true;
  }
  return false;
}

// Shows, hides and rewrites the clock. The label is only touched when the
// text or the visibility actually changes, so a quiet minute costs nothing.
static void applySlimClock(bool force) {
  if (!s_lbl_clock) return;
  static char s_clock_txt[8] = "";
  static int  s_clock_vis    = -1;
  bool show = clockPref() && slimVisible();
  char buf[8] = "";
  if (show) {
    const time_t now = time(nullptr);
    struct tm tmv;
    localtime_r(&now, &tmv);
    if (tmv.tm_year + 1900 < 2020) show = false;   // not synced yet
    else snprintf(buf, sizeof(buf), "%02d:%02d", tmv.tm_hour, tmv.tm_min);
  }
  if (show && clockCollidesWithBadges()) show = false;
  if (force) { s_clock_vis = -1; s_clock_txt[0] = '\0'; }
  if (show && strcmp(buf, s_clock_txt) != 0) {
    lv_label_set_text(s_lbl_clock, buf);
    strcpy(s_clock_txt, buf);
  }
  if ((int)show != s_clock_vis) {
    s_clock_vis = (int)show;
    if (show) lv_obj_clear_flag(s_lbl_clock, LV_OBJ_FLAG_HIDDEN);
    else      lv_obj_add_flag(s_lbl_clock, LV_OBJ_FLAG_HIDDEN);
  }
}

void refreshTwoCardUI() {
  if (!s_card_left || !s_card_right) return;

  updateErrorBadges();
  applySlimClock(false);

  if (s_lang_applied != (int)g_lang) relocalizeSlim();

  const CardUiState st = computeUiState();
  // The "spool removed" card: a recognised spool, off the pad, hold time running.
  // Back on the pad within the hold time, it is gone again at once.
  const bool lifted = (st == UI_ST_RECOGNIZED) && spoolLiftedRemainingMs() > 0 &&
                      !(g_scale_fitted && scale_ready && scale_weight_g >= ID_SPOOL_LOAD_MIN_G);
  if (lifted != s_lifted_on) {
    s_lifted_on = lifted;
    s_cur_state = UI_ST_NONE;   // redraws the card chrome below
  }
  const bool state_changed = (st != s_cur_state);
  if (state_changed) {
    s_cur_state = st;
    applyCardChrome(st);
    // Invalidate dynamic caches on state switch
    s_prev_weight_i = -99999;
    s_prev_gross_i  = -99999;
    s_prev_db_i     = -99999;
    s_prev_pct_x10  = -1;
    s_prev_sm_id    = -1;
    s_prev_card_rgb = 0xFFFFFFFFUL;
    s_prev_uid[0]   = '\0';
    s_prev_lift_s   = 0xFFFFFFFFUL;
  }
  applyUpdateShortcut();
  applySavedFeedback(st == UI_ST_RECOGNIZED && !s_lifted_on, state_changed);

  if (st == UI_ST_EMPTY) {
    const int w_i = (g_scale_fitted && scale_ready) ? (int)lroundf(scale_weight_g) : -99998;
    if (w_i != s_prev_weight_i) {
      s_prev_weight_i = w_i;
      if (w_i == -99998) {
        setWeight(s_wl_re, "---", false);
      } else {
        char buf[20];
        snprintf(buf, sizeof(buf), "%d", (w_i == 0 || (w_i > -2 && w_i < 2)) ? 0 : w_i);
        setWeight(s_wl_re, buf, true);
      }
    }

    const bool toast_on = (s_tare_toast_until != 0) && ((long)(millis() - s_tare_toast_until) < 0);
    if (!toast_on && s_tare_toast_until != 0) s_tare_toast_until = 0;
    if (state_changed || toast_on != s_prev_toast) {
      s_prev_toast = toast_on;
      if (toast_on) {
        char tbuf[40];
        snprintf(tbuf, sizeof(tbuf), "%s " LV_SYMBOL_OK, T(STR_SLIM_TARED));
        lv_label_set_text(s_lbl_re_hint, tbuf);
        lv_obj_set_style_text_color(s_lbl_re_hint, lv_color_hex(COL_OK), 0);
      } else {
        lv_label_set_text(s_lbl_re_hint, T(g_scale_fitted ? STR_SLIM_TAP_TARE : STR_SLIM_NO_SCALE));
        lv_obj_set_style_text_color(s_lbl_re_hint, lv_color_hex(COL_MUTED), 0);
      }
    }
    return;
  }

  if (st == UI_ST_NO_TAG || st == UI_ST_UNKNOWN_TAG) {
    const int gross_i = (g_scale_fitted && scale_ready) ? (int)lroundf(scale_weight_g) : -99998;
    if (gross_i != s_prev_gross_i) {
      s_prev_gross_i = gross_i;
      if (gross_i == -99998) {
        setWeight(s_wl_rg, "---", false);
      } else {
        char buf[20];
        snprintf(buf, sizeof(buf), "%d", gross_i < 0 ? 0 : gross_i);
        setWeight(s_wl_rg, buf, true);
      }
    }

    if (st == UI_ST_UNKNOWN_TAG) {
      const bool pend = lookupPending();
      if (state_changed || pend != s_prev_lookup_pend) {
        s_prev_lookup_pend = pend;
        lv_label_set_text(s_lbl_unk_title, T(pend ? STR_SLIM_CHECKING : STR_SLIM_UNKNOWN_TAG));
        if (pend) lv_obj_add_flag(s_pill_unk_link, LV_OBJ_FLAG_HIDDEN);
        else      lv_obj_clear_flag(s_pill_unk_link, LV_OBJ_FLAG_HIDDEN);
      }
      const char *uid = g_tag.uid_str[0] ? g_tag.uid_str : link_tag_uid;
      if (state_changed || strcmp(uid, s_prev_uid) != 0) {
        snprintf(s_prev_uid, sizeof(s_prev_uid), "%s", uid);
        if (uid[0]) {
          char ubuf[36];
          snprintf(ubuf, sizeof(ubuf), "UID: %s", uid);
          lv_label_set_text(s_lbl_unk_uid, ubuf);
        } else {
          lv_label_set_text(s_lbl_unk_uid, "");
        }
      }
    }
    return;
  }

  // ---- UI_ST_RECOGNIZED (NFC tag OR Spool by ID) ----
  SpoolColor server_col = {};
  spoolColorParse(sm_color_global, &server_col);
  const SpoolColor resolved = spoolColorResolve(g_tag.color, server_col);
  const uint32_t card_rgb   = resolved.valid ? resolved.rgb : COL_CARD;
  const float    lum        = resolved.valid ? relativeLuminance(card_rgb) : 0.0f;
  const bool     is_light   = resolved.valid && (lum > 0.40f);
  const uint32_t ink        = is_light ? COL_INK_DARK : COL_INK_LIGHT;
  const uint32_t sub        = is_light ? COL_SUB_DARK : COL_SUB_LIGHT;
  const uint32_t border_col = (!resolved.valid || is_light || lum < 0.04f) ? COL_LINE : card_rgb;

  if (card_rgb != s_prev_card_rgb) {
    s_prev_card_rgb = card_rgb;
    lv_obj_set_style_bg_color(s_card_left, lv_color_hex(card_rgb), 0);
    lv_obj_set_style_bg_color(s_card_left, lv_color_hex(uiShade(card_rgb, is_light ? -20 : 20)), LV_STATE_PRESSED);
    lv_obj_set_style_border_color(s_card_left, lv_color_hex(border_col), 0);
    lv_obj_set_style_border_width(s_card_left, 1, 0);

    lv_obj_set_style_text_color(s_lbl_rec_vendor, lv_color_hex(sub), 0);
    lv_obj_set_style_text_color(s_lbl_rec_mat,    lv_color_hex(ink), 0);
    lv_obj_set_style_text_color(s_lbl_rec_name,   lv_color_hex(ink), 0);
    lv_obj_set_style_text_color(s_lbl_rec_db,     lv_color_hex(ink), 0);
  }

  const char *vendor = sm_vendor_g[0] ? sm_vendor_g : (g_tag.vendor[0] ? g_tag.vendor : "");
  if (state_changed || strcmp(vendor, s_prev_vendor) != 0) {
    snprintf(s_prev_vendor, sizeof(s_prev_vendor), "%s", vendor);
    lv_label_set_text(s_lbl_rec_vendor, vendor);
  }

  const char *mat = sm_material_global[0] ? sm_material_global : (g_tag.material[0] ? g_tag.material : "-");
  if (state_changed || strcmp(mat, s_prev_mat) != 0) {
    snprintf(s_prev_mat, sizeof(s_prev_mat), "%s", mat);
    const size_t mlen = strlen(mat);
    const lv_font_t *mfont = (mlen <= 4) ? &lv_font_montserrat_ext_48
                           : (mlen <= 8) ? &lv_font_montserrat_ext_28
                                         : &lv_font_montserrat_ext_22;
    lv_obj_set_style_text_font(s_lbl_rec_mat, mfont, 0);
    lv_label_set_text(s_lbl_rec_mat, mat);
  }

  const char *fname = sm_filament_name[0] ? sm_filament_name : "";
  if (state_changed || strcmp(fname, s_prev_name) != 0) {
    snprintf(s_prev_name, sizeof(s_prev_name), "%s", fname);
    lv_label_set_text(s_lbl_rec_name, fname);
  }

  if (state_changed || sm_id != s_prev_sm_id) {
    s_prev_sm_id = sm_id;
    char id_buf[24];
    snprintf(id_buf, sizeof(id_buf), "ID: #%d", sm_id);
    lv_label_set_text(s_lbl_rec_id, id_buf);
  }

  const int db_i = (int)lroundf(sm_remaining);
  if (state_changed || db_i != s_prev_db_i || sm_archived != s_prev_archived) {
    s_prev_db_i = db_i;
    s_prev_archived = sm_archived;
    char db_buf[40];
    if (sm_archived) {
      snprintf(db_buf, sizeof(db_buf), T(STR_SLIM_DB_ARCH), db_i);
    } else if (sm_remaining >= 0.0f) {
      snprintf(db_buf, sizeof(db_buf), T(STR_SLIM_DB_WEIGHT), db_i);
    } else {
      snprintf(db_buf, sizeof(db_buf), "%s", T(STR_SLIM_DB_WEIGHT_NONE));
    }
    lv_label_set_text(s_lbl_rec_db, db_buf);
  }

  // Right card: Net weight, progress bar (always blue) & %
  const float gross_f = (g_scale_fitted && scale_ready) ? scale_weight_g : 0.0f;
  const float tare_f  = (sm_spool_weight > 0.0f) ? sm_spool_weight : g_spool_offset_g;
  float net_f = (g_scale_fitted && scale_ready) ? (gross_f - tare_f) : sm_remaining;
  if (net_f < 0.0f) net_f = 0.0f;

  const int net_i   = (int)lroundf(net_f);

  if (state_changed || net_i != s_prev_weight_i) {
    s_prev_weight_i = net_i;
    char wbuf[20];
    snprintf(wbuf, sizeof(wbuf), "%d", net_i);
    setWeight(s_wl_rr, wbuf, true);
  }

  float pct = (sm_total > 0.0f) ? (net_f / sm_total) * 100.0f : 0.0f;
  if (pct < 0.0f)   pct = 0.0f;
  if (pct > 100.0f) pct = 100.0f;
  const int pct_x10 = (sm_total > 0.0f) ? (int)lroundf(pct * 10.0f) : -2;

  if (state_changed || pct_x10 != s_prev_pct_x10) {
    s_prev_pct_x10 = pct_x10;
    const int fill_w = (sm_total > 0.0f) ? (int)lroundf((float)BAR_W * pct / 100.0f) : 0;
    lv_obj_set_width(s_bar_rr_fill, fill_w);
    if (sm_total > 0.0f) {
      char pbuf[16];
      snprintf(pbuf, sizeof(pbuf), "%d %%", (int)lroundf(pct));
      lv_label_set_text(s_lbl_rr_pct, pbuf);
    } else {
      lv_label_set_text(s_lbl_rr_pct, "");
    }
  }

  if (s_lifted_on) {
    const unsigned long left_ms = spoolLiftedRemainingMs();
    const unsigned long secs    = (left_ms + 999UL) / 1000UL;
    if (secs != s_prev_lift_s) {
      s_prev_lift_s = secs;
      char lbuf[96];
      snprintf(lbuf, sizeof(lbuf), T(STR_SLIM_LIFTED_SUB), secs);
      lv_label_set_text(s_lbl_lf_sub, lbuf);
    }
  }
}

void onLeftCardClick(lv_event_t *) {
  switch (s_cur_state) {
    case UI_ST_NO_TAG:
      logSD("UI: Card -> Spool by ID");
      showSpoolIdPad(idSpoolAdopt, copyTaglessStart);
      break;

    case UI_ST_UNKNOWN_TAG:
      if (lookupPending()) return;
      link_popup_dismissed = false;
      // Same "New / Copy" menu as the no-tag card, here with the tag on the
      // reader: whatever is picked or created there is linked to this tag.
      logSD("UI: Card -> New/Copy menu (unknown tag)");
      copyTaglessEnd("a tag's flow");
      showCopyEntryPopup();
      break;

    case UI_ST_RECOGNIZED:
      logSD("UI: Card -> More Info");
      showMoreInfoScreen();
      break;

    default:
      break;
  }
}

void onRightCardClick(lv_event_t *) {
  if (s_lifted_on) {
    // "Back to home": ends the hold time now. appLoop() clears the spool on its
    // next pass and the card state follows by itself.
    logSD("UI: Card -> back to home (spool removed)");
    spoolLiftedEndNow();
    return;
  }
  if (s_cur_state == UI_ST_EMPTY) {
    if (!g_scale_fitted) return;
    if (tareOffsetClearByTap()) {
      s_tare_toast_until = millis() + TARE_TOAST_MS;
      refreshTwoCardUI();
      return;
    }
    logSD("UI: Card -> TARE (main)");
    if (scale_ready && scaleHardwarePresent()) {
      const int32_t raw = scaleHardwareReadRaw();
      saveTareOffset(raw, "TARE card");
      scale_weight_g = 0.0f;
      resetScaleFilter();
      if (lbl_scale_weight) lv_label_set_text(lbl_scale_weight, "0 g");
      s_tare_toast_until = millis() + TARE_TOAST_MS;
      Serial.println("TARE (main)");
      logSDf("TARE applied (raw=%d)", raw);
      refreshTwoCardUI();
    } else {
      logSD("TARE: scale not ready");
    }
    return;
  }

  if (s_cur_state == UI_ST_RECOGNIZED && g_scale_fitted) {
    logSD("UI: Card -> Update Weight");
    showWeightPopup();
  }
}

void refreshTimerCb(lv_timer_t *) {
  if (!slimVisible()) return;   // Detail mode: the original widgets are live
  refreshTwoCardUI();
}


void buildLeftCardViews() {
  // ---- State 1: Empty (NO SPOOL) ----
  s_left_empty = makeLayer(s_card_left);

  // Minimalist spool outline: true smooth ellipses via lv_line (LV_RADIUS_CIRCLE
  // on a non-square box draws a stadium/pill with straight vertical sides).
  constexpr int ELLIPSE_SEGS = 48;
  static lv_point_t s_spool_pts[3][ELLIPSE_SEGS + 1];
  auto makeEllipse = [](lv_obj_t *p, int idx, int x, int y, int w, int h) {
    const float rx = (w - 2) * 0.5f;
    const float ry = (h - 2) * 0.5f;
    const float cx = w * 0.5f;
    const float cy = h * 0.5f;
    for (int i = 0; i <= ELLIPSE_SEGS; i++) {
      const float a = (float)i * (6.2831853f / (float)ELLIPSE_SEGS);
      s_spool_pts[idx][i].x = (lv_coord_t)lroundf(cx + rx * cosf(a));
      s_spool_pts[idx][i].y = (lv_coord_t)lroundf(cy + ry * sinf(a));
    }
    lv_obj_t *ln = lv_line_create(p);
    lv_obj_remove_style_all(ln);
    lv_obj_set_pos(ln, x, y);
    lv_line_set_points(ln, s_spool_pts[idx], ELLIPSE_SEGS + 1);
    lv_obj_set_style_line_color(ln, lv_color_hex(COL_MUTED), 0);
    lv_obj_set_style_line_width(ln, 2, 0);
    lv_obj_set_style_line_opa(ln, LV_OPA_70, 0);
    lv_obj_set_style_line_rounded(ln, true, 0);
    lv_obj_clear_flag(ln, LV_OBJ_FLAG_CLICKABLE);
    return ln;
  };
  makeEllipse(s_left_empty, 0, 82, 40, 36, 72);
  makeEllipse(s_left_empty, 1, 104, 40, 36, 72);
  makeEllipse(s_left_empty, 2, 116, 63, 12, 26);

  lv_obj_t *l_ns = makeTLabel(s_left_empty, STR_SLIM_NO_SPOOL, &lv_font_montserrat_ext_22, COL_MUTED);
  s_lbl_ns_title = l_ns;
  lv_obj_set_width(l_ns, CARD_W - 24);
  lv_obj_set_style_text_align(l_ns, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(l_ns, 12, 136);

  lv_obj_t *l_ns_sub = makeTLabel(s_left_empty, STR_SLIM_NO_SPOOL_SUB, &lv_font_montserrat_ext_12, COL_MUTED);
  lv_obj_set_width(l_ns_sub, CARD_W - 24);
  lv_obj_set_style_text_align(l_ns_sub, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(l_ns_sub, 12, 170);

  // ---- State 2: Spool without NFC tag ----
  s_left_notag = makeLayer(s_card_left);

  lv_obj_t *l_nt_ico = makeLabel(s_left_notag, LV_SYMBOL_KEYBOARD, &lv_font_montserrat_ext_28, COL_MUTED);
  lv_obj_align(l_nt_ico, LV_ALIGN_TOP_MID, 0, 40);

  lv_obj_t *l_nt_title = makeTLabel(s_left_notag, STR_SLIM_NO_NFC, &lv_font_montserrat_ext_18, COL_TEXT);
  lv_obj_set_width(l_nt_title, CARD_W - 20);
  lv_obj_set_style_text_align(l_nt_title, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(l_nt_title, 10, 94);

  lv_obj_t *pill_id = lv_obj_create(s_left_notag);
  lv_obj_set_size(pill_id, 172, 32);
  lv_obj_set_pos(pill_id, (CARD_W - 172) / 2, 130);
  lv_obj_set_style_bg_color(pill_id, lv_color_hex(COL_PILL_BLUE), 0);
  lv_obj_set_style_bg_opa(pill_id, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(pill_id, 0, 0);
  lv_obj_set_style_radius(pill_id, 16, 0);
  lv_obj_set_style_pad_all(pill_id, 0, 0);
  lv_obj_clear_flag(pill_id, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(pill_id, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *l_pill_id = makeTLabel(pill_id, STR_SLIM_PICK_ID,
                                   &lv_font_montserrat_ext_12, COL_PILL_BLUE_T, LV_SYMBOL_LIST "  ");
  lv_obj_center(l_pill_id);

  lv_obj_t *l_nt_sub = makeTLabel(s_left_notag, STR_SLIM_NO_NFC_SUB,
                                  &lv_font_montserrat_ext_12, COL_MUTED);
  lv_obj_set_width(l_nt_sub, CARD_W - 24);
  lv_obj_set_style_text_align(l_nt_sub, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(l_nt_sub, 12, 178);

  // ---- State 2b: Unknown NFC tag ----
  s_left_unknown = makeLayer(s_card_left);

  lv_obj_t *unk_ico_box = lv_obj_create(s_left_unknown);
  lv_obj_set_size(unk_ico_box, 44, 44);
  lv_obj_set_pos(unk_ico_box, (CARD_W - 44) / 2, 50);
  lv_obj_set_style_bg_opa(unk_ico_box, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_color(unk_ico_box, lv_color_hex(COL_WARN), 0);
  lv_obj_set_style_border_width(unk_ico_box, 2, 0);
  lv_obj_set_style_radius(unk_ico_box, 10, 0);
  lv_obj_set_style_pad_all(unk_ico_box, 0, 0);
  lv_obj_clear_flag(unk_ico_box, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(unk_ico_box, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_t *l_q = makeLabel(unk_ico_box, "?", &lv_font_montserrat_ext_22, COL_WARN);
  lv_obj_center(l_q);

  s_lbl_unk_title = makeLabel(s_left_unknown, T(STR_SLIM_UNKNOWN_TAG), &lv_font_montserrat_ext_18, COL_TEXT);
  lv_obj_set_width(s_lbl_unk_title, CARD_W - 16);
  lv_obj_set_style_text_align(s_lbl_unk_title, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(s_lbl_unk_title, 8, 110);

  s_pill_unk_link = lv_obj_create(s_left_unknown);
  lv_obj_set_size(s_pill_unk_link, 172, 32);
  lv_obj_set_pos(s_pill_unk_link, (CARD_W - 172) / 2, 146);
  lv_obj_set_style_bg_color(s_pill_unk_link, lv_color_hex(COL_PILL_AMB), 0);
  lv_obj_set_style_bg_opa(s_pill_unk_link, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(s_pill_unk_link, 0, 0);
  lv_obj_set_style_radius(s_pill_unk_link, 16, 0);
  lv_obj_set_style_pad_all(s_pill_unk_link, 0, 0);
  lv_obj_clear_flag(s_pill_unk_link, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(s_pill_unk_link, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *l_pill_unk = makeTLabel(s_pill_unk_link, STR_SLIM_CREATE_SPOOL,
                                    &lv_font_montserrat_ext_12, COL_PILL_AMB_T);
  lv_obj_center(l_pill_unk);

  s_lbl_unk_uid = makeLabel(s_left_unknown, "", &lv_font_montserrat_ext_12, 0x6b7280);
  lv_obj_set_width(s_lbl_unk_uid, CARD_W - 20);
  lv_obj_set_style_text_align(s_lbl_unk_uid, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(s_lbl_unk_uid, LV_LABEL_LONG_DOT);
  lv_obj_set_pos(s_lbl_unk_uid, 10, 224);

  // ---- State 3: Spool recognized (NFC or Spool by ID) ----
  s_left_recog = makeLayer(s_card_left);

  // Maker: the same 18 px as the colour name below it (muted tint keeps the order clear).
  s_lbl_rec_vendor = makeLabel(s_left_recog, "", &lv_font_montserrat_ext_18, COL_SUB_LIGHT);
  lv_obj_set_width(s_lbl_rec_vendor, CARD_W - 32);
  lv_label_set_long_mode(s_lbl_rec_vendor, LV_LABEL_LONG_DOT);
  lv_obj_set_pos(s_lbl_rec_vendor, 16, 14);

  s_lbl_rec_mat = makeLabel(s_left_recog, "-", &lv_font_montserrat_ext_48, COL_INK_LIGHT);
  lv_obj_set_width(s_lbl_rec_mat, CARD_W - 32);
  lv_label_set_long_mode(s_lbl_rec_mat, LV_LABEL_LONG_DOT);
  lv_obj_set_pos(s_lbl_rec_mat, 16, 40);

  s_lbl_rec_name = makeLabel(s_left_recog, "", &lv_font_montserrat_ext_18, COL_INK_LIGHT);
  lv_obj_set_width(s_lbl_rec_name, CARD_W - 32);
  lv_obj_set_height(s_lbl_rec_name, 46);
  lv_label_set_long_mode(s_lbl_rec_name, LV_LABEL_LONG_WRAP);
  lv_obj_set_pos(s_lbl_rec_name, 16, 98);

  lv_obj_t *pill_id_dark = lv_obj_create(s_left_recog);
  lv_obj_set_size(pill_id_dark, LV_SIZE_CONTENT, 28);
  lv_obj_set_pos(pill_id_dark, 16, 150);
  lv_obj_set_style_bg_color(pill_id_dark, lv_color_hex(COL_ID_PILL), 0);
  lv_obj_set_style_bg_opa(pill_id_dark, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(pill_id_dark, 0, 0);
  lv_obj_set_style_radius(pill_id_dark, 7, 0);
  lv_obj_set_style_pad_hor(pill_id_dark, 10, 0);
  lv_obj_set_style_pad_ver(pill_id_dark, 5, 0);
  lv_obj_clear_flag(pill_id_dark, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(pill_id_dark, LV_OBJ_FLAG_SCROLLABLE);

  s_lbl_rec_id = makeLabel(pill_id_dark, "ID: #0", &lv_font_montserrat_ext_14, COL_INK_LIGHT);
  lv_obj_center(s_lbl_rec_id);

  s_lbl_rec_db = makeLabel(s_left_recog, "DB Weight: ---", &lv_font_montserrat_ext_14, COL_INK_LIGHT);
  lv_obj_set_width(s_lbl_rec_db, CARD_W - 32);
  lv_label_set_long_mode(s_lbl_rec_db, LV_LABEL_LONG_DOT);
  lv_obj_set_pos(s_lbl_rec_db, 16, 200);
}

void buildRightCardViews() {
  // ---- State 1: Empty (NET WEIGHT 0 g -> Tap to Tare) ----
  s_right_empty = makeLayer(s_card_right);

  lv_obj_t *l_re_cap = makeTLabel(s_right_empty, STR_SLIM_NET_WEIGHT, &lv_font_montserrat_ext_14, COL_MUTED);
  lv_obj_set_width(l_re_cap, CARD_W - 20);
  lv_obj_set_style_text_align(l_re_cap, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_style_text_letter_space(l_re_cap, 1, 0);
  lv_obj_set_pos(l_re_cap, 10, 50);

  makeWeight(s_wl_re, s_right_empty, 10, 92, CARD_W - 20, true);
  s_lbl_re_weight = s_wl_re.num;

  s_lbl_re_hint = makeLabel(s_right_empty, "Tap to Tare", &lv_font_montserrat_ext_14, COL_MUTED);
  lv_obj_set_width(s_lbl_re_hint, CARD_W - 20);
  lv_obj_set_style_text_align(s_lbl_re_hint, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(s_lbl_re_hint, 10, 166);

  // ---- State 2 & 2b: Gross weight (no spool identified yet) ----
  s_right_gross = makeLayer(s_card_right);

  lv_obj_t *l_rg_cap = makeTLabel(s_right_gross, STR_SLIM_GROSS_WEIGHT, &lv_font_montserrat_ext_14, COL_MUTED);
  lv_obj_set_width(l_rg_cap, CARD_W - 20);
  lv_obj_set_style_text_align(l_rg_cap, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_style_text_letter_space(l_rg_cap, 1, 0);
  lv_obj_set_pos(l_rg_cap, 10, 46);

  makeWeight(s_wl_rg, s_right_gross, 10, 86, CARD_W - 20, true);
  setWeight(s_wl_rg, "---", false);
  s_lbl_rg_weight = s_wl_rg.num;

  s_lbl_rg_hint = makeLabel(s_right_gross, "Select spool to calculate net",
                            &lv_font_montserrat_ext_12, COL_MUTED);
  lv_obj_set_width(s_lbl_rg_hint, CARD_W - 20);
  lv_obj_set_style_text_align(s_lbl_rg_hint, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(s_lbl_rg_hint, 10, 156);

  lv_obj_t *bar_empty = lv_obj_create(s_right_gross);
  lv_obj_remove_style_all(bar_empty);
  lv_obj_set_size(bar_empty, 130, 8);
  lv_obj_set_pos(bar_empty, (CARD_W - 130) / 2, 182);
  lv_obj_set_style_bg_color(bar_empty, lv_color_hex(COL_LINE), 0);
  lv_obj_set_style_bg_opa(bar_empty, LV_OPA_COVER, 0);
  lv_obj_set_style_radius(bar_empty, 4, 0);
  lv_obj_clear_flag(bar_empty, LV_OBJ_FLAG_CLICKABLE);

  // ---- State 3: Recognized (NET WEIGHT + Bar + Save strip) ----
  s_right_recog = makeLayer(s_card_right);

  // Hierarchy (card 222 x 254): caption 14 px, weight 48 px + 22 px g,
  // 10 px blue bar (never the filament colour), 22 px percentage, then the
  // rounded Save bar at the bottom. The whole card is the tap target.
  lv_obj_t *l_rr_cap = makeTLabel(s_right_recog, STR_SLIM_NET_WEIGHT, &lv_font_montserrat_ext_14, COL_MUTED);
  lv_obj_set_style_text_letter_space(l_rr_cap, 1, 0);
  lv_obj_set_pos(l_rr_cap, 16, 18);

  makeWeight(s_wl_rr, s_right_recog, 16, 42, CARD_W - 32, false);
  s_lbl_rr_weight = s_wl_rr.num;

  lv_obj_t *bar_bg = lv_obj_create(s_right_recog);
  lv_obj_remove_style_all(bar_bg);
  lv_obj_set_size(bar_bg, BAR_W, 10);
  lv_obj_set_pos(bar_bg, 16, 122);
  lv_obj_set_style_bg_color(bar_bg, lv_color_hex(COL_LINE), 0);
  lv_obj_set_style_bg_opa(bar_bg, LV_OPA_COVER, 0);
  lv_obj_set_style_radius(bar_bg, 5, 0);
  lv_obj_clear_flag(bar_bg, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(bar_bg, LV_OBJ_FLAG_SCROLLABLE);

  s_bar_rr_fill = lv_obj_create(bar_bg);
  lv_obj_remove_style_all(s_bar_rr_fill);
  lv_obj_set_size(s_bar_rr_fill, 0, 10);
  lv_obj_set_pos(s_bar_rr_fill, 0, 0);
  lv_obj_set_style_bg_color(s_bar_rr_fill, lv_color_hex(COL_ACCENT), 0);
  lv_obj_set_style_bg_opa(s_bar_rr_fill, LV_OPA_COVER, 0);
  lv_obj_set_style_radius(s_bar_rr_fill, 5, 0);
  lv_obj_clear_flag(s_bar_rr_fill, LV_OBJ_FLAG_CLICKABLE);

  s_lbl_rr_pct = makeLabel(s_right_recog, "", &lv_font_montserrat_ext_22, COL_TEXT);
  lv_obj_set_width(s_lbl_rr_pct, CARD_W - 32);
  lv_obj_set_pos(s_lbl_rr_pct, 16, 142);

  s_strip_save = lv_obj_create(s_right_recog);
  lv_obj_remove_style_all(s_strip_save);
  lv_obj_set_size(s_strip_save, BAR_W, 44);
  lv_obj_set_pos(s_strip_save, 16, CARD_H - 44 - 16);
  lv_obj_set_style_bg_color(s_strip_save, lv_color_hex(COL_OK), 0);
  lv_obj_set_style_bg_opa(s_strip_save, LV_OPA_COVER, 0);
  lv_obj_set_style_radius(s_strip_save, 10, 0);
  lv_obj_clear_flag(s_strip_save, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(s_strip_save, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *l_save = makeTLabel(s_strip_save, STR_SLIM_SAVE_WEIGHT,
                                &lv_font_montserrat_ext_14, COL_INK_DARK);
  lv_obj_set_width(l_save, BAR_W - 8);
  lv_obj_set_style_text_align(l_save, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_center(l_save);
  s_lbl_save = l_save;

  // ---- State 3b: spool lifted, the hold time runs ("spool removed") ----
  // Replaces the right card until the display returns to "no spool" or the
  // spool is put back. A tap anywhere on it ends the wait at once.
  s_right_lifted = makeLayer(s_card_right);

  lv_obj_t *lf_ico = lv_obj_create(s_right_lifted);
  lv_obj_set_size(lf_ico, 64, 64);
  lv_obj_set_pos(lf_ico, (CARD_W - 64) / 2, 22);
  lv_obj_set_style_bg_color(lf_ico, lv_color_hex(COL_PILL_BLUE), 0);
  lv_obj_set_style_bg_opa(lf_ico, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(lf_ico, 0, 0);
  lv_obj_set_style_radius(lf_ico, LV_RADIUS_CIRCLE, 0);
  lv_obj_set_style_pad_all(lf_ico, 0, 0);
  lv_obj_clear_flag(lf_ico, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(lf_ico, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_t *lf_ico_l = makeLabel(lf_ico, LV_SYMBOL_HOME, &lv_font_montserrat_ext_28, COL_PILL_BLUE_T);
  lv_obj_center(lf_ico_l);

  lv_obj_t *lf_title = makeTLabel(s_right_lifted, STR_SLIM_LIFTED_TITLE,
                                  &lv_font_montserrat_ext_18, COL_TEXT);
  lv_obj_set_width(lf_title, CARD_W - 20);
  lv_obj_set_style_text_align(lf_title, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(lf_title, 10, 102);

  s_lbl_lf_sub = makeLabel(s_right_lifted, "", &lv_font_montserrat_ext_14, COL_MUTED);
  lv_obj_set_width(s_lbl_lf_sub, CARD_W - 20);
  lv_obj_set_style_text_align(s_lbl_lf_sub, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_pos(s_lbl_lf_sub, 10, 134);

  lv_obj_t *lf_pill = lv_obj_create(s_right_lifted);
  lv_obj_set_size(lf_pill, 188, 42);
  lv_obj_set_pos(lf_pill, (CARD_W - 188) / 2, CARD_H - 42 - 20);
  lv_obj_set_style_bg_color(lf_pill, lv_color_hex(COL_OK), 0);
  lv_obj_set_style_bg_opa(lf_pill, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(lf_pill, 0, 0);
  lv_obj_set_style_radius(lf_pill, 21, 0);
  lv_obj_set_style_pad_all(lf_pill, 0, 0);
  lv_obj_clear_flag(lf_pill, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(lf_pill, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_t *lf_pill_l = makeTLabel(lf_pill, STR_SLIM_LIFTED_BTN, &lv_font_montserrat_ext_14,
                                   COL_INK_LIGHT, LV_SYMBOL_LEFT "  ");
  lv_obj_center(lf_pill_l);
}

}  // namespace

static void buildSlimLayer() {
  lv_obj_t *base = lv_scr_act();

  s_slim_root = lv_obj_create(base);
  lv_obj_remove_style_all(s_slim_root);
  lv_obj_set_pos(s_slim_root, 0, 0);
  lv_obj_set_size(s_slim_root, 480, 319);
  lv_obj_set_style_bg_color(s_slim_root, lv_color_hex(COL_BG), 0);
  lv_obj_set_style_bg_opa(s_slim_root, LV_OPA_COVER, 0);
  lv_obj_clear_flag(s_slim_root, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(s_slim_root, LV_OBJ_FLAG_CLICKABLE);   // taps never reach Detail below

  s_slim_strip = lv_obj_create(base);
  lv_obj_remove_style_all(s_slim_strip);
  lv_obj_set_pos(s_slim_strip, 0, 319);
  lv_obj_set_size(s_slim_strip, 480, 1);
  lv_obj_set_style_bg_color(s_slim_strip, lv_color_hex(COL_BG), 0);
  lv_obj_set_style_bg_opa(s_slim_strip, LV_OPA_COVER, 0);
  lv_obj_clear_flag(s_slim_strip, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(s_slim_strip, LV_OBJ_FLAG_CLICKABLE);

  lv_obj_t *scr = s_slim_root;
  // ---- Header (y=0..46): error badges left, gear right ----
  lv_obj_t *hdr = lv_obj_create(scr);
  lv_obj_remove_style_all(hdr);
  lv_obj_set_size(hdr, 480, 46);
  lv_obj_set_pos(hdr, 0, 0);
  lv_obj_clear_flag(hdr, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_clear_flag(hdr, LV_OBJ_FLAG_CLICKABLE);

  lv_obj_t *badge_row = lv_obj_create(hdr);
  lv_obj_remove_style_all(badge_row);
  lv_obj_set_size(badge_row, 400, 46);
  lv_obj_set_pos(badge_row, 12, 0);
  lv_obj_set_flex_flow(badge_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(badge_row, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_column(badge_row, 6, 0);
  lv_obj_clear_flag(badge_row, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_clear_flag(badge_row, LV_OBJ_FLAG_CLICKABLE);

  s_badge_wifi    = makeErrorBadge(badge_row, LV_SYMBOL_WIFI " WiFi", COL_ERR_BG, COL_ERR, COL_ERR_TEXT);
  s_badge_bt      = makeErrorBadge(badge_row, LV_SYMBOL_BLUETOOTH " BT", COL_ERR_BG, COL_ERR, COL_ERR_TEXT);
  s_badge_backend = makeErrorBadge(badge_row, LV_SYMBOL_WARNING " FilaMan", COL_WARN_BG, COL_WARN,
                                   COL_WARN_TEXT, &s_lbl_badge_be);

  // Update shortcut: same pill as the badges above, but a button. The pill is
  // 24 px high, so the touch area is grown by 8 px on every side (40 px).
  s_btn_update = makeErrorBadge(badge_row, LV_SYMBOL_DOWNLOAD " Update", COL_WARN_BG, COL_WARN, COL_WARN_TEXT);
  lv_obj_add_flag(s_btn_update, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_set_ext_click_area(s_btn_update, 8);
  lv_obj_set_style_bg_color(s_btn_update, lv_color_hex(COL_WARN_PRESS), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(s_btn_update, 2, LV_STATE_PRESSED);
  lv_obj_set_style_shadow_width(s_btn_update, 0, 0);
  lv_obj_add_event_cb(s_btn_update, [](lv_event_t *) {
    logSD("UI: Button -> Update shortcut (State 1)");
    showOtaGithubScreenFromMain();
  }, LV_EVENT_CLICKED, NULL);

  // Clock, centred in the header on the gear's centre line. Hidden until
  // applySlimClock() has a valid time.
  s_lbl_clock = makeLabel(hdr, "", &lv_font_montserrat_ext_18, 0xC8D0DC);
  lv_obj_align(s_lbl_clock, LV_ALIGN_CENTER, 0, 2);
  lv_obj_add_flag(s_lbl_clock, LV_OBJ_FLAG_HIDDEN);

  s_btn_gear = lv_btn_create(hdr);
  lv_obj_set_size(s_btn_gear, 44, 38);
  lv_obj_align(s_btn_gear, LV_ALIGN_RIGHT_MID, -12, 2);
  lv_obj_set_style_bg_color(s_btn_gear, lv_color_hex(COL_CARD), 0);
  lv_obj_set_style_bg_color(s_btn_gear, lv_color_hex(COL_CARD_PRESS), LV_STATE_PRESSED);
  lv_obj_set_style_border_color(s_btn_gear, lv_color_hex(COL_LINE), 0);
  lv_obj_set_style_border_width(s_btn_gear, 1, 0);
  lv_obj_set_style_radius(s_btn_gear, 10, 0);
  lv_obj_set_style_shadow_width(s_btn_gear, 0, 0);
  lv_obj_add_event_cb(s_btn_gear, [](lv_event_t *) {
    logSD("UI: Button -> Settings (gear)");
    showSettingsScreen();
  }, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl_gear = makeLabel(s_btn_gear, LV_SYMBOL_SETTINGS, &lv_font_montserrat_ext_18, COL_TEXT);
  lv_obj_center(lbl_gear);
  // Update notification dot sits on the gear (was on the burger button).
  s_slim_badge = createUpdateBadge(s_btn_gear);

  // ---- Cards ----
  auto makeCard = [](lv_obj_t *parent, int x) {
    lv_obj_t *c = lv_obj_create(parent);
    lv_obj_remove_style_all(c);
    lv_obj_set_size(c, CARD_W, CARD_H);
    lv_obj_set_pos(c, x, CARD_Y);
    lv_obj_set_style_bg_color(c, lv_color_hex(COL_CARD), 0);
    lv_obj_set_style_bg_opa(c, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(c, lv_color_hex(COL_LINE), 0);
    lv_obj_set_style_border_width(c, 1, 0);
    lv_obj_set_style_radius(c, 16, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_clear_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    return c;
  };
  s_card_left  = makeCard(scr, CARD_LX);
  s_card_right = makeCard(scr, CARD_RX);
  lv_obj_add_event_cb(s_card_left,  onLeftCardClick,  LV_EVENT_CLICKED, NULL);
  lv_obj_add_event_cb(s_card_right, onRightCardClick, LV_EVENT_CLICKED, NULL);

  buildLeftCardViews();
  buildRightCardViews();



  lv_timer_create(refreshTimerCb, 250, NULL);
}

static void slimRefreshIfVisible() {
  if (slimVisible()) refreshTwoCardUI();
}

// ============================================================
//  LAYOUT MODE (Settings > Display > Layout)
// ============================================================
static bool s_mode_slim   = true;
static bool s_mode_loaded = false;

bool mainScreenSlim() {
  if (!s_mode_loaded) {
    s_mode_slim   = prefsGetBool(MAIN_LAYOUT_PREF_KEY, true);
    s_mode_loaded = true;
  }
  return s_mode_slim;
}

void setMainScreenSlim(bool slim) {
  s_mode_slim   = slim;
  s_mode_loaded = true;
  prefsPutBool(MAIN_LAYOUT_PREF_KEY, slim);
  logSDf("UI: main layout -> %s", slim ? "Slim" : "Detail");
  uiThemeApplySlimMode(slim);
  applyMainScreenMode();
}

bool mainScreenClockEnabled() { return clockPref(); }

void setMainScreenClockEnabled(bool on) {
  s_clock_pref        = on;
  s_clock_pref_loaded = true;
  prefsPutBool(SHOW_CLOCK_PREF_KEY, on);
  logSDf("UI: clock -> %s", on ? "on" : "off");
  applySlimClock(true);
}

void applyMainScreenMode() {
  if (!s_slim_root) return;   // before buildUI()
  const bool slim = mainScreenSlim();
  if (slim) {
    lv_obj_clear_flag(s_slim_root,  LV_OBJ_FLAG_HIDDEN);
    lv_obj_clear_flag(s_slim_strip, LV_OBJ_FLAG_HIDDEN);
  } else {
    lv_obj_add_flag(s_slim_root,  LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_flag(s_slim_strip, LV_OBJ_FLAG_HIDDEN);
  }
  // showUpdateBadges() writes through lbl_burger_badge only, so it points at
  // the dot of the layout that is showing.
  lbl_burger_badge = slim ? s_slim_badge : s_detail_badge;
  if (lbl_burger_badge) {
    if (update_available) lv_obj_clear_flag(lbl_burger_badge, LV_OBJ_FLAG_HIDDEN);
    else                  lv_obj_add_flag(lbl_burger_badge, LV_OBJ_FLAG_HIDDEN);
  }
  s_upd_show      = update_available;
  s_upd_btn_shown = !s_upd_btn_shown;   // force applyUpdateShortcut() to write
  if (slim) {
    // Force a full repaint: nothing was refreshed while the layer was hidden.
    s_cur_state        = UI_ST_NONE;
    s_prev_badges_init = false;
    updateErrorBadges();
    applySlimClock(true);
    refreshTwoCardUI();
  } else {
    applyUpdateShortcut();
    updateHeaderStatus();
  }
}

// ============================================================
//  BUILD: Detail first (unchanged original), Slim layer on top
// ============================================================
void buildUI() {
  const bool slim = mainScreenSlim();
  // Always build the Detail main screen with the user's original/backend palette
  // so toggling Slim -> Detail reverts the entire UI cleanly without a reboot.
  if (slim) uiThemeApplySlimMode(false);
  buildDetailUI();
  s_detail_badge = lbl_burger_badge;
  if (slim) uiThemeApplySlimMode(true);
  buildSlimLayer();
  applyMainScreenMode();
}

// A weight reached the backend (manual save or Auto-Weight): State 3's strip
// confirms it for a moment. Picked up by the next refresh, so it is safe from
// any task context that runs on the UI loop.
void mainScreenWeightSaved() {
  s_saved_until = millis() + SAVED_FEEDBACK_MS;
  if (s_saved_until == 0) s_saved_until = 1;
  logSD("UI: weight saved -> confirmation strip");
}

void mainScreenUpdateShortcut(bool update_waiting) {
  s_upd_show = update_waiting;
  applyUpdateShortcut();
}
