#include "backend_screen.h"

#include <Arduino.h>
#include <lvgl.h>
#include <cstring>

// Ahead of lang.h: bambuddy_api.h pulls in ArduinoJson, whose template
// parameter T collides with the T() macro.
#include "services/bambuddy_api.h"

#include "app/app_state.h"
#include "app/deferred_actions.h"
#include "hardware/sd_logger.h"
#include "services/backend.h"
#include "services/backend_profiles.h"
#include "header_status.h"
#include "lang.h"
#include "navigation.h"
#include "ota_browser.h"
#include "tag_display.h"
#include "app/backend_switch.h"
#include "backend_mark_images.h"
#include "ui_common.h"
#include "setup_frame.h"
#include "info_screen.h"
#include "wifi_setup_screen.h"
#include "theme.h"

// Switching the mode has to happen outside this screen's own event callback,
// otherwise the callback would delete the button it is currently running on.
// The flag is consumed in appLoop(), which rebuilds the screen.
static BackendMode s_pending_mode = BACKEND_SPOOLMAN;
static bool s_mode_change_pending = false;
// A tile picked in the setup: once the mode is set, the address is next.
static bool s_then_address = false;

static void applyPendingModeChange() {
  if (!s_mode_change_pending) return;
  s_mode_change_pending = false;
  // With the colours following the backend, this switch may move the panel
  // into another family. A palette is read at boot, so the restart is offered
  // the way the language screen offers it; appLoop() opens the question on
  // its next pass, over the rebuilt screen. Asked before the switch, which
  // changes what "the current backend" is.
  const bool palette_moves = !setup_active && uiThemeFollowMoves(s_pending_mode, BP_SPOOLMAN);
  // One switch for both entry points. What it lets go of used to be spelled
  // out here and stopped after three steps - see app/backend_switch.cpp.
  backendApplyMode(s_pending_mode);
  if (palette_moves) {
    logSD("Theme: the backend switch moves the palette, restart offered");
    show_reboot_pending = true;
    show_reboot_for_theme = true;
  }
}

// ---- layout ----------------------------------------------------------------
// Two rows of three columns, the backends on the user's own network over the
// online services, on the settings page and on the setup step alike (Nikolai,
// 04.12.2026). 146 px columns with 9 px between fill the 456 px inside the
// 12 px margins; "BamBuddy" with its mark takes 131 px of one at font 16.
#define BK_COL_W          146
#define BK_COL_X0          12
#define BK_COL_STEP       155
#define BK_MARK_PX         32   // backendMarkImage()
#define BK_MARK_GAP         6
// The settings page: the rows, the address, one line of credentials, the pair
// of buttons.
#define BK_SEG_H           48
#define BK_ROW1_Y          52
#define BK_ROW2_Y         106
#define BK_ROW_NOTE_W     130   // the online row's caption, in its empty third column
#define BK_ROW_NOTE_GAP    17   // 8 px further in than that column starts
#define BK_NAV_X           16
#define BK_NAV_Y          164
#define BK_NAV_W          448
#define BK_NAV_H           52
#define BK_CRED_Y         225
#define BK_CRED_X1         24
#define BK_CRED_X2        250
#define BK_CRED_GAP         6
#define BK_BTN_W          216
#define BK_BTN_H           44
#define BK_BTN_X1          16
#define BK_BTN_X2         248
#define BK_BTN_Y          256
#define BK_SPOOLMAN_OPTS_X 132   // centred: Spoolman has no browser button beside it
#define BK_SPOOLMAN_OPTS_Y 232   // 16 px under the address, nothing in between
#define BK_ONLINE_VALUE_W 400
// The setup step: taller buttons, each row under its caption, above the bar.
#define BK_TILE_H          60
#define BK_CAP_X           14
#define BK_SETUP_CAP1_Y    52
#define BK_SETUP_ROW1_Y    70
#define BK_SETUP_CAP2_Y   142
#define BK_SETUP_ROW2_Y   160

// Full width row that opens another screen: title on top, a value line under
// it and an arrow on the right. Shared by the address row and the online
// service's row, which are the same shape.
static lv_obj_t* addNavRow(lv_obj_t *parent, const char *title,
                           const char *value, uint32_t value_color,
                           lv_event_cb_t cb) {
  lv_obj_t *row = lv_btn_create(parent);
  lv_obj_set_size(row, BK_NAV_W, BK_NAV_H);
  lv_obj_set_pos(row, BK_NAV_X, BK_NAV_Y);
  lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_ROW), 0);
  lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_radius(row, 10, 0);
  lv_obj_set_style_shadow_width(row, 0, 0);
  lv_obj_set_style_border_width(row, 1, 0);
  lv_obj_set_style_border_color(row, lv_color_hex(UI_COL_ROW_PRESSED), 0);
  lv_obj_add_event_cb(row, cb, LV_EVENT_CLICKED, NULL);

  lv_obj_t *l = lv_label_create(row);
  lv_label_set_text(l, title);
  lv_obj_set_style_text_color(l, lv_color_hex(UI_COL_INK), 0);
  lv_obj_set_style_text_font(l, &lv_font_montserrat_ext_16, 0);
  lv_obj_align(l, LV_ALIGN_LEFT_MID, 8, -11);

  lv_obj_t *s = lv_label_create(row);
  lv_label_set_text(s, value);
  lv_obj_set_style_text_color(s, lv_color_hex(value_color), 0);
  lv_obj_set_style_text_font(s, &lv_font_montserrat_ext_14, 0);
  lv_obj_align(s, LV_ALIGN_LEFT_MID, 8, 12);

  lv_obj_t *a = lv_label_create(row);
  lv_label_set_text(a, LV_SYMBOL_RIGHT);
  lv_obj_set_style_text_color(a, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(a, &lv_font_montserrat_ext_18, 0);
  lv_obj_align(a, LV_ALIGN_RIGHT_MID, -10, 0);
  return row;
}

// One credential under the address: its name, then its state beside it. They
// are statements, not buttons, so the two share one line of the small font
// (Nikolai, 04.12.2026); the room went to the second row of backends. value
// replaces the set/missing wording: not everything worth showing beside a
// credential is one - BamBuddy's active database has a name, not a state.
struct CredentialCell {
  const char *label;
  bool        present;
  const char *value;     // nullptr: set or missing
};

// The right cell may run to the panel's edge: French "Jeton d'appareil" and
// "en mémoire" take 211 px from x = 250.
static void addCredentialCell(lv_obj_t *parent, int x, const CredentialCell &c) {
  lv_obj_t *l = lv_label_create(parent);
  lv_label_set_text(l, c.label);
  lv_obj_set_style_text_color(l, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(l, UI_FONT_SMALL, 0);
  lv_obj_set_pos(l, x, BK_CRED_Y);

  lv_obj_t *v = lv_label_create(parent);
  lv_label_set_text(v, c.value ? c.value : T(c.present ? STR_BACKEND_SET : STR_BACKEND_MISSING));
  // A free value is a statement of fact, not a warning - it gets the calm
  // colour rather than the green/amber of a credential.
  lv_obj_set_style_text_color(v, lv_color_hex(c.value ? UI_COL_INK : (c.present ? UI_COL_OK_TEXT_2 : UI_COL_WARN)), 0);
  lv_obj_set_style_text_font(v, UI_FONT_SMALL, 0);
  lv_obj_align_to(v, l, LV_ALIGN_OUT_RIGHT_MID, BK_CRED_GAP, 0);
}

// A quiet button of the pair under the credentials: a label and an arrow.
static lv_obj_t *addPairButton(lv_obj_t *parent, int x, int y, int str, uint32_t ink) {
  lv_obj_t *b = lv_btn_create(parent);
  lv_obj_set_size(b, BK_BTN_W, BK_BTN_H);
  lv_obj_set_pos(b, x, y);
  lv_obj_set_style_bg_color(b, lv_color_hex(UI_COL_ROW), 0);
  lv_obj_set_style_bg_color(b, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_radius(b, 8, 0);
  lv_obj_set_style_shadow_width(b, 0, 0);
  lv_obj_set_style_border_width(b, 1, 0);
  lv_obj_set_style_border_color(b, lv_color_hex(UI_COL_LINE), 0);
  lv_obj_t *l = lv_label_create(b);
  char text[40];
  snprintf(text, sizeof(text), "%s  " LV_SYMBOL_RIGHT, T(str));
  lv_label_set_text(l, text);
  lv_obj_set_style_text_color(l, lv_color_hex(ink), 0);
  lv_obj_set_style_text_font(l, UI_FONT_BODY, 0);
  lv_obj_center(l);
  return b;
}

// The active backend's own settings, behind one button for all of them.
static void addOptionsButton(lv_obj_t *parent, int x, int y, lv_event_cb_t cb) {
  lv_obj_add_event_cb(addPairButton(parent, x, y, STR_BTN_MORE_OPTIONS, UI_COL_INK_2), cb,
                      LV_EVENT_CLICKED, NULL);
}

// Opens the device web server and shows its address. Every backend with a key
// to enter needs it, so it lives here rather than inline.
static void addWebSetupButton(lv_obj_t *parent, int x) {
  lv_obj_add_event_cb(addPairButton(parent, x, BK_BTN_Y, STR_BTN_WEB_SETUP, UI_COL_ACCENT), [](lv_event_t *e) {
    logSD("BTN: Backend -> Web interface");
    // Safe to call directly: this only hides the backend screen, the one it
    // deletes and rebuilds is the web screen.
    showOtaBrowserScreen(WEB_CTX_BACKEND);
  }, LV_EVENT_CLICKED, NULL);
}

// ---- the two rows of backends -----------------------------------------------
struct ChoiceButton {
  int         col;
  int         y;
  int         h;
  BackendMark mark;
  const char *text;
  int         sub_str;   // a line under the name, 0 for none
  bool        active;
};

static int textWidth(const char *s, const lv_font_t *font) {
  return lv_txt_get_width(s, strlen(s), font, 0, LV_TEXT_FLAG_NONE);
}

// One button: the backend's mark and its name side by side, centred as a
// pair, with an optional line under the name. Placed by hand rather than by
// flex, so uiSegmentLook() finds every label as a direct child.
static lv_obj_t *addChoiceButton(lv_obj_t *scr, const ChoiceButton &c) {
  lv_obj_t *b = lv_btn_create(scr);
  lv_obj_set_size(b, BK_COL_W, c.h);
  lv_obj_set_pos(b, BK_COL_X0 + c.col * BK_COL_STEP, c.y);
  lv_obj_set_style_radius(b, UI_RADIUS_ROW, 0);
  lv_obj_set_style_pad_all(b, 0, 0);

  const lv_img_dsc_t *mark = backendMarkImage(c.mark);
  const char *sub = c.sub_str ? T(c.sub_str) : nullptr;
  const int text_w = LV_MAX(textWidth(c.text, UI_FONT_BODY), sub ? textWidth(sub, UI_FONT_CAPTION) : 0);
  const int mark_w = mark ? BK_MARK_PX + BK_MARK_GAP : 0;
  const int x = LV_MAX(0, (BK_COL_W - mark_w - text_w) / 2);
  if (mark) {
    lv_obj_t *img = lv_img_create(b);
    lv_img_set_src(img, mark);
    lv_obj_align(img, LV_ALIGN_LEFT_MID, x, 0);
  }
  lv_obj_t *name = lv_label_create(b);
  lv_label_set_text(name, c.text);
  lv_obj_set_style_text_font(name, UI_FONT_BODY, 0);
  lv_obj_align(name, LV_ALIGN_LEFT_MID, x + mark_w, sub ? -lv_font_get_line_height(UI_FONT_CAPTION) / 2 : 0);
  lv_obj_t *sub_lbl = nullptr;
  if (sub) {
    sub_lbl = lv_label_create(b);
    lv_label_set_text(sub_lbl, sub);
    lv_obj_set_style_text_font(sub_lbl, UI_FONT_CAPTION, 0);
    lv_obj_align(sub_lbl, LV_ALIGN_LEFT_MID, x + mark_w, lv_font_get_line_height(UI_FONT_BODY) / 2);
  }
  uiSegmentLook(b, c.active ? SEG_PICKED : SEG_OFF);
  // What a service costs is read before the tap, in the amber of "needs an
  // account", whether it is the active one or not.
  if (sub_lbl) lv_obj_set_style_text_color(sub_lbl, lv_color_hex(UI_COL_WARN), 0);
  return b;
}

// The setup: a tap sets the mode, and the address comes next.
static void onBackendTile(lv_event_t *e) {
  const BackendMode m = (BackendMode)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
  logSDf("BTN: Backend setup -> %s", backendModeName(m));
  s_pending_mode = m;
  // On an online service the mode is already Spoolman, and the local server is
  // still a change.
  s_mode_change_pending = (m != backendMode()) || backendProfileIsOnline();
  s_then_address = true;
  show_backend_pending = true;   // the switch runs on the loop, then the address
}

// The settings: a tap switches, and the page is built again around it.
static void onLocalSegment(lv_event_t *e) {
  BackendMode m = (BackendMode)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
  if (m == backendMode() && !backendProfileIsOnline()) return;   // already active
  logSDf("BTN: Backend -> %s", backendModeName(m));   // m, not the active mode
  s_pending_mode = m;
  s_mode_change_pending = true;
  show_backend_pending = true;                  // rebuild from appLoop()
}

// A partner with its key switches at once and opens the browser, as a pick on
// the online page always did. In the setup that browser is the next step.
// Without its key it would answer nothing but errors: the active backend
// stays, the key cards show where the key is made and entered, and the
// browser's "Check and connect" switches (Nikolai, 04.12.2026).
static void onPartnerButton(lv_event_t *e) {
  const uint8_t id = (uint8_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
  if (!setup_active && backendProfileId() == id) return;   // already active
  if (!setup_active && !backendProfileHasSecret(id)) {
    logSDf("BTN: Backend -> %s, no key yet: key steps", backendProfile(id).key);
    // Safe to call directly, as for the browser button: this only hides the
    // backend screen.
    showPartnerKeyScreen(id);
    return;
  }
  logSDf("BTN: Backend -> %s", backendProfile(id).key);
  pending_backend_profile = id;
  online_pick_pending = true;   // the switch and the browser run on the loop
}

// Opens a page rather than switching, and the arrow says so. Tappable while
// active too: that is the way to the address of the service.
static void onInternetButton(lv_event_t *e) {
  logSD("BTN: Backend -> Internet");
  show_online_pending = true;
}

// The first row: the backends on the user's own network.
static void addLocalButtons(lv_obj_t *scr, int y, int h) {
  const bool online = backendProfileIsOnline();
  size_t n = 0;
  const BackendInfo *rows = backendInfoList(&n);
  for (size_t i = 0; i < n; i++) {
    const BackendMode m = rows[i].mode;
    const ChoiceButton c = { (int)i, y, h, backendModeMark(m), backendModeName(m), 0,
                             !online && m == backendMode() };
    lv_obj_t *b = addChoiceButton(scr, c);
    // The mode is stored in user_data so one callback serves every button.
    lv_obj_set_user_data(b, (void *)(intptr_t)m);
    lv_obj_add_event_cb(b, setup_active ? onBackendTile : onLocalSegment, LV_EVENT_CLICKED, NULL);
  }
}

// The second row: each partner with a button of its own, then "Internet" for
// every other service. A partner that needs an account says what it costs
// under its name. Returns the last button, for a caption beside it.
static lv_obj_t *addOnlineButtons(lv_obj_t *scr, int y, int h) {
  const bool online = backendProfileIsOnline();
  int col = 0;
  for (size_t i = 0; i < BACKEND_ONLINE_COUNT; i++) {
    const uint8_t id = BACKEND_ONLINE_ORDER[i];
    if (!backendProfileIsPartner(id)) continue;
    const BackendProfile &p = backendProfile(id);
    const ChoiceButton c = { col++, y, h, backendProfileMark(id), p.name,
                             p.account_url[0] ? STR_BACKEND_PRO_PLAN : 0,
                             online && backendProfileId() == id };
    lv_obj_t *b = addChoiceButton(scr, c);
    lv_obj_set_user_data(b, (void *)(intptr_t)id);
    lv_obj_add_event_cb(b, onPartnerButton, LV_EVENT_CLICKED, NULL);
  }
  char label[24];
  snprintf(label, sizeof(label), "%s " LV_SYMBOL_RIGHT, T(STR_BACKEND_INTERNET));
  const ChoiceButton net = { col, y, h, BACKEND_MARK_NONE, label, 0,
                             online && !backendProfileIsPartner(backendProfileId()) };
  lv_obj_t *b = addChoiceButton(scr, net);
  lv_obj_add_event_cb(b, onInternetButton, LV_EVENT_CLICKED, NULL);
  return b;
}

static lv_obj_t *addCaption(lv_obj_t *scr, int str) {
  lv_obj_t *l = lv_label_create(scr);
  lv_label_set_text(l, T(str));
  lv_obj_set_style_text_font(l, UI_FONT_CAPTION, 0);
  lv_obj_set_style_text_color(l, lv_color_hex(UI_COL_INK_SOFT), 0);
  return l;
}

// In the setup this is a step, not a settings page: one question, answered
// by a tap, which leads straight on to the address - the same way a tap on a
// network leads to its password. Each row says once what its buttons share.
static void buildBackendSetupStep(lv_obj_t *scr, const char *title) {
  setupHeader(scr, title, SETUP_STEP_BACKEND, [](lv_event_t *e) {
    logSD("BTN: Backend setup -> Back (WiFi)");
    // "Connected" only while it is; a link that dropped meanwhile goes back
    // to the list to be chosen again.
    if (wifi_ok) showWifiConnectedScreen();
    else         showWifiSetupScreen();
  });

  lv_obj_set_pos(addCaption(scr, STR_BACKEND_ROW_LOCAL), BK_CAP_X, BK_SETUP_CAP1_Y);
  addLocalButtons(scr, BK_SETUP_ROW1_Y, BK_TILE_H);
  lv_obj_set_pos(addCaption(scr, STR_BACKEND_ROW_ONLINE), BK_CAP_X, BK_SETUP_CAP2_Y);
  addOnlineButtons(scr, BK_SETUP_ROW2_Y, BK_TILE_H);

  SetupBar bar = setupActionBar(scr, nullptr, nullptr, T(STR_SETUP_NO_SERVER), [](lv_event_t *e) {
    logSD("BTN: Backend setup -> Docs");
    showQRPopup(QR_DOCS);
  });
  setupBarMainOutline(bar);
}

// The settings: the two rows, and the online row's caption in its third
// column, where it wraps to two lines.
static void addBackendRows(lv_obj_t *scr) {
  addLocalButtons(scr, BK_ROW1_Y, BK_SEG_H);
  lv_obj_t *last = addOnlineButtons(scr, BK_ROW2_Y, BK_SEG_H);
  lv_obj_t *note = addCaption(scr, STR_BACKEND_ROW_ONLINE);
  lv_label_set_long_mode(note, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(note, BK_ROW_NOTE_W);
  lv_obj_align_to(note, last, LV_ALIGN_OUT_RIGHT_MID, BK_ROW_NOTE_GAP, 0);
}

// What an online service shows instead of the address: which one and where,
// its key and what the account has to be, then the same pair as FilaMan and
// BamBuddy.
static void addOnlineRows(lv_obj_t *scr) {
  char host[48];
  backendProfileShortHost(backendHost(), host, sizeof(host));
  char value[96];
  snprintf(value, sizeof(value), "%s - %s", backendName(), host[0] ? host : T(STR_BTN_WIFI_NONE));
  lv_obj_t *row = addNavRow(scr, T(STR_ONLINE_SERVICE), value,
                            host[0] ? UI_COL_GOOD : UI_COL_WARN, [](lv_event_t *e) {
    logSD("BTN: Backend -> Online service");
    show_online_pending = true;
  });
  lv_obj_t *value_lbl = lv_obj_get_child(row, 1);
  lv_label_set_long_mode(value_lbl, LV_LABEL_LONG_DOT);
  lv_obj_set_width(value_lbl, BK_ONLINE_VALUE_W);
  // A partner's address is built in: nothing to choose there, so no arrow and
  // no tap. Its button above is where it is picked.
  if (backendProfileIsPartner(backendProfileId())) {
    lv_obj_clear_flag(row, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_flag(lv_obj_get_child(row, 2), LV_OBJ_FLAG_HIDDEN);
  }

  addCredentialCell(scr, BK_CRED_X1, { T(STR_BACKEND_APIKEY), spoolmanAuthActive(), nullptr });
  if (backendProfile(backendProfileId()).account_url[0]) {
    addCredentialCell(scr, BK_CRED_X2, { T(STR_ONLINE_ACCOUNT), false, T(STR_ONLINE_PRO) });
  }
  addOptionsButton(scr, BK_BTN_X1, BK_BTN_Y, [](lv_event_t *e) {
    logSD("BTN: Backend -> Online options");
    show_spoolman_options_pending = true;
  });
  addWebSetupButton(scr, BK_BTN_X2);
}

// The address row, opening the numpad screen.
static void addAddressRow(lv_obj_t *scr) {
  const char *h = backendHost();
  // An address without a port silently goes to port 80. FilaMan listens on
  // 8083 and BamBuddy on 8000 by default, so flag a missing port in amber
  // rather than green.
  const bool port_missing = h && h[0] && !strchr(h, ':');
  addNavRow(scr, T(STR_BACKEND_ADDRESS), (h && h[0]) ? h : T(STR_BTN_WIFI_NONE),
            port_missing ? UI_COL_WARN : UI_COL_GOOD, [](lv_event_t *e) {
    logSD("BTN: Backend -> Address");
    show_spoolman_pending = true;
  });
}

// FilaMan needs two tokens because it has no per device permissions. Both
// are entered in the browser, a 49 character key cannot be typed on a numpad
// that only has digits, dot and colon. Left of the browser button: the
// FilaMan only settings, which are expected to grow and therefore live behind
// their own screen.
static void addFilamanRows(lv_obj_t *scr) {
  addCredentialCell(scr, BK_CRED_X1, { T(STR_BACKEND_APIKEY), filamanApiKey()[0] != '\0', nullptr });
  addCredentialCell(scr, BK_CRED_X2, { T(STR_BACKEND_DEVICE_TOKEN), filamanDeviceToken()[0] != '\0', nullptr });
  addOptionsButton(scr, BK_BTN_X1, BK_BTN_Y, [](lv_event_t *e) {
    logSD("BTN: Backend -> FilaMan options");
    show_filaman_options_pending = true;
  });
  addWebSetupButton(scr, BK_BTN_X2);
}

// One key instead of two, and an empty one is a valid state: an instance with
// authentication switched off answers without it. Entered in the browser for
// the same reason as FilaMan's, a 46 character key cannot be typed on a
// numpad. Beside it: which database the answers actually come from - both are
// "what this connection is", and it is the one thing about BamBuddy that can
// change without the scale being touched. Product names, so not translated.
static void addBambuddyRows(lv_obj_t *scr) {
  const char *inventory = (bbInventoryMode() == BB_INV_SPOOLMAN) ? "Spoolman" : "BamBuddy";
  addCredentialCell(scr, BK_CRED_X1, { T(STR_BACKEND_APIKEY), bambuddyApiKey()[0] != '\0', nullptr });
  addCredentialCell(scr, BK_CRED_X2, { T(STR_BACKEND_INVENTORY), false, inventory });
  addOptionsButton(scr, BK_BTN_X1, BK_BTN_Y, [](lv_event_t *e) {
    logSD("BTN: Backend -> BamBuddy options");
    show_bambuddy_options_pending = true;
  });
  addWebSetupButton(scr, BK_BTN_X2);
}

void buildBackendScreen() {
  logSD("BUILD: BackendScreen");
  applyPendingModeChange();
  // Nothing to rebuild for a tile picked in the setup: the address takes over
  // in this same loop pass.
  if (s_then_address) {
    s_then_address = false;
    show_spoolman_pending = true;
    return;
  }
  releaseScreen(&scr_backend);

  char buf_title[32];
  copyT(buf_title, sizeof(buf_title), STR_BACKEND_TITLE);

  scr_backend = buildOverlayScreen();

  if (setup_active) {
    buildBackendSetupStep(scr_backend, buf_title);
    return;
  }
  buildSubHeader(scr_backend, buf_title, [](lv_event_t *e) {
    logSD("BTN: Backend -> Back");
    show_connection_from_spoolman_pending = true;
  });

  addBackendRows(scr_backend);
  if (backendProfileIsOnline()) {
    addOnlineRows(scr_backend);
    return;
  }
  addAddressRow(scr_backend);

  // --- Spoolman only settings ------------------------------------
  // The extra fields used to sit here as a row of their own. They moved into
  // the options screen so all three backends now hang their own settings off
  // the same "More options" button instead of one of them being special.
  //
  // Spoolman only by nature: FilaMan calls them system extra fields, which sit
  // behind a different endpoint and need admin rights, and BamBuddy has a fixed
  // schema with no extra fields at all.
  if (backendMode() == BACKEND_SPOOLMAN) {
    addOptionsButton(scr_backend, BK_SPOOLMAN_OPTS_X, BK_SPOOLMAN_OPTS_Y, [](lv_event_t *e) {
      logSD("BTN: Backend -> Spoolman options");
      show_spoolman_options_pending = true;
    });
  }

  if (backendIsFilaMan())  addFilamanRows(scr_backend);
  if (backendIsBamBuddy()) addBambuddyRows(scr_backend);
}
