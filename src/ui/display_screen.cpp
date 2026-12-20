#include "display_screen.h"
#include "main_screen.h"
#include "navigation.h"
#include "app/app_state.h"

#include <Arduino.h>
#include <lvgl.h>
#include <stdint.h>

#include "hardware/display.h"
#include "hardware/sound.h"
#include "hardware/sd_logger.h"
#include "lang.h"
#include "services/prefs_store.h"
#include "app/spool_hold.h"
#include "ui_common.h"
#include "theme.h"



// Called from the click callback of a button that lives inside the screen it
// replaces. buildDisplayScreen() opens with releaseScreen(), which frees the
// old one through lv_obj_del_async() at the end of the current
// lv_timer_handler() pass - so the object under the running callback stays
// alive until the callback has returned. The synchronous lv_obj_del() that
// used to stand here freed it mid-dispatch and only survived because nothing
// touched the target afterwards.
static void rebuildDisplayScreen() {
  buildDisplayScreen();
  lv_obj_clear_flag(scr_display, LV_OBJ_FLAG_HIDDEN);
}

// Which half of the Display/Sound screen is showing. The two share one tile in
// Settings because there was no room for a fifth one, and the display half
// already fills its page. Kept across visits, like any other screen state.
// A third tab, Layout, picks the main screen layout (Slim / Detail).
enum { TAB_DISPLAY = 0, TAB_SOUND = 1, TAB_LAYOUT = 2, TAB_COUNT = 3 };
static int s_tab = TAB_DISPLAY;

static void buildDisplayTab(lv_obj_t *body);
static void buildSoundTab(lv_obj_t *scr);
static void buildLayoutTab(lv_obj_t *scr);

// The two tabs sit in the header between back and close, where the title used
// to be, so neither half loses a pixel of its page to them.
static void buildTabs(lv_obj_t *scr) {
  // Three tabs between back and close (both sit inside the outer 60 px).
  const int TAB_W = 116, TAB_H = 40, TAB_Y = 4, TAB_GAP = 6;
  const int x0 = (LV_HOR_RES - TAB_COUNT * TAB_W - (TAB_COUNT - 1) * TAB_GAP) / 2;
  const char *labels[TAB_COUNT] = { T(STR_DISPLAY_TITLE), T(STR_SOUND_TITLE), T(STR_SLIM_LAYOUT_TAB) };
  for (int i = 0; i < TAB_COUNT; i++) {
    const bool active = (s_tab == i);
    lv_obj_t *b = lv_btn_create(scr);
    lv_obj_set_size(b, TAB_W, TAB_H);
    lv_obj_set_pos(b, x0 + i * (TAB_W + TAB_GAP), TAB_Y);
    lv_obj_set_style_radius(b, UI_RADIUS_BTN, 0);
    lv_obj_t *l = lv_label_create(b);
    lv_label_set_text(l, labels[i]);
    lv_obj_set_style_text_font(l, UI_FONT_BODY, 0);
    lv_obj_center(l);
    // The same look as the choices on the Display tab.
    uiSegmentLook(b, active ? SEG_PICKED : SEG_OFF);
    lv_obj_add_event_cb(b, [](lv_event_t *e) {
      const int tab = (int)(intptr_t)lv_event_get_user_data(e);
      if (tab == s_tab) return;
      s_tab = tab;
      logSDf("UI: Display/Sound tab -> %s",
             tab == TAB_SOUND ? "Sound" : tab == TAB_LAYOUT ? "Layout" : "Display");
      rebuildDisplayScreen();
    }, LV_EVENT_CLICKED, (void *)(intptr_t)i);
  }
}

void buildDisplayScreen() {
  logSD("BUILD: DisplayScreen");
  if (sd_verbose) logSD("[verbose] buildDisplayScreen: start");
  releaseScreen(&scr_display);
  scr_display = buildOverlayScreen();
  addBackButton(scr_display,
    [](lv_event_t *e){ logSD("BTN: Back -> Settings"); showSettingsScreen(); });
  addCloseButton(scr_display);
  buildTabs(scr_display);

  // The sound half is a plain option list, the way every settings screen
  // draws its switches.
  if (s_tab == TAB_SOUND) {
    buildSoundTab(scr_display);
    if (sd_verbose) logSD("[verbose] buildDisplayScreen: done");
    return;
  }
  if (s_tab == TAB_LAYOUT) {
    buildLayoutTab(scr_display);
    if (sd_verbose) logSD("[verbose] buildDisplayScreen: done");
    return;
  }

  // Everything below the header sits in one frame, purely so the row
  // coordinates below can be read against a common origin instead of against
  // the header. It does NOT scroll: "no scrollbars outside lists, everything
  // fits on one page" is the first rule in the design guide, and the four rows
  // end at 256 of the 270 px this frame has. A row added later that does not
  // fit will be visibly clipped, which forces a real decision rather than
  // quietly reintroducing a scrolling settings page.
  lv_obj_t *body = lv_obj_create(scr_display);
  lv_obj_set_size(body, 480, 270);
  lv_obj_set_pos(body, 0, 50);
  lv_obj_set_style_bg_opa(body, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(body, 0, 0);
  lv_obj_set_style_radius(body, 0, 0);
  lv_obj_set_style_pad_all(body, 0, 0);
  lv_obj_clear_flag(body, LV_OBJ_FLAG_SCROLLABLE);

  buildDisplayTab(body);

  if (sd_verbose) logSD("[verbose] buildDisplayScreen: done");
}

// ---------------------------------------------------------------------------
//  Minute timeouts as sliders (dim / screen off / deep sleep)
// ---------------------------------------------------------------------------
enum { TMO_DIM = 0, TMO_OFF = 1, TMO_SLEEP = 2, TMO_COUNT = 3 };
// Slider ends in minutes. 0 is "never" and sits at the left end. A stage that
// is on cannot go below its floor (an off or sleep stage of a minute would be
// shorter than any dim stage that can precede it).
static const int TMO_MAX[TMO_COUNT]   = { 15, 30, 120 };
static const int TMO_FLOOR[TMO_COUNT] = { 1,  2,  3 };
static const char *const TMO_PREF[TMO_COUNT] = { "dim_min", "off_min", "sleep_min" };

static lv_obj_t *s_tmo_slider[TMO_COUNT] = { nullptr, nullptr, nullptr };
static lv_obj_t *s_tmo_value[TMO_COUNT]  = { nullptr, nullptr, nullptr };
static int       s_tmo_val[TMO_COUNT]    = { 0, 0, 0 };

static int tmoClamp(int stage, int v) {
  if (v <= 0) return 0;
  if (v < TMO_FLOOR[stage]) v = TMO_FLOOR[stage];
  if (v > TMO_MAX[stage])   v = TMO_MAX[stage];
  return v;
}

static void tmoValueText(int stage) {
  if (!s_tmo_value[stage]) return;
  char buf[24];
  if (s_tmo_val[stage] <= 0) copyT(buf, sizeof(buf), STR_SCREENOFF_NEVER);
  else snprintf(buf, sizeof(buf), T(STR_MINUTES_FMT), s_tmo_val[stage]);
  lv_label_set_text(s_tmo_value[stage], buf);
}

// Keeps dim < off < sleep (stages set to never are skipped), holding the stage
// the finger is on and pushing its neighbours instead. Sliders and labels of
// the pushed stages follow at once.
static void tmoNormalize(int anchor) {
  int last = s_tmo_val[anchor];
  if (last > 0) {
    for (int i = anchor + 1; i < TMO_COUNT; i++) {
      if (s_tmo_val[i] > 0 && s_tmo_val[i] <= last) s_tmo_val[i] = last + 1;
      if (s_tmo_val[i] > 0) last = s_tmo_val[i];
    }
    last = s_tmo_val[anchor];
    for (int i = anchor - 1; i >= 0; i--) {
      if (s_tmo_val[i] > 0 && s_tmo_val[i] >= last) s_tmo_val[i] = last - 1;
      if (s_tmo_val[i] > 0) last = s_tmo_val[i];
    }
  }
  for (int i = 0; i < TMO_COUNT; i++) {
    s_tmo_val[i] = tmoClamp(i, s_tmo_val[i]);
    if (s_tmo_slider[i] && lv_slider_get_value(s_tmo_slider[i]) != s_tmo_val[i])
      lv_slider_set_value(s_tmo_slider[i], s_tmo_val[i], LV_ANIM_OFF);
    tmoValueText(i);
  }
}

static void tmoChanged(lv_event_t *e) {
  const int stage = (int)(intptr_t)lv_event_get_user_data(e);
  s_tmo_val[stage] = tmoClamp(stage, lv_slider_get_value(lv_event_get_target(e)));
  // The floor: dragging up from "never" lands on the first usable minute.
  if (lv_slider_get_value(lv_event_get_target(e)) != s_tmo_val[stage])
    lv_slider_set_value(lv_event_get_target(e), s_tmo_val[stage], LV_ANIM_OFF);
  tmoNormalize(stage);
}

static void tmoReleased(lv_event_t *e) {
  const int stage = (int)(intptr_t)lv_event_get_user_data(e);
  tmoChanged(e);
  const int cur[TMO_COUNT] = { dim_timeout_ms / 60000, off_timeout_ms / 60000,
                               sleep_timeout_ms / 60000 };
  for (int i = 0; i < TMO_COUNT; i++) {
    if (s_tmo_val[i] == cur[i]) continue;
    prefsPutUInt(TMO_PREF[i], (uint32_t)s_tmo_val[i]);
    if (i == TMO_DIM)        dim_timeout_ms   = s_tmo_val[i] * 60000;
    else if (i == TMO_OFF)   off_timeout_ms   = s_tmo_val[i] * 60000;
    else                     sleep_timeout_ms = s_tmo_val[i] * 60000;
    logSDf("UI: %s -> %d min", TMO_PREF[i], s_tmo_val[i]);
  }
  (void)stage;
}

// One stage: the caption centred, its value at the right edge in the accent,
// the slider underneath (20 px in from both edges, like the brightness one).
static void tmoBuildRow(lv_obj_t *body, int stage, const char *caption,
                        int y_lbl, int y_slider, int minutes) {
  lv_obj_t *lbl = lv_label_create(body);
  lv_label_set_text(lbl, caption);
  lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(lbl, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(lbl, LV_ALIGN_TOP_MID, 0, y_lbl);

  s_tmo_val[stage] = tmoClamp(stage, minutes);

  s_tmo_value[stage] = lv_label_create(body);
  lv_obj_set_width(s_tmo_value[stage], 90);
  lv_obj_set_style_text_color(s_tmo_value[stage], lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(s_tmo_value[stage], &lv_font_montserrat_ext_16, 0);
  lv_obj_set_style_text_align(s_tmo_value[stage], LV_TEXT_ALIGN_RIGHT, 0);
  lv_obj_set_pos(s_tmo_value[stage], 480 - 20 - 90, y_lbl);
  tmoValueText(stage);

  lv_obj_t *sl = lv_slider_create(body);
  s_tmo_slider[stage] = sl;
  lv_obj_set_size(sl, 440, 20);
  lv_obj_set_pos(sl, 20, y_slider);
  lv_obj_set_ext_click_area(sl, 10);
  lv_slider_set_range(sl, 0, TMO_MAX[stage]);
  lv_slider_set_value(sl, s_tmo_val[stage], LV_ANIM_OFF);
  lv_obj_set_style_bg_color(sl, lv_color_hex(UI_COL_LINE), LV_PART_MAIN);
  lv_obj_set_style_bg_color(sl, lv_color_hex(UI_COL_ACCENT), LV_PART_INDICATOR);
  lv_obj_set_style_bg_color(sl, lv_color_hex(UI_COL_ACCENT), LV_PART_KNOB);
  lv_obj_add_event_cb(sl, tmoChanged,  LV_EVENT_VALUE_CHANGED, (void *)(intptr_t)stage);
  lv_obj_add_event_cb(sl, tmoReleased, LV_EVENT_RELEASED,      (void *)(intptr_t)stage);
  // The screen is deleted without notice from many paths: forget the widgets
  // with it, so a late callback never touches a freed pointer.
  lv_obj_add_event_cb(sl, [](lv_event_t *e) {
    const int st = (int)(intptr_t)lv_event_get_user_data(e);
    s_tmo_slider[st] = nullptr;
    s_tmo_value[st]  = nullptr;
  }, LV_EVENT_DELETE, (void *)(intptr_t)stage);
}

static void buildDisplayTab(lv_obj_t *body) {
  // Row coordinates in one place: a stage is a label plus a button row 22 px
  // under it. Collected here so adding a stage does not mean re-deriving every
  // offset below it by hand.
  const int Y_BRIGHT_LBL = 4,   Y_BRIGHT_SLIDER = 26;
  const int Y_DIM_LBL    = 70,  Y_DIM_ROW       = 96;
  const int Y_OFF_LBL    = 134, Y_OFF_ROW       = 160;
  const int Y_SLEEP_LBL  = 198, Y_SLEEP_ROW     = 224;

  lv_obj_t *lbl_bright = lv_label_create(body);
  lv_label_set_text(lbl_bright, T(STR_BRIGHT_LABEL));
  lv_obj_set_style_text_color(lbl_bright, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(lbl_bright, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_style_text_align(lbl_bright, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(lbl_bright, LV_ALIGN_TOP_MID, 0, Y_BRIGHT_LBL);

  lv_obj_t *slider = lv_slider_create(body);
  // 20 px in from either edge: the knob is drawn centred on the track's end
  // and overhung the screen at 255.
  lv_obj_set_size(slider, 440, 20);
  lv_obj_set_pos(slider, 20, Y_BRIGHT_SLIDER);
  lv_slider_set_range(slider, BRIGHT_MIN, BRIGHT_MAX);
  lv_slider_set_value(slider, bright_normal, LV_ANIM_OFF);
  lv_obj_set_style_bg_color(slider, lv_color_hex(UI_COL_LINE), LV_PART_MAIN);
  lv_obj_set_style_bg_color(slider, lv_color_hex(UI_COL_ACCENT), LV_PART_INDICATOR);
  lv_obj_set_style_bg_color(slider, lv_color_hex(UI_COL_ACCENT), LV_PART_KNOB);

  lv_obj_add_event_cb(slider, [](lv_event_t *e) {
    lv_obj_t *s = lv_event_get_target(e);
    int val = lv_slider_get_value(s);
    bright_normal = val;
    displaySetBrightness((uint8_t)val);
  }, LV_EVENT_VALUE_CHANGED, NULL);
  lv_obj_add_event_cb(slider, [](lv_event_t *e) {
    int val = lv_slider_get_value(lv_event_get_target(e));
    prefsPutUChar("bright", (uint8_t)val);
    Serial.printf("Brightness saved: %d\n", val);
  }, LV_EVENT_RELEASED, NULL);

  // Stages must stay in order: dim < screen off < sleep (0 = never, which
  // never conflicts). Three sliders, one per stage, in the style of the
  // brightness slider: the value follows the finger, NVS is written once when
  // the finger lifts. Moving one stage past a neighbour pushes that neighbour
  // along (see tmoNormalize()) so the order always holds.
  tmoBuildRow(body, TMO_DIM,   T(STR_DIM_LABEL),       Y_DIM_LBL,   Y_DIM_ROW,   dim_timeout_ms / 60000);
  tmoBuildRow(body, TMO_OFF,   T(STR_SCREENOFF_LABEL), Y_OFF_LBL,   Y_OFF_ROW,   off_timeout_ms / 60000);
  tmoBuildRow(body, TMO_SLEEP, T(STR_SLEEP_LABEL),     Y_SLEEP_LBL, Y_SLEEP_ROW, sleep_timeout_ms / 60000);
}

// ---------------------------------------------------------------------------
//  Sound tab
// ---------------------------------------------------------------------------

// Remembered across the rebuild a switch causes, so the list does not jump
// back to the top under the finger that just used it.
static lv_obj_t *s_sound_list = nullptr;
static lv_coord_t s_sound_scroll = 0;

// Every switch on this tab rebuilds the screen through releaseScreen(), which
// frees the old one asynchronously - never under the running callback.
static void rebuildSoundTab() {
  s_sound_scroll = s_sound_list ? lv_obj_get_scroll_y(s_sound_list) : 0;
  rebuildDisplayScreen();
}

// The NVS write can fail; the switch then still holds for this session.
static void saveBool(const char *key, bool v) {
  if (!prefsPutBool(key, v)) logSDf("Sound: saving %s failed, lost on restart", key);
}

// One switchable event group. Every tone the group can play is listed, so
// switching it on lets you hear all of them once.
struct SoundRow {
  StringID    title;
  bool       *value;
  const char *key;
  SoundEvent  tones[SND_PREVIEW_MAX];
  uint8_t     count;
};

static const SoundRow SOUND_ROWS[] = {
  { STR_SND_NFC,    &g_snd_nfc,    "snd_nfc",    { SND_NFC_READ, SND_TAG_UNKNOWN }, 2 },
  { STR_SND_WRITE,  &g_snd_write,  "snd_write",  { SND_WRITE_OK, SND_WRITE_FAIL }, 2 },
  { STR_SND_WEIGHT, &g_snd_weight, "snd_weight",
    { SND_WEIGHT_OK, SND_WEIGHT_MANUAL, SND_WEIGHT_FAIL }, 3 },
  { STR_SND_ASK,    &g_snd_ask,    "snd_ask",    { SND_ASK }, 1 },
  { STR_SND_PRINT,  &g_snd_print,  "snd_print",  { SND_PRINT_OK, SND_PRINT_FAIL }, 2 },
  { STR_SND_UPDATE, &g_snd_update, "snd_update", { SND_UPDATE_OK, SND_UPDATE_FAIL }, 2 },
  { STR_SND_LINK,   &g_snd_link,   "snd_link",   { SND_LINK_LOST }, 1 },
};
static const int SOUND_ROW_COUNT = sizeof(SOUND_ROWS) / sizeof(SOUND_ROWS[0]);

// The switch of one event group. Nothing else on the tab depends on it, so the
// row is repainted where it stands and the list stays where it is.
static void soundRowChanged(lv_event_t *e) {
  const int i = (int)(intptr_t)lv_event_get_user_data(e);
  if (i < 0 || i >= SOUND_ROW_COUNT) return;
  lv_obj_t *sw = lv_event_get_target(e);
  const SoundRow &row = SOUND_ROWS[i];
  *row.value = lv_obj_has_state(sw, LV_STATE_CHECKED);
  saveBool(row.key, *row.value);
  if (*row.value) soundPreview(row.tones, row.count);
  listBtnSetActive(lv_obj_get_parent(sw), *row.value);
}

// Slider geometry inside a 456 x 64 list row: it starts right of the title
// and keeps the knob clear of the row's right edge.
static const int VOL_SLIDER_W         = 250;
static const int VOL_SLIDER_H         = 20;
static const int VOL_SLIDER_RIGHT_PX  = 24;
// The track is 20 px; this makes the touch area 52 px high.
static const int VOL_SLIDER_EXT_HIT   = 16;

// Left is quiet, right is loud: the slider holds the level above the quietest
// setting, g_snd_att_db the attenuation below full scale.
static void buildVolumeRow(lv_obj_t *list) {
  char buf_t[32];
  copyT(buf_t, sizeof(buf_t), STR_SND_VOLUME_LABEL);
  lv_obj_t *row = makeListBtn(list, LV_SYMBOL_VOLUME_MID, buf_t, nullptr);
  // A frame for the slider, not a button: a tap beside it does nothing.
  lv_obj_clear_flag(row, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(lv_obj_get_child(row, -1), LV_OBJ_FLAG_HIDDEN);   // the arrow

  lv_obj_t *slider = lv_slider_create(row);
  lv_obj_set_size(slider, VOL_SLIDER_W, VOL_SLIDER_H);
  lv_obj_align(slider, LV_ALIGN_RIGHT_MID, -VOL_SLIDER_RIGHT_PX, 0);
  lv_obj_set_ext_click_area(slider, VOL_SLIDER_EXT_HIT);
  lv_slider_set_range(slider, 0, SND_ATT_MAX_DB);
  lv_slider_set_value(slider, SND_ATT_MAX_DB - g_snd_att_db, LV_ANIM_OFF);
  lv_obj_set_style_bg_color(slider, lv_color_hex(UI_COL_LINE), LV_PART_MAIN);
  lv_obj_set_style_bg_color(slider, lv_color_hex(UI_COL_ACCENT), LV_PART_INDICATOR);
  lv_obj_set_style_bg_color(slider, lv_color_hex(UI_COL_ACCENT), LV_PART_KNOB);

  lv_obj_add_event_cb(slider, [](lv_event_t *e) {
    const int v = lv_slider_get_value(lv_event_get_target(e));
    g_snd_att_db = (uint8_t)(SND_ATT_MAX_DB - v);
  }, LV_EVENT_VALUE_CHANGED, NULL);
  // Saved and heard once, on release: a tone per step while dragging would
  // overrun the queue and sound like a siren.
  lv_obj_add_event_cb(slider, [](lv_event_t *e) {
    if (!prefsPutUChar("snd_att", g_snd_att_db))
      logSD("Sound: saving the volume failed, lost on restart");
    logSDf("Sound: volume -%u dB", (unsigned)g_snd_att_db);
    soundPlay(SND_TEST);
  }, LV_EVENT_RELEASED, NULL);
}

// Switches between the two tone sets and lets you hear the new one.
static void buildToneSetRow(lv_obj_t *list) {
  static const SoundEvent SAMPLE[SND_PREVIEW_MAX] = { SND_NFC_READ, SND_TAG_UNKNOWN, SND_WEIGHT_MANUAL };
  char buf_t[32], buf_s[48];
  copyT(buf_t, sizeof(buf_t), STR_SND_SET);
  copyT(buf_s, sizeof(buf_s), g_snd_chime ? STR_SND_SET_CHIME : STR_SND_SET_BEEP);
  lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_AUDIO, buf_t, buf_s);
  lv_obj_add_event_cb(btn, [](lv_event_t *e) {
    g_snd_chime = !g_snd_chime;
    saveBool("snd_chime", g_snd_chime);
    logSDf("Sound: tone set %s", g_snd_chime ? "chimes" : "beeps");
    soundPreview(SAMPLE, SND_PREVIEW_MAX);
    rebuildSoundTab();
  }, LV_EVENT_CLICKED, NULL);
}

// The rows behind the master switch only appear while it is on: with sound
// off they would be switches that do nothing. Volume and tone set come
// first: they shape every tone, and the event rows below run past the screen.
static void buildSoundEventRows(lv_obj_t *list) {
  buildVolumeRow(list);
  buildToneSetRow(list);
  for (int i = 0; i < SOUND_ROW_COUNT; i++) {
    char buf_t[48];
    copyT(buf_t, sizeof(buf_t), SOUND_ROWS[i].title);
    const bool on = *SOUND_ROWS[i].value;
    lv_obj_t *btn = makeListBtn(list, LV_SYMBOL_BELL, buf_t, nullptr, on);
    addRowSwitch(btn, nullptr, on, soundRowChanged, (void *)(intptr_t)i);
  }
}

static void buildSoundTab(lv_obj_t *scr) {
  lv_obj_t *list = buildOptionList(scr);
  s_sound_list = list;
  char buf_t[32], buf_s[48];
  copyT(buf_t, sizeof(buf_t), STR_SOUND_TITLE);
  copyT(buf_s, sizeof(buf_s), STR_SOUND_SUB);
  lv_obj_t *master = makeListBtn(list, LV_SYMBOL_VOLUME_MAX, buf_t, buf_s, g_sound_on);
  // The rows below appear and disappear with it, so this one rebuilds the tab.
  addRowSwitch(master, nullptr, g_sound_on, [](lv_event_t *e) {
    g_sound_on = lv_obj_has_state(lv_event_get_target(e), LV_STATE_CHECKED);
    saveBool("snd_on", g_sound_on);
    logSDf("Sound: %s", g_sound_on ? "on" : "off");
    if (g_sound_on) soundPlay(SND_TEST);
    rebuildSoundTab();
  });

  if (g_sound_on) buildSoundEventRows(list);

  if (s_sound_scroll > 0) {
    lv_obj_update_layout(list);
    lv_obj_scroll_to_y(list, s_sound_scroll, LV_ANIM_OFF);
    s_sound_scroll = 0;
  }
}

// ============================================================
//  LAYOUT TAB: main screen "Slim" (two cards) or "Detail" (original)
// ============================================================
static const char *layoutText(int which) {
  // which: 0 caption, 1 Slim hint, 2 Detail hint, 3 footnote
  static const int ids[4] = { STR_SLIM_LAYOUT_CAPTION, STR_SLIM_LAYOUT_SLIM_HINT,
                              STR_SLIM_LAYOUT_DETAIL_HINT, STR_SLIM_LAYOUT_NOTE };
  return T(ids[which]);
}

// "15 s": the hold time as the slider reads it.
static void holdValueText(lv_obj_t *label, int secs) {
  char buf[24];
  if (secs <= 0) snprintf(buf, sizeof(buf), "%s", T(STR_SLIM_SECONDS_INSTANT));
  else           snprintf(buf, sizeof(buf), T(STR_SLIM_SECONDS_FMT), secs);
  lv_label_set_text(label, buf);
}

static void buildLayoutTab(lv_obj_t *scr) {
  lv_obj_t *body = lv_obj_create(scr);
  lv_obj_set_size(body, 480, 270);
  lv_obj_set_pos(body, 0, 50);
  lv_obj_set_style_bg_opa(body, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(body, 0, 0);
  lv_obj_set_style_radius(body, 0, 0);
  lv_obj_set_style_pad_all(body, 0, 0);
  lv_obj_clear_flag(body, LV_OBJ_FLAG_SCROLLABLE);

  // Rows in the 270 px frame: caption 4, the two layouts 28..110, footnote
  // 116, hold time caption 152, its five buttons 176..216, its note 226.
  lv_obj_t *cap = lv_label_create(body);
  lv_label_set_text(cap, layoutText(0));
  lv_obj_set_style_text_color(cap, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(cap, &lv_font_montserrat_ext_16, 0);
  lv_obj_align(cap, LV_ALIGN_TOP_MID, 0, 4);

  const bool slim = mainScreenSlim();
  const int BTN_W = 210, BTN_H = 82, GAP = 20, Y = 28;
  const int x0 = (480 - 2 * BTN_W - GAP) / 2;
  for (int i = 0; i < 2; i++) {
    const bool is_slim = (i == 0);
    lv_obj_t *b = lv_btn_create(body);
    lv_obj_set_size(b, BTN_W, BTN_H);
    lv_obj_set_pos(b, x0 + i * (BTN_W + GAP), Y);
    lv_obj_set_style_radius(b, UI_RADIUS_BTN, 0);

    lv_obj_t *t = lv_label_create(b);
    lv_label_set_text(t, is_slim ? "Slim" : T(STR_SLIM_MODE_DETAIL));
    lv_obj_set_style_text_font(t, &lv_font_montserrat_ext_24, 0);
    lv_obj_align(t, LV_ALIGN_TOP_MID, 0, 6);

    lv_obj_t *h = lv_label_create(b);
    lv_label_set_text(h, layoutText(is_slim ? 1 : 2));
    lv_label_set_long_mode(h, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(h, BTN_W - 20);
    lv_obj_set_style_text_align(h, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_style_text_font(h, &lv_font_montserrat_ext_14, 0);
    lv_obj_align(h, LV_ALIGN_BOTTOM_MID, 0, -6);

    uiSegmentLook(b, (slim == is_slim) ? SEG_PICKED : SEG_OFF);
    lv_obj_add_event_cb(b, [](lv_event_t *e) {
      const bool want_slim = (intptr_t)lv_event_get_user_data(e) != 0;
      if (want_slim == mainScreenSlim()) return;
      setMainScreenSlim(want_slim);   // saved in NVS, main screen switched now
      rebuildDisplayScreen();
    }, LV_EVENT_CLICKED, (void *)(intptr_t)(is_slim ? 1 : 0));
  }

  lv_obj_t *note = lv_label_create(body);
  lv_label_set_text(note, layoutText(3));
  lv_obj_set_style_text_color(note, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(note, &lv_font_montserrat_ext_14, 0);
  lv_obj_align(note, LV_ALIGN_TOP_MID, 0, Y + BTN_H + 8);

  // ---- How long a lifted spool stays shown (was a fixed minute) ----

  lv_obj_t *hold_cap = lv_label_create(body);
  lv_label_set_text(hold_cap, T(STR_SLIM_HOLD_CAPTION));
  lv_obj_set_style_text_color(hold_cap, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(hold_cap, &lv_font_montserrat_ext_16, 0);
  lv_obj_align(hold_cap, LV_ALIGN_TOP_MID, 0, 152);

  // A slider from 2 to 60 s in steps of a second, laid out like the brightness
  // slider on the Display tab. The value beside it follows the finger; NVS is
  // written once, when the finger lifts, not on every step of the drag.
  const int HS_X = 20, HS_W = 440, HS_H = 20, HS_Y = 184, HS_VAL_Y = 206;
  const int HS_EXT_HIT = 16;   // the track is 20 px; this makes the touch area 52 px high
  lv_obj_t *hold_val = lv_label_create(body);
  lv_obj_set_style_text_color(hold_val, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(hold_val, &lv_font_montserrat_ext_16, 0);
  lv_obj_set_style_text_align(hold_val, LV_TEXT_ALIGN_CENTER, 0);
  holdValueText(hold_val, spoolHoldSeconds());
  lv_obj_align(hold_val, LV_ALIGN_TOP_MID, 0, HS_VAL_Y);

  lv_obj_t *hold_slider = lv_slider_create(body);
  lv_obj_set_size(hold_slider, HS_W, HS_H);
  lv_obj_set_pos(hold_slider, HS_X, HS_Y);
  lv_obj_set_ext_click_area(hold_slider, HS_EXT_HIT);
  lv_slider_set_range(hold_slider, SPOOL_HOLD_MIN_S, SPOOL_HOLD_MAX_S);
  lv_slider_set_value(hold_slider, spoolHoldSeconds(), LV_ANIM_OFF);
  lv_obj_set_style_bg_color(hold_slider, lv_color_hex(UI_COL_LINE), LV_PART_MAIN);
  lv_obj_set_style_bg_color(hold_slider, lv_color_hex(UI_COL_ACCENT), LV_PART_INDICATOR);
  lv_obj_set_style_bg_color(hold_slider, lv_color_hex(UI_COL_ACCENT), LV_PART_KNOB);
  lv_obj_add_event_cb(hold_slider, [](lv_event_t *e) {
    holdValueText((lv_obj_t *)lv_event_get_user_data(e),
                  lv_slider_get_value(lv_event_get_target(e)));
  }, LV_EVENT_VALUE_CHANGED, hold_val);
  lv_obj_add_event_cb(hold_slider, [](lv_event_t *e) {
    const int secs = lv_slider_get_value(lv_event_get_target(e));
    if (secs == (int)spoolHoldSeconds()) return;
    setSpoolHoldSeconds((uint16_t)secs);   // saved in NVS, valid at once
    logSDf("UI: spool hold time -> %d s", secs);
  }, LV_EVENT_RELEASED, NULL);

  lv_obj_t *hold_note = lv_label_create(body);
  lv_label_set_text(hold_note, T(STR_SLIM_HOLD_NOTE));
  lv_obj_set_style_text_color(hold_note, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_font(hold_note, &lv_font_montserrat_ext_14, 0);
  lv_obj_align(hold_note, LV_ALIGN_TOP_MID, 0, HS_VAL_Y + 24);
}
