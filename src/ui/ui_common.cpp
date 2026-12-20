#include "ui_common.h"
#include "navigation.h"

#include <cstdio>
#include <cstring>

#include "hardware/lvgl_mem.h"
#include "hardware/sd_logger.h"
#include <esp_heap_caps.h>
#include "app/deferred_actions.h"
#include "ams_assign_popup.h"
#include "ams_detail_popup.h"
#include "climate_screen.h"
#include "confirm_popup.h"
#include "info_popup.h"
#include "second_tag_popup.h"
#include "spool_flow.h"
#include "tag_write_popup.h"
#include "tare_entry.h"
#include "tare_missing_popup.h"
#include "services/backend.h"
#include "services/backend_job_rules.h"
#include "services/filaman_api.h"
#include "services/settings_registry.h"
#include "services/user_options.h"
#include "hardware/scale_state.h"
#include "main_screen.h"
#include "theme.h"
#include "lang.h"


bool uiModalWaiting() {
  // Every popup that asks something and has no countdown of its own to fall
  // back on, plus the AMS question, which does have one but whose buttons are
  // just as dead while the loop is busy.
  //
  // info_popup belongs in here too. It closes itself, but only when the button
  // is pressed - so it waits exactly like the rest, and the result of an erase
  // was the one nobody could dismiss.
  return isInfoPopupOpen()
      || isTagWritePopupOpen()
      || isConfirmPopupOpen()
      || isTareEntryOpen()
      || isTareMissingOpen()
      || isSpoolWeightScopeOpen()
      || isSpoolFlowIdInputOpen()
      || isSpoolFlowLinkEntryOpen()
      || isSecondTagPopupOpen()
      || isSpoolFlowTagMoveOpen()
      || isAmsAssignPopupOpen()
      || isAmsDetailPopupOpen();
}

// The hue a swatch is drawn in: its own, or glass for a filament that names
// none.
static uint32_t swatchHue(const SpoolColor& c) {
  return spoolColorNamesHue(c) ? c.rgb : SWATCH_GLASS_COLOR;
}

static uint8_t swatchFade(const SpoolColor& c) {
  return c.alpha == SPOOL_ALPHA_CLEAR ? SWATCH_FADE_CLEAR : SWATCH_FADE_TRANSLUCENT;
}

// a * mix + b * (255 - mix), per channel, as lv_color_mix() does it but on
// 24 bit values, so the result can be judged before it is drawn.
static uint32_t rgbMix(uint32_t a, uint32_t b, uint8_t mix) {
  uint32_t out = 0;
  for (int shift = 0; shift <= 16; shift += 8) {
    const uint32_t ca = (a >> shift) & 0xFF;
    const uint32_t cb = (b >> shift) & 0xFF;
    out |= ((ca * mix + cb * (255u - mix)) / 255u) << shift;
  }
  return out;
}

void swatchPaint(lv_obj_t* obj, const SpoolColor& c) {
  if (!obj) return;
  if (!spoolColorSeeThrough(c)) {
    lv_obj_set_style_bg_color(obj, lv_color_hex(c.valid ? c.rgb : SWATCH_FALLBACK_COLOR), 0);
    lv_obj_remove_local_style_prop(obj, LV_STYLE_BG_GRAD_DIR, LV_PART_MAIN);
    return;
  }
  const lv_color_t hue = lv_color_hex(swatchHue(c));
  lv_obj_set_style_bg_color(obj, hue, 0);
  lv_obj_set_style_bg_grad_color(obj,
    lv_color_mix(hue, lv_color_hex(UI_COL_GROUND), swatchFade(c)), 0);
  lv_obj_set_style_bg_grad_dir(obj, LV_GRAD_DIR_VER, 0);
}

void swatchPaintHex(lv_obj_t* obj, const char* hex) {
  SpoolColor c;
  spoolColorParse(hex, &c);
  swatchPaint(obj, c);
}

uint32_t swatchCenterRgb(const SpoolColor& c) {
  if (!c.valid) return SWATCH_FALLBACK_COLOR;
  if (!spoolColorSeeThrough(c)) return c.rgb;
  // Halfway down the fade: the hue weighted (255 + fade) / 2 against the ground.
  const uint8_t mix = (uint8_t)((255u + swatchFade(c)) / 2u);
  return rgbMix(swatchHue(c), UI_COL_GROUND, mix);
}


lv_obj_t* addInfoRow(lv_obj_t* parent, int y, const char* label,
                     lv_obj_t** out_label) {
  lv_obj_t *l = lv_label_create(parent);
  lv_label_set_text(l, label);
  lv_obj_set_style_text_color(l, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(l, &lv_font_montserrat_ext_14, 0);
  lv_obj_set_pos(l, INFO_ROW_LABEL_X, y + 3);
  if (out_label) *out_label = l;

  lv_obj_t *v = lv_label_create(parent);
  lv_label_set_text(v, "-");
  lv_obj_set_style_text_color(v, lv_color_hex(UI_COL_INK), 0);
  lv_obj_set_style_text_font(v, &lv_font_montserrat_ext_16, 0);
  lv_label_set_long_mode(v, LV_LABEL_LONG_DOT);
  lv_obj_set_width(v, INFO_ROW_VALUE_W);
  lv_obj_set_pos(v, INFO_ROW_VALUE_X, y);
  return v;
}

// The look every makeListBtn() row shares, built once: the palette is chosen
// at boot and fixed until a restart. A row used to carry about 16 local
// styles of its own; with 30 rows on a screen that was several kB of the
// LVGL pool. Positions and widths stay per row, they differ between rows.
#define LIST_BTN_W            456
#define LIST_BTN_H            64
#define LIST_BTN_HELP_PX      34
#define LIST_BTN_HELP_HIT_PX  6

static lv_style_t s_lb_frame, s_lb_frame_active, s_lb_pressed;
static lv_style_t s_lb_icon, s_lb_title, s_lb_sub, s_lb_sub_active, s_lb_arrow;
static lv_style_t s_lb_help, s_lb_help_pressed, s_lb_help_q;
static uint32_t   s_lb_gen   = 0;

static void initListBtnText(lv_style_t* st, const lv_font_t* font, uint32_t colour) {
  lv_style_init(st);
  lv_style_set_text_font(st, font);
  lv_style_set_text_color(st, lv_color_hex(colour));
}

static void initListBtnHelpStyles() {
  lv_style_init(&s_lb_help);
  lv_style_set_bg_opa(&s_lb_help, LV_OPA_TRANSP);
  lv_style_set_border_color(&s_lb_help, lv_color_hex(UI_COL_ACCENT));
  lv_style_set_border_width(&s_lb_help, 1);
  lv_style_set_radius(&s_lb_help, LV_RADIUS_CIRCLE);
  lv_style_set_shadow_width(&s_lb_help, 0);
  lv_style_set_pad_all(&s_lb_help, 0);
  lv_style_init(&s_lb_help_pressed);
  lv_style_set_bg_color(&s_lb_help_pressed, lv_color_hex(UI_COL_ROW_PRESS_FILL));
  lv_style_set_bg_opa(&s_lb_help_pressed, LV_OPA_COVER);
  initListBtnText(&s_lb_help_q, UI_FONT_BODY, UI_COL_ACCENT);
}

static void initListBtnStyles() {
  const uint32_t gen = uiThemeGeneration();
  if (s_lb_gen == gen) return;
  if (s_lb_gen != 0) {
    lv_style_reset(&s_lb_frame); lv_style_reset(&s_lb_frame_active); lv_style_reset(&s_lb_pressed);
    lv_style_reset(&s_lb_icon); lv_style_reset(&s_lb_title); lv_style_reset(&s_lb_sub);
    lv_style_reset(&s_lb_sub_active); lv_style_reset(&s_lb_arrow);
    lv_style_reset(&s_lb_help); lv_style_reset(&s_lb_help_pressed); lv_style_reset(&s_lb_help_q);
  }
  lv_style_init(&s_lb_frame);
  lv_style_set_bg_color(&s_lb_frame, lv_color_hex(UI_COL_ROW));
  lv_style_set_radius(&s_lb_frame, UI_RADIUS_ROW);
  lv_style_set_shadow_width(&s_lb_frame, 0);
  lv_style_set_border_width(&s_lb_frame, 1);
  lv_style_set_border_color(&s_lb_frame, lv_color_hex(UI_COL_ROW_PRESSED));
  lv_style_set_pad_all(&s_lb_frame, 0);
  lv_style_init(&s_lb_frame_active);
  lv_style_set_border_color(&s_lb_frame_active, lv_color_hex(UI_COL_ACCENT));
  lv_style_init(&s_lb_pressed);
  lv_style_set_bg_color(&s_lb_pressed, lv_color_hex(UI_COL_ROW_PRESS_FILL));

  initListBtnText(&s_lb_icon,       UI_FONT_HEADLINE, UI_COL_ACCENT);
  initListBtnText(&s_lb_title,      UI_FONT_BODY, UI_COL_INK);
  initListBtnText(&s_lb_sub,        UI_FONT_CAPTION, UI_COL_CAPTION);
  initListBtnText(&s_lb_sub_active, UI_FONT_CAPTION, UI_COL_ACCENT);
  initListBtnText(&s_lb_arrow,      UI_FONT_BODY, uiChevronColor(UI_COL_INK_FAINT));
  lv_style_set_text_align(&s_lb_arrow, LV_TEXT_ALIGN_RIGHT);
  initListBtnHelpStyles();
  s_lb_gen = gen;
}

// A circled ASCII "?" rather than an icon: FontAwesome's question-circle is
// in none of the 23 generated fonts and adding it would mean regenerating
// all of them, while 0x20-0x7F is in every one. The web UI already draws its
// help trigger exactly like this, so the two match.
static lv_obj_t* addListBtnHelp(lv_obj_t* btn) {
  lv_obj_t *help = lv_btn_create(btn);
  lv_obj_set_size(help, LIST_BTN_HELP_PX, LIST_BTN_HELP_PX);
  lv_obj_align(help, LV_ALIGN_RIGHT_MID, -56, 0);
  lv_obj_add_style(help, &s_lb_help, 0);
  lv_obj_add_style(help, &s_lb_help_pressed, LV_STATE_PRESSED);
  // Below the 44 px touch minimum by design - a circle that big crowds the
  // row. The hit area is widened instead, which costs nothing visually.
  lv_obj_set_ext_click_area(help, LIST_BTN_HELP_HIT_PX);
  lv_obj_t *q = lv_label_create(help);
  lv_label_set_text(q, "?");
  lv_obj_add_style(q, &s_lb_help_q, 0);
  lv_obj_align(q, LV_ALIGN_CENTER, 0, 0);
  return help;
}

lv_obj_t* makeListBtn(lv_obj_t* list, const char* ico_sym, const char* title,
                      const char* sub, bool toggle_active,
                      lv_obj_t** out_help) {
  initListBtnStyles();
  // The help button eats 30 px on the right, so the text has to give way.
  // Only when there is one - a row without help keeps its old width and its
  // old line breaks.
  const int text_w = out_help ? 290 : 320;
  const bool has_sub = sub && strlen(sub) > 0;
  lv_obj_t *btn = lv_btn_create(list);
  lv_obj_set_size(btn, LIST_BTN_W, LIST_BTN_H);
  lv_obj_add_style(btn, &s_lb_frame, 0);
  if (toggle_active) lv_obj_add_style(btn, &s_lb_frame_active, 0);
  lv_obj_add_style(btn, &s_lb_pressed, LV_STATE_PRESSED);

  lv_obj_t *ico = lv_label_create(btn);
  lv_label_set_text(ico, ico_sym);
  lv_obj_add_style(ico, &s_lb_icon, 0);
  lv_obj_align(ico, LV_ALIGN_LEFT_MID, 14, 0);

  lv_obj_t *lbl = lv_label_create(btn);
  lv_label_set_text(lbl, title);
  lv_obj_add_style(lbl, &s_lb_title, 0);
  lv_obj_set_width(lbl, text_w);
  lv_obj_align(lbl, LV_ALIGN_LEFT_MID, 52, has_sub ? -10 : 0);

  if (has_sub) {
    lv_obj_t *slbl = lv_label_create(btn);
    lv_label_set_text(slbl, sub);
    lv_obj_add_style(slbl, toggle_active ? &s_lb_sub_active : &s_lb_sub, 0);
    lv_obj_set_width(slbl, text_w);
    lv_obj_align(slbl, LV_ALIGN_LEFT_MID, 52, 12);
    lv_obj_set_user_data(slbl, (void*)&s_lb_sub);   // listBtnSetActive() finds it by this
  }

  // Built BEFORE the arrow on purpose. Three call sites reach for the arrow
  // with lv_obj_get_child(btn, -1) to turn it into ON/OFF; appending here
  // instead would hand them this button and the toggles would lose their
  // state display.
  if (out_help) *out_help = addListBtnHelp(btn);

  lv_obj_t *arr = lv_label_create(btn);
  lv_label_set_text(arr, LV_SYMBOL_RIGHT);
  lv_obj_add_style(arr, &s_lb_arrow, 0);
  lv_obj_align(arr, LV_ALIGN_RIGHT_MID, -14, 0);
  lv_obj_set_user_data(arr, (void*)&s_lb_arrow);   // addRowSwitch() hides it by this
  // Bounded, because callers overwrite this with words. Without a width the
  // label is LV_SIZE_CONTENT pinned to the right edge, so it grows leftwards
  // and walks straight through the help circle - which sits 42 px away. The
  // text stays right aligned inside the box, so every existing row with its
  // ON/OFF or symbol renders exactly as before.
  lv_obj_set_width(arr, out_help ? 42 : 120);
  lv_label_set_long_mode(arr, LV_LABEL_LONG_DOT);
  return btn;
}

void markListBtnChosen(lv_obj_t* btn, bool active) {
  lv_obj_t* arr_lbl = lv_obj_get_child(btn, -1);
  if (!arr_lbl) return;
  lv_label_set_text(arr_lbl, active ? LV_SYMBOL_OK : "");
  lv_obj_set_style_text_color(arr_lbl, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(arr_lbl, UI_FONT_BODY, 0);
}

// ---------------------------------------------------------------------------
//  The switch of an ON/OFF row (iPhone look)
// ---------------------------------------------------------------------------

#define ROW_SW_W        51   // the size of an iPhone switch
#define ROW_SW_H        31   // Detail (original). Slim: ROW_SW_H_SLIM
#define ROW_SW_RIGHT    14   // from the row's right edge, as the arrow was
#define ROW_SW_HIT_PX    6   // the touch area reaches this far round the pill
#define ROW_SW_KNOB_PAD  3   // the knob sits this far inside the pill
#define ROW_SW_KNOB_RING 2   // Slim: width of the dark ring round the knob
#define ROW_SW_H_SLIM   24   // Slim: slimmer pill, white knob 18 px
// The help circle moves left of the switch: edge of the row, the switch and a
// gap of 8 px.
#define ROW_SW_HELP_X   (ROW_SW_RIGHT + ROW_SW_W + 8)
// A press this soon after the list last moved is a finger stopping a coasting
// list, not a tap. The list reports a scroll every frame while it coasts.
#define ROW_SW_COAST_MS 120

static lv_style_t s_sw_main, s_sw_ind_on, s_sw_knob;
static uint32_t   s_sw_gen   = 0;
static uint32_t   s_sw_scroll_tick = 0;
static bool       s_sw_scroll_seen = false;
// Press was a finger stopping the coasting list; it must not toggle.
static bool       s_sw_ignore_tap = false;

static void initSwitchStyles() {
  const uint32_t gen = uiThemeGeneration();
  if (s_sw_gen == gen) return;
  if (s_sw_gen != 0) {
    lv_style_reset(&s_sw_main); lv_style_reset(&s_sw_ind_on); lv_style_reset(&s_sw_knob);
  }
  // Off: a quiet grey pill. On: the accent. The knob stays white either way.
  lv_style_init(&s_sw_main);
  // OFF track: a clearly lighter slate in Slim, so it stands out from the dark row.
  lv_style_set_bg_color(&s_sw_main, lv_color_hex(uiThemeSlimActive() ? 0x4b5563 : UI_COL_LINE));
  lv_style_set_bg_opa(&s_sw_main, LV_OPA_COVER);
  lv_style_set_radius(&s_sw_main, LV_RADIUS_CIRCLE);
  lv_style_set_border_width(&s_sw_main, 0);
  lv_style_set_shadow_width(&s_sw_main, 0);
  lv_style_set_outline_width(&s_sw_main, 0);
  lv_style_set_pad_all(&s_sw_main, 0);

  lv_style_init(&s_sw_ind_on);
  lv_style_set_bg_color(&s_sw_ind_on, lv_color_hex(UI_COL_SWITCH_ON));
  lv_style_set_bg_opa(&s_sw_ind_on, LV_OPA_COVER);
  lv_style_set_radius(&s_sw_ind_on, LV_RADIUS_CIRCLE);

  lv_style_init(&s_sw_knob);
  lv_style_set_bg_color(&s_sw_knob, lv_color_white());
  lv_style_set_bg_opa(&s_sw_knob, LV_OPA_COVER);
  lv_style_set_radius(&s_sw_knob, LV_RADIUS_CIRCLE);
  lv_style_set_shadow_width(&s_sw_knob, 0);
  if (uiThemeSlimActive()) {
    // Slim: a dark ring round the white knob. The border is drawn inside the
    // knob box, so the box is ROW_SW_KNOB_RING px larger than the white disc
    // and the disc keeps its size.
    lv_style_set_border_width(&s_sw_knob, ROW_SW_KNOB_RING);
    lv_style_set_border_color(&s_sw_knob, lv_color_hex(0x0b0d12));
    lv_style_set_border_opa(&s_sw_knob, LV_OPA_COVER);
    lv_style_set_pad_all(&s_sw_knob, -(ROW_SW_KNOB_PAD - ROW_SW_KNOB_RING));
  } else {
    lv_style_set_border_width(&s_sw_knob, 0);
    // Negative padding shrinks the knob away from the pill's edge.
    lv_style_set_pad_all(&s_sw_knob, -ROW_SW_KNOB_PAD);
  }
  s_sw_gen = gen;
}

// The list reports LV_EVENT_SCROLL for every step of a drag and of the
// coasting after it.
static void switchListScrolled(lv_event_t*) {
  s_sw_scroll_tick = lv_tick_get();
  s_sw_scroll_seen = true;
}

static bool listCoasting() {
  return s_sw_scroll_seen && lv_tick_elaps(s_sw_scroll_tick) < ROW_SW_COAST_MS;
}

// Registered before the caller's callback, so it can end the event first.
static void switchGuard(lv_event_t *e) {
  lv_obj_t *sw = lv_event_get_target(e);
  const lv_event_code_t code = lv_event_get_code(e);
  if (code == LV_EVENT_PRESSED) {
    s_sw_ignore_tap = listCoasting();
  } else if (code == LV_EVENT_VALUE_CHANGED && s_sw_ignore_tap) {
    s_sw_ignore_tap = false;
    // LVGL has already flipped the knob: put it back and tell nobody.
    if (lv_obj_has_state(sw, LV_STATE_CHECKED)) lv_obj_clear_state(sw, LV_STATE_CHECKED);
    else                                         lv_obj_add_state(sw, LV_STATE_CHECKED);
    lv_event_stop_processing(e);
  }
}

lv_obj_t* addRowSwitch(lv_obj_t* row, lv_obj_t* help, bool on,
                       lv_event_cb_t cb, void* user_data) {
  initSwitchStyles();

  // The row is a frame now, not a button: it neither reacts to a tap nor
  // takes the touch away from the list, which then scrolls under any finger.
  lv_obj_clear_flag(row, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_t *arr = lv_obj_get_child(row, -1);
  if (arr && lv_obj_get_user_data(arr) == (void*)&s_lb_arrow) lv_obj_add_flag(arr, LV_OBJ_FLAG_HIDDEN);

  lv_obj_t *list = lv_obj_get_parent(row);
  if (list && !lv_obj_has_flag(list, UI_FLAG_SWITCH_WATCH)) {
    lv_obj_add_flag(list, UI_FLAG_SWITCH_WATCH);
    lv_obj_add_event_cb(list, switchListScrolled, LV_EVENT_SCROLL, NULL);
  }

  lv_obj_t *sw = lv_switch_create(row);
  lv_obj_set_size(sw, ROW_SW_W, uiThemeSlimActive() ? ROW_SW_H_SLIM : ROW_SW_H);
  lv_obj_align(sw, LV_ALIGN_RIGHT_MID, -ROW_SW_RIGHT, 0);
  lv_obj_set_ext_click_area(sw, ROW_SW_HIT_PX);
  lv_obj_add_style(sw, &s_sw_main, 0);
  lv_obj_add_style(sw, &s_sw_ind_on, LV_PART_INDICATOR | LV_STATE_CHECKED);
  lv_obj_add_style(sw, &s_sw_knob, LV_PART_KNOB);
  // A press that turns into a drag scrolls the list, as it does anywhere else.
  lv_obj_add_flag(sw, LV_OBJ_FLAG_SCROLL_CHAIN);
  if (on) lv_obj_add_state(sw, LV_STATE_CHECKED);

  if (help) lv_obj_align(help, LV_ALIGN_RIGHT_MID, -ROW_SW_HELP_X, 0);

  // Neutral row: the green switch alone shows the state (clears any accent
  // border / subtitle makeListBtn() applied for an initially-on row).
  listBtnSetActive(row, false);

  lv_obj_add_event_cb(sw, switchGuard, LV_EVENT_ALL, NULL);
  if (cb) lv_obj_add_event_cb(sw, cb, LV_EVENT_VALUE_CHANGED, user_data);
  return sw;
}

// ---------------------------------------------------------------------------
//  Slider card and scroll guard
// ---------------------------------------------------------------------------
#define SL_CARD_H        92
#define SL_INTENT_PX      8    // finger travel that tells a horizontal drag from a scroll
#define SL_COAST_MS     150    // a press this soon after the list moved stops a coast

lv_obj_t* addSliderCard(lv_obj_t* list, const char* title, const char* hint,
                        lv_obj_t** out_slider, lv_obj_t** out_value) {
  initListBtnStyles();
  lv_obj_t *card = lv_obj_create(list);
  lv_obj_set_size(card, LIST_BTN_W, SL_CARD_H);
  lv_obj_add_style(card, &s_lb_frame, 0);
  lv_obj_clear_flag(card, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_clear_flag(card, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(card, LV_OBJ_FLAG_SCROLL_CHAIN);

  lv_obj_t *t = lv_label_create(card);
  lv_label_set_text(t, title);
  lv_obj_add_style(t, &s_lb_title, 0);
  lv_obj_set_width(t, 300);
  lv_label_set_long_mode(t, LV_LABEL_LONG_DOT);
  lv_obj_align(t, LV_ALIGN_TOP_LEFT, 14, 10);

  lv_obj_t *val = lv_label_create(card);
  lv_obj_add_style(val, &s_lb_title, 0);
  lv_obj_set_style_text_color(val, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_align(val, LV_TEXT_ALIGN_RIGHT, 0);
  lv_obj_set_width(val, 120);
  lv_obj_align(val, LV_ALIGN_TOP_RIGHT, -14, 10);

  lv_obj_t *sl = lv_slider_create(card);
  lv_obj_set_size(sl, LIST_BTN_W - 44, 20);
  lv_obj_align(sl, LV_ALIGN_TOP_MID, 0, 42);
  lv_obj_set_ext_click_area(sl, 16);
  lv_obj_set_style_bg_color(sl, lv_color_hex(UI_COL_LINE), LV_PART_MAIN);
  lv_obj_set_style_bg_color(sl, lv_color_hex(UI_COL_ACCENT), LV_PART_INDICATOR);
  lv_obj_set_style_bg_color(sl, lv_color_hex(UI_COL_ACCENT), LV_PART_KNOB);
  uiStyleSlimSlider(sl, true);
  // LVGL's slider stops chaining a vertical drag to its parent; give it back,
  // so a finger that starts on the knob can still scroll the list.
  lv_obj_add_flag(sl, LV_OBJ_FLAG_SCROLL_CHAIN_VER);

  if (hint && hint[0]) {
    lv_obj_t *h = lv_label_create(card);
    lv_label_set_text(h, hint);
    lv_obj_add_style(h, &s_lb_sub, 0);
    lv_obj_set_width(h, LIST_BTN_W - 28);
    lv_label_set_long_mode(h, LV_LABEL_LONG_DOT);
    lv_obj_align(h, LV_ALIGN_TOP_LEFT, 14, 68);
  }
  if (out_slider) *out_slider = sl;
  if (out_value)  *out_value  = val;
  return card;
}

// Slim sliders: a slimmer track (SLIM_SL_TRACK_H) and a smaller round knob
// (SLIM_SL_KNOB_D, dark ring included). The object is made as high as the track,
// so call this AFTER size and position are set: a top-anchored slider keeps its
// middle line via translate_y, a centre-aligned one stays centred by itself.
#define SLIM_SL_TRACK_H 6
#define SLIM_SL_KNOB_D  18
#define SLIM_SL_RING    2
void uiStyleSlimSlider(lv_obj_t *sl, bool top_anchored) {
  if (!sl || !uiThemeSlimActive()) return;
  const lv_coord_t h = lv_obj_get_height(sl);
  lv_obj_set_height(sl, SLIM_SL_TRACK_H);
  if (top_anchored) lv_obj_set_style_translate_y(sl, (h - SLIM_SL_TRACK_H) / 2, 0);
  lv_obj_set_style_radius(sl, LV_RADIUS_CIRCLE, LV_PART_MAIN);
  lv_obj_set_style_radius(sl, LV_RADIUS_CIRCLE, LV_PART_INDICATOR);
  lv_obj_set_style_pad_all(sl, (SLIM_SL_KNOB_D - SLIM_SL_TRACK_H) / 2, LV_PART_KNOB);
  lv_obj_set_style_radius(sl, LV_RADIUS_CIRCLE, LV_PART_KNOB);
  lv_obj_set_style_border_width(sl, SLIM_SL_RING, LV_PART_KNOB);
  lv_obj_set_style_border_color(sl, lv_color_hex(0x0b0d12), LV_PART_KNOB);
  lv_obj_set_style_border_opa(sl, LV_OPA_COVER, LV_PART_KNOB);
}

#define SL_GUARD_MAGIC 0x5C011AD5u
struct SliderGuard {
  uint32_t          magic;       // first: the slider's user data points here
  UiSliderRestoreFn fn;
  void             *user;
  lv_obj_t         *list;        // the scrolling ancestor
  int32_t           start_val;
  lv_point_t        p0;
  bool active, locked, horiz, dirty, canceled, frozen;
};

static lv_obj_t* scrollingAncestor(lv_obj_t *o) {
  for (lv_obj_t *p = lv_obj_get_parent(o); p; p = lv_obj_get_parent(p))
    if (lv_obj_has_flag(p, LV_OBJ_FLAG_SCROLLABLE) && (lv_obj_get_scroll_dir(p) & LV_DIR_VER))
      return p;
  return nullptr;
}

static void sliderThaw(SliderGuard *g) {
  if (g->frozen && g->list && lv_obj_is_valid(g->list)) lv_obj_add_flag(g->list, LV_OBJ_FLAG_SCROLLABLE);
  g->frozen = false;
}

static void sliderPutBack(lv_obj_t *sl, SliderGuard *g) {
  if (lv_slider_get_value(sl) != g->start_val) lv_slider_set_value(sl, g->start_val, LV_ANIM_OFF);
  if (g->fn) g->fn(sl, true, g->user);
  g->dirty = false;
}

// Registered before the caller's callbacks (and LVGL's own slider handler runs
// before all of them), so it sees the value already moved and puts it back.
static void sliderGuardCb(lv_event_t *e) {
  SliderGuard *g = (SliderGuard *)lv_event_get_user_data(e);
  lv_obj_t *sl = lv_event_get_target(e);
  const lv_event_code_t code = lv_event_get_code(e);
  lv_indev_t *in = lv_indev_get_act();

  switch (code) {
    case LV_EVENT_PRESSED:
      g->active = true; g->canceled = false; g->horiz = false; g->dirty = false;
      // A finger that merely stops a coasting list is not aiming at the slider.
      g->locked = s_sw_scroll_seen && lv_tick_elaps(s_sw_scroll_tick) < SL_COAST_MS;
      g->start_val = lv_slider_get_value(sl);
      g->p0.x = g->p0.y = 0;
      if (in) lv_indev_get_point(in, &g->p0);
      if (g->fn) g->fn(sl, false, g->user);
      break;

    case LV_EVENT_PRESSING:
    case LV_EVENT_VALUE_CHANGED:
      if (!g->active) break;
      if (!g->locked && !g->horiz && in) {
        lv_point_t p; lv_indev_get_point(in, &p);
        const int dx = LV_ABS(p.x - g->p0.x), dy = LV_ABS(p.y - g->p0.y);
        const bool coasting = s_sw_scroll_seen && lv_tick_elaps(s_sw_scroll_tick) < SL_COAST_MS;
        if (lv_indev_get_scroll_obj(in) != NULL || coasting ||
            (dy > SL_INTENT_PX && dy > dx)) {
          g->locked = true;
        } else if (dx >= SL_INTENT_PX && dx >= dy) {
          // A clear horizontal drag: the slider owns it. Park the list so a
          // wobble up or down cannot start a scroll (and PRESS_LOST) mid drag.
          g->horiz = true;
          if (g->list && lv_obj_has_flag(g->list, LV_OBJ_FLAG_SCROLLABLE)) {
            lv_obj_clear_flag(g->list, LV_OBJ_FLAG_SCROLLABLE);
            g->frozen = true;
          }
        }
      }
      if (code == LV_EVENT_VALUE_CHANGED) g->dirty = true;
      if (g->locked) {
        if (g->dirty) sliderPutBack(sl, g);
        if (code == LV_EVENT_VALUE_CHANGED) lv_event_stop_processing(e);
      }
      break;

    case LV_EVENT_PRESS_LOST:
      // The list took the touch over (scrolling began): nothing changes.
      if (!g->active) break;
      if (!g->horiz) {
        g->canceled = true;
        sliderPutBack(sl, g);
      }
      sliderThaw(g);
      g->active = false;
      break;

    case LV_EVENT_RELEASED:
      if (!g->active) break;
      g->canceled = g->locked;
      if (g->locked) sliderPutBack(sl, g);
      sliderThaw(g);
      g->active = false;
      break;

    case LV_EVENT_DELETE:
      sliderThaw(g);
      lv_mem_free(g);
      break;

    default: break;
  }
}

void uiSliderScrollGuard(lv_obj_t *slider, UiSliderRestoreFn fn, void *user) {
  if (!slider) return;
  lv_obj_t *list = scrollingAncestor(slider);
  if (!list) return;                       // fixed page: nothing can scroll
  SliderGuard *g = (SliderGuard *)lv_mem_alloc(sizeof(SliderGuard));
  if (!g) return;
  lv_memset_00(g, sizeof(SliderGuard));
  g->magic = SL_GUARD_MAGIC; g->fn = fn; g->user = user; g->list = list;
  lv_obj_set_user_data(slider, g);
  lv_obj_add_flag(slider, LV_OBJ_FLAG_SCROLL_CHAIN_VER);
  if (!lv_obj_has_flag(list, UI_FLAG_SWITCH_WATCH)) {
    lv_obj_add_flag(list, UI_FLAG_SWITCH_WATCH);
    lv_obj_add_event_cb(list, switchListScrolled, LV_EVENT_SCROLL, NULL);
  }
  lv_obj_add_event_cb(slider, sliderGuardCb, LV_EVENT_ALL, g);
}

bool uiSliderGestureCanceled(lv_obj_t *slider) {
  if (!slider) return false;
  SliderGuard *g = (SliderGuard *)lv_obj_get_user_data(slider);
  return g && g->magic == SL_GUARD_MAGIC && g->canceled;
}

void listBtnSetActive(lv_obj_t* btn, bool active) {
  initListBtnStyles();
  // A row that carries an iPhone style switch stays neutral: only the switch
  // itself shows ON/OFF, never a coloured border or subtitle.
  const uint32_t nch = lv_obj_get_child_cnt(btn);
  for (uint32_t i = 0; i < nch; i++) {
    if (lv_obj_check_type(lv_obj_get_child(btn, (int32_t)i), &lv_switch_class)) { active = false; break; }
  }
  lv_obj_remove_style(btn, &s_lb_frame_active, 0);
  if (active) lv_obj_add_style(btn, &s_lb_frame_active, 0);
  const uint32_t n = lv_obj_get_child_cnt(btn);
  for (uint32_t i = 0; i < n; i++) {
    lv_obj_t *c = lv_obj_get_child(btn, (int32_t)i);
    if (lv_obj_get_user_data(c) != (void*)&s_lb_sub) continue;
    lv_obj_remove_style(c, &s_lb_sub, 0);
    lv_obj_remove_style(c, &s_lb_sub_active, 0);
    lv_obj_add_style(c, active ? &s_lb_sub_active : &s_lb_sub, 0);
  }
}

void uiStyleBackBtn(lv_obj_t *btn) {
  if (mainScreenSlim()) {
    lv_obj_set_style_bg_opa(btn, LV_OPA_TRANSP, 0);
    lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, LV_STATE_PRESSED);
  } else {
    lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_SURFACE), 0);
    lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_PRESS_FILL), LV_STATE_PRESSED);
  }
  lv_obj_set_style_radius(btn, 8, 0);
  lv_obj_set_style_shadow_width(btn, 0, 0);
  lv_obj_set_style_border_width(btn, 0, 0);
}

void uiStyleSubTitle(lv_obj_t *lbl, lv_coord_t y, bool in_bar) {
  if (mainScreenSlim()) {
    lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_INK), 0);
    lv_obj_align(lbl, in_bar ? LV_ALIGN_LEFT_MID : LV_ALIGN_TOP_LEFT, 52, in_bar ? 0 : y);
  } else {
    lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_ACCENT), 0);
    lv_obj_align(lbl, in_bar ? LV_ALIGN_CENTER : LV_ALIGN_TOP_MID, 0, in_bar ? 0 : y);
  }
}

void addBackButton(lv_obj_t *parent, lv_event_cb_t cb) {
  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_size(btn, 44, 44);
  lv_obj_align(btn, LV_ALIGN_TOP_LEFT, 4, 2);
  uiStyleBackBtn(btn);
  lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, NULL);
  lv_obj_t *lbl = lv_label_create(btn);
  lv_label_set_text(lbl, LV_SYMBOL_LEFT);
  lv_obj_set_style_text_font(lbl, &lv_font_montserrat_ext_18, 0);
  lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_center(lbl);
}

// The X a screen and a popup share: one look and one size wherever it closes.
static lv_obj_t* closeX(lv_obj_t* parent, lv_coord_t top) {
  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_size(btn, UI_TOUCH_MIN, UI_TOUCH_MIN);
  lv_obj_align(btn, LV_ALIGN_TOP_RIGHT, -UI_CLOSE_X_INSET, top);
  lv_obj_set_style_radius(btn, UI_RADIUS_BTN, 0);
  lv_obj_t *lbl = lv_label_create(btn);
  lv_label_set_text(lbl, LV_SYMBOL_CLOSE);
  lv_obj_set_style_text_font(lbl, &lv_font_montserrat_ext_18, 0);
  lv_obj_center(lbl);
  uiBtnRole(btn, BTN_CLOSE);
  return btn;
}

lv_obj_t* addCloseButton(lv_obj_t *parent) {
  lv_obj_t *btn = closeX(parent, UI_CLOSE_X_SCREEN_TOP);
  lv_obj_add_event_cb(btn, [](lv_event_t *e){ logSD("BTN: Close -> Main"); showMainScreen(); }, LV_EVENT_CLICKED, NULL);
  return btn;
}

lv_obj_t* uiPopupCloseX(lv_obj_t* box, lv_event_cb_t cb, void* user_data) {
  lv_obj_t* btn = closeX(box, UI_CLOSE_X_INSET);
  lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, user_data);
  return btn;
}

void uiCountdownFillSet(lv_obj_t *fill, lv_coord_t full_w, lv_coord_t *drawn_w,
                        uint32_t remaining_ms, uint32_t total_ms) {
  if (!fill || total_ms == 0) return;
  if (remaining_ms > total_ms) remaining_ms = total_ms;
  const lv_coord_t w = (lv_coord_t)((uint64_t)full_w * remaining_ms / total_ms);
  if (w == *drawn_w) return;
  *drawn_w = w;
  lv_obj_set_width(fill, w);
  lv_obj_set_x(fill, full_w - w);
}

bool uiMainScreenCovered() {
  lv_obj_t* const layers[] = { lv_scr_act(), lv_layer_top() };
  for (lv_obj_t* layer : layers) {
    const uint32_t n = lv_obj_get_child_cnt(layer);
    for (uint32_t i = 0; i < n; i++) {
      lv_obj_t* o = lv_obj_get_child(layer, i);
      if (lv_obj_has_flag(o, LV_OBJ_FLAG_HIDDEN)) continue;
      if (lv_obj_get_width(o) >= LV_HOR_RES && lv_obj_get_height(o) >= LV_VER_RES) return true;
    }
  }
  return false;
}

void buildSubHeader(lv_obj_t *parent, const char *title,
                    lv_event_cb_t back_cb, const char *back_hint) {
  (void)back_hint;
  addBackButton(parent, back_cb);

  lv_obj_t *lbl_title = lv_label_create(parent);
  lv_label_set_text(lbl_title, title);
  lv_obj_set_style_text_font(lbl_title, &lv_font_montserrat_ext_18, 0);
  uiStyleSubTitle(lbl_title, 12);

  addCloseButton(parent);
}

void logLvMem(const char* tag, int rows) {
  if (!sd_verbose) return;
  const LvMemStats m = lvMemStats();
  logSDf("[verbose] lvmem %s rows=%d free=%u used=%u%% int=%u ps=%u blocks=%u heap=%u",
    tag, rows, (unsigned)(LVGL_MEM_INTERNAL_BUDGET - m.int_used), (unsigned)m.used_pct,
    (unsigned)m.int_used, (unsigned)m.ps_used, (unsigned)m.blocks,
    (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
}

// One gate for every refusal: a cut list asks again on its retries, so a
// lasting low would otherwise write a line every LV_CUT_RETRY_MS. A row that
// fits resets it, so each list build that is cut still leaves its one line.
static LogGate s_row_refusal_gate{};

// Which of the two limits said no, and what the heap looked like then, so a
// cut list in the field can be told from a passing WiFi low.
static void logRowRefusal() {
  if (!logGateDue(&s_row_refusal_gate, lv_tick_get(), LV_ROW_REFUSAL_LOG_MS)) return;
  const LvMemStats m = lvMemStats();
  // The first of the two tests in lvMemInternalRoom() (lvgl_mem.cpp).
  const bool over_budget = m.int_used + LV_ROW_RESERVE_BYTES > LVGL_MEM_INTERNAL_BUDGET;
  logSDf("LVMEM: row refused (%s), heap=%u largest=%u int=%u ps=%u, %u more since last line",
         over_budget ? "budget" : "reserve",
         (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
         (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
         (unsigned)m.int_used, (unsigned)m.ps_used,
         (unsigned)logGateTakeSuppressed(&s_row_refusal_gate));
}

bool lvPoolHasRoomForRow() {
  // Fragmentation, the second thing the old pool check watched, is the heap's
  // business now: a row's blocks are small enough for any gap it has, and a
  // block that finds none goes to PSRAM instead of failing.
  if (lvMemInternalRoom(LV_ROW_RESERVE_BYTES)) {
    // The low is over: the next one starts with a line of its own.
    logGateReset(&s_row_refusal_gate);
    return true;
  }
  logRowRefusal();
  return false;
}

void lvListRowsBegin(LvListRows* rows, const char* name) {
  rows->name       = name;
  rows->psram_from = -1;
  rows->cut_at     = -1;
}

bool lvListRowFits(LvListRows* rows, int row) {
  // Probed without logging a refusal. A row that still fits internal RAM is
  // built whatever PSRAM holds: checking the floor first left a list empty
  // on a scale whose PSRAM was short while internal RAM had room.
  if (lvMemInternalRoom(LV_ROW_RESERVE_BYTES)) return true;
  if (heap_caps_get_free_size(MALLOC_CAP_SPIRAM) < LV_LIST_PSRAM_FLOOR_BYTES) {
    logSDf("%s: PSRAM low, list cut at %d rows", rows->name, row);
    rows->cut_at = row;
    return false;
  }
  if (rows->psram_from < 0) {
    rows->psram_from = row;
    logSDf("%s: internal RAM at its reserve, rows from %d on go to PSRAM",
           rows->name, row);
  }
  return true;
}

bool lvRoomForRowNoted(LvCutRetry* r) {
  if (lvPoolHasRoomForRow()) return true;
  if (!r->cut_ms) r->cut_ms = lv_tick_get() | 1u;   // never 0, which means "none cut"
  return false;
}

bool lvCutRetryDue(LvCutRetry* r) {
  if (!r->cut_ms || r->tries >= LV_CUT_RETRIES) return false;
  if (lv_tick_elaps(r->cut_ms) < LV_CUT_RETRY_MS) return false;
  // Still as low as when it was cut: the same list would be cut again, and
  // a list built again loses its scroll position for nothing.
  if (!lvPoolHasRoomForRow()) { r->cut_ms = lv_tick_get() | 1u; return false; }
  r->cut_ms = 0;
  r->tries++;
  return true;
}

void lvCutRetryReset(LvCutRetry* r) {
  r->cut_ms = 0;
  r->tries  = 0;
}

int filamanStatusStrId(int status_id) {
  switch (status_id) {
    case FILAMAN_STATUS_NEW:      return STR_STATUS_NEW;
    case FILAMAN_STATUS_OPENED:   return STR_STATUS_OPENED;
    case FILAMAN_STATUS_DRYING:   return STR_STATUS_DRYING;
    case FILAMAN_STATUS_ACTIVE:   return STR_STATUS_ACTIVE;
    case FILAMAN_STATUS_EMPTY:    return STR_STATUS_EMPTY;
    case FILAMAN_STATUS_ARCHIVED: return STR_ARCHIVED;
    default:                      return STR_STATUS_UNKNOWN;
  }
}

uint32_t filamanStatusColor(int status_id) {
  switch (status_id) {
    case FILAMAN_STATUS_NEW:      return UI_COL_VALUE_BLUE;
    case FILAMAN_STATUS_OPENED:   return UI_COL_GOOD;
    case FILAMAN_STATUS_DRYING:   return UI_COL_WARN;
    case FILAMAN_STATUS_ACTIVE:   return UI_COL_GOOD;
    case FILAMAN_STATUS_EMPTY:    return UI_COL_BAD;
    case FILAMAN_STATUS_ARCHIVED: return UI_COL_ARCHIVED;
    default:                      return UI_COL_CAPTION;
  }
}

// The "?" circle: 34 px, 12 px left of the 44 px close button at x 432.
static const lv_coord_t HDR_HELP_PX   = 34;
static const lv_coord_t HDR_HELP_X_PX = 386;
static const lv_coord_t HDR_HELP_Y_PX = 5;
// What a header title keeps clear of the circle.
static const lv_coord_t HDR_HELP_GAP_PX = 8;

// A title centred on the screen can reach into the circle: the German "Tag
// nach Verlinken beschreiben" ends on its very edge. A header label that does
// moves left until it keeps the gap; the back button leaves the room for it.
static void keepHeaderClearOfHelp(lv_obj_t *scr) {
  lv_obj_update_layout(scr);
  const uint32_t n = lv_obj_get_child_cnt(scr);
  for (uint32_t i = 0; i < n; i++) {
    lv_obj_t *c = lv_obj_get_child(scr, i);
    if (!lv_obj_check_type(c, &lv_label_class)) continue;
    if (lv_obj_get_y(c) > HDR_HELP_Y_PX + HDR_HELP_PX) continue;
    const lv_coord_t over = lv_obj_get_x(c) + lv_obj_get_width(c) + HDR_HELP_GAP_PX - HDR_HELP_X_PX;
    if (over > 0) lv_obj_set_x(c, lv_obj_get_x_aligned(c) - over);
  }
}

lv_obj_t* addHeaderHelp(lv_obj_t *scr, int title_id, int text_id) {
  keepHeaderClearOfHelp(scr);
  lv_obj_t *help = lv_btn_create(scr);
  lv_obj_set_size(help, HDR_HELP_PX, HDR_HELP_PX);
  lv_obj_set_pos(help, HDR_HELP_X_PX, HDR_HELP_Y_PX);
  lv_obj_set_style_bg_opa(help, LV_OPA_TRANSP, 0);
  lv_obj_set_style_bg_color(help, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_bg_opa(help, LV_OPA_COVER, LV_STATE_PRESSED);
  lv_obj_set_style_border_color(help, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_border_width(help, 1, 0);
  lv_obj_set_style_radius(help, LV_RADIUS_CIRCLE, 0);
  lv_obj_set_style_shadow_width(help, 0, 0);
  lv_obj_set_style_pad_all(help, 0, 0);
  // Below the 44 px touch minimum by design, like the row help: the hit area
  // is widened instead.
  lv_obj_set_ext_click_area(help, 6);
  lv_obj_add_event_cb(help, infoPopupEventCb, LV_EVENT_CLICKED,
                      INFO_POPUP_ARG(title_id, text_id));
  lv_obj_t *q = lv_label_create(help);
  lv_label_set_text(q, "?");
  lv_obj_set_style_text_color(q, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_set_style_text_font(q, &lv_font_montserrat_ext_16, 0);
  lv_obj_align(q, LV_ALIGN_CENTER, 0, 0);
  return help;
}

void releaseScreen(lv_obj_t **scr) {
  if (!scr || !*scr) return;
  // Hidden first: the object lives until the next timer pass, and a released
  // screen must take no tap and paint nothing in the meantime - the list it
  // rendered from may be freed by the line after this call.
  lv_obj_add_flag(*scr, LV_OBJ_FLAG_HIDDEN);
  lv_obj_del_async(*scr);
  *scr = nullptr;
}

lv_obj_t* buildOverlayScreen() {
  // One reading per screen built, taken before anything is allocated for it.
  // Every overlay screen in the firmware comes through here, so the sequence
  // of these lines is the pool's trend across a navigation session - which is
  // the shape the problem has: not one screen that is too expensive, but free
  // memory that does not come back. Read it next to the "BUILD: xScreen" line
  // the caller logs immediately before.
  logLvMem("screen", 0);

  lv_obj_t *scr = lv_obj_create(lv_scr_act());
  lv_obj_set_size(scr, 480, 320);
  lv_obj_set_pos(scr, 0, 0);
  lv_obj_add_flag(scr, LV_OBJ_FLAG_HIDDEN);
  lv_obj_set_style_radius(scr, 0, 0);
  lv_obj_set_style_border_width(scr, 0, 0);
  lv_obj_set_style_pad_all(scr, 0, 0);
  lv_obj_clear_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_GROUND), 0);
  return scr;
}


// ---------------------------------------------------------------------------
//  Settings rows, built from the registry
// ---------------------------------------------------------------------------

// The list body every settings screen uses. These fourteen lines stood word
// for word in seven files, each with the same warning comment attached.
lv_obj_t* buildOptionList(lv_obj_t *parent) {
  lv_obj_t *list = lv_obj_create(parent);
  lv_obj_set_size(list, 480, 263);
  lv_obj_set_pos(list, 0, 57);
  lv_obj_set_style_bg_opa(list, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(list, 0, 0);
  lv_obj_set_style_pad_left(list, 12, 0);
  lv_obj_set_style_pad_right(list, 12, 0);
  lv_obj_set_style_pad_top(list, 6, 0);
  lv_obj_set_style_pad_bottom(list, 6, 0);
  lv_obj_set_style_pad_row(list, 6, 0);
  // makeListBtn() never positions its button, it relies on the parent's
  // layout. Without a flex flow every entry lands on the content origin and
  // only the last one added is visible.
  lv_obj_set_flex_flow(list, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_scroll_dir(list, LV_DIR_VER);
  lv_obj_set_scrollbar_mode(list, LV_SCROLLBAR_MODE_AUTO);
  lv_obj_clear_flag(list, LV_OBJ_FLAG_SCROLL_ELASTIC);
  lv_obj_add_flag(list, UI_FLAG_OPTION_LIST);
  return list;
}

// The list's width inside its side padding, and the extra air above a heading
// on top of the list's own row gap, so it reads as the start of a group.
#define LIST_SECTION_W       456
#define LIST_SECTION_PAD_TOP 10
#define LIST_SECTION_PAD_LEFT 4

lv_obj_t* addListSection(lv_obj_t* list, int text_id) {
  lv_obj_t* lbl = lv_label_create(list);
  lv_obj_set_width(lbl, LIST_SECTION_W);
  lv_label_set_long_mode(lbl, LV_LABEL_LONG_DOT);
  lv_label_set_text(lbl, T(text_id));
  lv_obj_set_style_text_font(lbl, UI_FONT_SMALL, 0);
  lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_INK_SOFT), 0);
  lv_obj_set_style_pad_top(lbl, LIST_SECTION_PAD_TOP, 0);
  lv_obj_set_style_pad_left(lbl, LIST_SECTION_PAD_LEFT, 0);
  return lbl;
}

// The scale switch, carried out by the screen rather than by settingSet():
// through setScaleFitted() for the readings it drops, then the row and the
// restart question. Both through flags: the rebuild deletes the screen this
// button sits on and runs hideAllOverlays(), which would take a popup opened
// here down with it.
static void scaleFittedTapped(bool on) {
  setScaleFitted(on);
  logSDf("BTN: Options -> scale_fitted %s", g_scale_fitted ? "ON" : "OFF");
  scale_sub_rebuild_pending = true;
  show_reboot_pending = true;
}

// A row that leads somewhere hands over instead of changing anything. The
// screens behind these carry logic a table cannot hold - a create assistant,
// a numeric window, a reason why one choice is unavailable.
static void openFromRow(SettingScreen opens) {
  switch (opens) {
    case OPEN_SP_EXTRA_FIELDS: show_extra_fields_pending    = true; break;
    case OPEN_FLM_FIELDS:      show_filaman_fields_pending  = true; break;
    case OPEN_AMS_ASSIGN:      show_ams_assign_pending      = true; break;
    case OPEN_BB_DRIED:        show_bambuddy_dried_pending  = true; break;
    case OPEN_TAG_COMP:        show_tag_comp_pending        = true; break;
    case OPEN_DRYING:          show_drying_reminder_pending = true; break;
    case OPEN_TAG_WRITE:       show_tagwrite_pending        = true; break;
    case OPEN_TAG_READ:        show_tagread_pending         = true; break;
    case OPEN_LAST_USED:       show_lastused_pending        = true; break;
    case OPEN_BAG:             show_bag_pending             = true; break;
    case OPEN_CALIBRATE:       show_factor_pending          = true; break;
    // Asks first; the reset itself runs on the loop (cal_reset_pending).
    case OPEN_CAL_RESET: {
      char ask[64]; copyT(ask, sizeof(ask), STR_CAL_RESET_CONFIRM);
      showConfirmPopup(ask, 6);
      break;
    }
    default: break;
  }
}

static void settingRowClicked(lv_event_t *e) {
  const SettingDesc *s =
    (const SettingDesc *)lv_obj_get_user_data(lv_event_get_target(e));
  if (!s) return;

  if (s->opens != OPEN_NONE) {
    logSDf("BTN: Options -> %s", s->id);
    openFromRow(s->opens);
  }
}

// The switch of a SET_BOOL row. Only the switch itself gets here: the row is
// not clickable, so a tap beside it or a scroll over it changes nothing.
static void settingSwitchChanged(lv_event_t *e) {
  lv_obj_t *sw = lv_event_get_target(e);
  const SettingDesc *s = (const SettingDesc *)lv_event_get_user_data(e);
  if (!s) return;
  const bool on = lv_obj_has_state(sw, LV_STATE_CHECKED);

  // Carried out by the screen: it ends with the restart question, and the
  // rebuild shows the row as it really stands.
  if (s->opens == OPEN_SCALE_FITTED) { scaleFittedTapped(on); return; }

  settingSet(*s, on ? 1 : 0);
  logSDf("BTN: Options -> %s %s", s->id, on ? "ON" : "OFF");
  // Painted where it stands: no row of the table depends on another switch, so
  // the list is neither rebuilt nor sent back to its first row.
  listBtnSetActive(lv_obj_get_parent(sw), settingActive(*s));
}

lv_obj_t* addSettingRow(lv_obj_t *list, const SettingDesc &s) {
  char buf_t[40];
  copyT(buf_t, sizeof(buf_t), (StringID)s.str_name);

  char buf_s[64];
  settingSubtitle(s, buf_s, sizeof(buf_s));

  // A switch shows its own state. Anything else is plain, except a row that
  // says otherwise: the AMS row while a mode is set, Write tags while
  // writing is on.
  const bool active = settingActive(s);

  lv_obj_t *help = nullptr;
  lv_obj_t *btn = makeListBtn(list, s.icon, buf_t, buf_s, active,
                              s.str_info ? &help : nullptr);
  if (help) lv_obj_add_event_cb(help, infoPopupEventCb, LV_EVENT_CLICKED,
                                INFO_POPUP_ARG(s.str_name, s.str_info));

  // A switch row carries an iPhone style switch in place of the arrow, and only
  // that switch reacts to a touch (addRowSwitch()).
  if (s.kind == SET_BOOL) addRowSwitch(btn, help, active, settingSwitchChanged, (void *)&s);

  // Two rows of Spools & scale carry more than the table says: the drying row
  // the room climate beside its title, the calibration reset the danger tone.
  if (s.opens == OPEN_DRYING)    climateTileValues(btn);
  if (s.opens == OPEN_CAL_RESET) listBtnTone(btn, TONE_DANGER);

  // The descriptor lives in ROM, so the pointer stays valid for as long as the
  // row does and nothing has to be freed with it.
  lv_obj_set_user_data(btn, (void *)&s);
  if (s.kind != SET_BOOL) lv_obj_add_event_cb(btn, settingRowClicked, LV_EVENT_CLICKED, NULL);
  return btn;
}

// One screen's worth of rows: everything in the table that belongs to this
// section and this backend and applies right now, in table order.
void addSettingRows(lv_obj_t *list, uint8_t section,
                    const char *after_key, SettingRowsHook after) {
  int rows = 0;
  for (size_t i = 0; i < SETTINGS_COUNT; i++) {
    if (SETTINGS[i].section != section) continue;
    if (!settingVisible(SETTINGS[i])) continue;
    addSettingRow(list, SETTINGS[i]);
    rows++;
    if (after && after_key && strcmp(SETTINGS[i].id, after_key) == 0) { after(list); rows++; }
  }
  // What the rows themselves cost, against the reading buildOverlayScreen()
  // took a moment earlier. The difference is one screen's worth of rows.
  logLvMem("options", rows);
}

lv_obj_t* labelOneLine(lv_obj_t* parent, const char* text, const lv_font_t* font, int max_w) {
  lv_obj_t* l = lv_label_create(parent);
  lv_obj_set_style_text_font(l, font, 0);
  lv_label_set_text(l, text);
  lv_point_t size;
  lv_txt_get_size(&size, text, font, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
  lv_obj_set_size(l, LV_MIN(size.x, max_w), lv_font_get_line_height(font));
  lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
  return l;
}

void labelDotLine(lv_obj_t* l, lv_coord_t w) {
  lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
  lv_obj_set_size(l, w, lv_font_get_line_height(lv_obj_get_style_text_font(l, LV_PART_MAIN)));
}

lv_obj_t* padButton(lv_obj_t* parent, int x, int y, int w, int h, uint32_t bg, uint32_t bg_pressed) {
  lv_obj_t* b = lv_btn_create(parent);
  lv_obj_set_size(b, w, h);
  lv_obj_set_pos(b, x, y);
  lv_obj_set_style_bg_color(b, lv_color_hex(bg), 0);
  lv_obj_set_style_bg_color(b, lv_color_hex(bg_pressed), LV_STATE_PRESSED);
  lv_obj_set_style_radius(b, UI_RADIUS_INPUT, 0);
  lv_obj_set_style_shadow_width(b, 0, 0);
  lv_obj_set_style_border_width(b, 1, 0);
  lv_obj_set_style_border_color(b, lv_color_hex(UI_COL_LINE_SOFT), 0);
  return b;
}

lv_obj_t* uiPopupBox(lv_obj_t** slot, int w, int h) {
  releaseScreen(slot);
  lv_obj_t* scrim = lv_obj_create(lv_scr_act());
  *slot = scrim;
  lv_obj_set_size(scrim, LV_HOR_RES, LV_VER_RES);
  lv_obj_set_pos(scrim, 0, 0);
  lv_obj_set_style_bg_color(scrim, lv_color_hex(UI_COL_SCRIM), 0);
  lv_obj_set_style_bg_opa(scrim, UI_OPA_SCRIM, 0);
  lv_obj_set_style_border_width(scrim, 0, 0);
  lv_obj_set_style_radius(scrim, 0, 0);
  lv_obj_set_style_pad_all(scrim, 0, 0);
  lv_obj_clear_flag(scrim, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t* box = lv_obj_create(scrim);
  lv_obj_set_size(box, w, h);
  lv_obj_align(box, LV_ALIGN_CENTER, 0, 0);
  lv_obj_set_style_bg_color(box, lv_color_hex(UI_COL_SURFACE), 0);
  lv_obj_set_style_border_color(box, lv_color_hex(UI_COL_POPUP_BORDER), 0);
  lv_obj_set_style_border_width(box, 2, 0);
  lv_obj_set_style_radius(box, UI_RADIUS_BOX, 0);
  lv_obj_set_style_pad_all(box, 0, 0);
  lv_obj_clear_flag(box, LV_OBJ_FLAG_SCROLLABLE);
  return box;
}

lv_obj_t* padLabel(lv_obj_t* btn, const char* text, uint32_t col, const lv_font_t* font) {
  lv_obj_t* l = lv_label_create(btn);
  lv_label_set_text(l, text);
  lv_obj_set_style_text_color(l, lv_color_hex(col), 0);
  lv_obj_set_style_text_font(l, font, 0);
  lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_center(l);
  return l;
}

lv_obj_t* uiIconDisc(lv_obj_t* parent, const lv_img_dsc_t* icon, int diameter,
                     uint32_t bg, uint32_t ink) {
  lv_obj_t* disc = lv_obj_create(parent);
  lv_obj_remove_style_all(disc);
  lv_obj_set_size(disc, diameter, diameter);
  lv_obj_set_style_radius(disc, LV_RADIUS_CIRCLE, 0);
  lv_obj_set_style_bg_color(disc, lv_color_hex(bg), 0);
  lv_obj_set_style_bg_opa(disc, LV_OPA_COVER, 0);
  lv_obj_clear_flag(disc, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(disc, LV_OBJ_FLAG_EVENT_BUBBLE);
  lv_obj_t* img = lv_img_create(disc);
  lv_img_set_src(img, icon);
  lv_obj_set_style_img_recolor(img, lv_color_hex(ink), 0);
  lv_obj_set_style_img_recolor_opa(img, LV_OPA_COVER, 0);
  lv_obj_center(img);
  return disc;
}

void spoolStartText(const SpoolStart& s, bool tare_inherited, char* out, size_t out_size) {
  if (s.verdict == START_NOT_WEIGHED) {
    snprintf(out, out_size, T(STR_TAGNEW_W_NOT), s.label_g);
  } else if (s.verdict == START_NO_TARE) {
    snprintf(out, out_size, T(STR_TAGNEW_W_NO_TARE), s.label_g);
  } else if (s.verdict == START_OVER && tare_inherited) {
    snprintf(out, out_size, T(STR_TAGNEW_W_OVER_TARE), s.net_g, s.tare_g);
  } else if (s.verdict == START_OVER) {
    snprintf(out, out_size, T(STR_TAGNEW_W_OVER), s.net_g, s.label_g);
  } else if (s.verdict == START_FULL && s.initial_g != s.label_g) {
    snprintf(out, out_size, T(STR_TAGNEW_W_FULL), s.remaining_g);
  } else {
    // Used, or full on a default core: the label stays the full weight.
    snprintf(out, out_size, T(STR_TAGNEW_W_OF), s.remaining_g, s.label_g);
  }
}

void listBtnTone(lv_obj_t* btn, ListTone tone) {
  if (tone == TONE_PLAIN) return;
  // Amber is the same one the status bar and the web UI already warn in,
  // red the same one the reset dialog uses, so neither introduces a colour.
  const uint32_t border  = (tone == TONE_DANGER) ? UI_COL_BAD_BG_PRESSED : UI_COL_CAUTION_BG;
  const uint32_t bg      = (tone == TONE_DANGER) ? UI_COL_DANGER_ROW : UI_COL_CAUTION_ROW;
  const uint32_t pressed = (tone == TONE_DANGER) ? UI_COL_BAD_BG : UI_COL_AMBER_LINE;
  const uint32_t text    = (tone == TONE_DANGER) ? UI_COL_DANGER_TEXT : UI_COL_WARN;
  lv_obj_set_style_border_color(btn, lv_color_hex(border), 0);
  lv_obj_set_style_bg_color(btn, lv_color_hex(bg), 0);
  lv_obj_set_style_bg_color(btn, lv_color_hex(pressed), LV_STATE_PRESSED);
  // Child 0 is the icon, child 1 the title. Both take the tone so the row
  // reads as a warning before the text is read.
  lv_obj_t *ico_lbl = lv_obj_get_child(btn, 0);
  lv_obj_t *ttl_lbl = lv_obj_get_child(btn, 1);
  if (ico_lbl) lv_obj_set_style_text_color(ico_lbl, lv_color_hex(text), 0);
  if (ttl_lbl) lv_obj_set_style_text_color(ttl_lbl, lv_color_hex(text), 0);
}

void styleLeaveButton(lv_obj_t* btn, const char* icon) {
  if (!btn) return;
  lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_ROW), 0);
  lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(btn, UI_LEAVE_BORDER_W, 0);
  lv_obj_set_style_border_color(btn, lv_color_hex(UI_COL_LINE), 0);
  lv_obj_set_style_border_opa(btn, LV_OPA_COVER, 0);
  // The theme's shadow, which callers used to switch off one by one.
  lv_obj_set_style_shadow_width(btn, 0, 0);
  lv_obj_t* lbl = nullptr;
  for (uint32_t i = 0; i < lv_obj_get_child_cnt(btn) && !lbl; i++) {
    lv_obj_t* c = lv_obj_get_child(btn, i);
    if (lv_obj_check_type(c, &lv_label_class)) lbl = c;
  }
  if (!lbl) return;
  // The caller sized the label to its caption alone; with the icon in front a
  // shortening label came out as "x ..." (the entry tiles). Sized to its text
  // instead; the button clips one that really is too long.
  const lv_label_long_mode_t mode = lv_label_get_long_mode(lbl);
  if (mode == LV_LABEL_LONG_DOT || mode == LV_LABEL_LONG_SCROLL ||
      mode == LV_LABEL_LONG_SCROLL_CIRCULAR) {
    lv_label_set_long_mode(lbl, LV_LABEL_LONG_CLIP);
    lv_obj_set_width(lbl, LV_SIZE_CONTENT);
  }
  // Icon and caption in one label, so the pair stays centred as before.
  char text[64];
  snprintf(text, sizeof(text), "%s  %s", icon, lv_label_get_text(lbl));
  lv_label_set_text(lbl, text);
  lv_obj_set_style_text_color(lbl, lv_color_hex(UI_COL_INK_2), 0);
}

lv_coord_t uiTextWidth(const char* s, const lv_font_t* font) {
  return lv_txt_get_width(s, (uint32_t)strlen(s), font, 0, LV_TEXT_FLAG_NONE);
}

// A header button is 44 px, 4 px from the edge; the title keeps 8 px from it.
static const lv_coord_t HDR_TITLE_MAX_W_PX = 480 - 2 * (4 + 44 + 8);

void uiFitHeaderTitle(char* out, size_t n, const char* head, const char* tail, const lv_font_t* font) {
  char h[80];
  snprintf(h, sizeof(h), "%s", head);
  uiFitLine(h, sizeof(h), font, HDR_TITLE_MAX_W_PX - uiTextWidth(tail, font));
  snprintf(out, n, "%s%s", h, tail);
}

void uiFitLine(char* s, size_t n, const lv_font_t* font, lv_coord_t max_w) {
  if (!s || !font || n == 0 || uiTextWidth(s, font) <= max_w) return;
  static const char kDots[] = "...";
  char buf[96];
  size_t len = strlen(s);
  while (len > 0) {
    // Back one character, not one byte.
    do { len--; } while (len > 0 && ((uint8_t)s[len] & 0xC0) == 0x80);
    size_t keep = len;
    while (keep > 0 && s[keep - 1] == ' ') keep--;
    snprintf(buf, sizeof(buf), "%.*s%s", (int)keep, s, kDots);
    if (uiTextWidth(buf, font) <= max_w) break;
  }
  if (len == 0) snprintf(buf, sizeof(buf), "%s", kDots);
  snprintf(s, n, "%s", buf);
}
