#include "entry_tile.h"

#include "lang.h"
#include "ui/theme.h"
#include "ui/ui_common.h"

// The screen's own coordinates: tiles from under the context line at y 60
// down to the low row, which ends 16 px above the bottom edge.
#define ENTRY_X             16
#define ENTRY_GAP           8
#define ENTRY_ROW_W         (480 - 2 * ENTRY_X)
#define ENTRY_TILE_Y        84
#define ENTRY_TILE_H        156
#define ENTRY_LOW_Y         256
#define ENTRY_LOW_H         48
// Air between the caption and the tile's sides, and between symbol and
// caption.
#define TILE_TEXT_PAD_X     6
#define TILE_SYMBOL_GAP     10
// The longest caption wraps to two lines ("Archivierte Spulen", "Nouvelle de
// la base" in 132 px); symbol and two lines are centred as one block.
#define TILE_CAPTION_LINES  2

static void neutralLook(lv_obj_t* b) {
  lv_obj_set_style_bg_color(b, lv_color_hex(UI_COL_ROW), 0);
  lv_obj_set_style_bg_color(b, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_border_width(b, 1, 0);
  lv_obj_set_style_border_color(b, lv_color_hex(UI_COL_LINE), 0);
}

EntryRect entryTileRect(int i, int n) {
  if (n < 1) n = 1;
  const lv_coord_t w = (ENTRY_ROW_W - (n - 1) * ENTRY_GAP) / n;
  return { (lv_coord_t)(ENTRY_X + i * (w + ENTRY_GAP)), ENTRY_TILE_Y, w, ENTRY_TILE_H };
}

// The grid takes the whole area under the context line down to 8 px above the
// bottom edge.
#define ENTRY_GRID_H        228

EntryRect entryGridRect(int i, int n) {
  if (n <= 3) return entryTileRect(i, n);
  const int cols = (n == 4) ? 2 : 3;
  const lv_coord_t w = (ENTRY_ROW_W - (cols - 1) * ENTRY_GAP) / cols;
  const lv_coord_t h = (ENTRY_GRID_H - ENTRY_GAP) / 2;
  return { (lv_coord_t)(ENTRY_X + (i % cols) * (w + ENTRY_GAP)),
           (lv_coord_t)(ENTRY_TILE_Y + (i / cols) * (h + ENTRY_GAP)), w, h };
}

static lv_obj_t* entryBase(lv_obj_t* parent, const EntryRect& r, lv_event_cb_t cb) {
  lv_obj_t* b = lv_btn_create(parent);
  lv_obj_set_size(b, r.w, r.h);
  lv_obj_set_pos(b, r.x, r.y);
  lv_obj_set_style_radius(b, UI_RADIUS_ROW, 0);
  lv_obj_set_style_shadow_width(b, 0, 0);
  lv_obj_set_style_pad_all(b, 0, 0);
  lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
  return b;
}

lv_obj_t* entryTile(lv_obj_t* parent, const EntryRect& r, const char* symbol,
                    const char* caption, lv_event_cb_t cb) {
  lv_obj_t* b = entryBase(parent, r, cb);
  neutralLook(b);

  const lv_coord_t symbol_h = lv_font_get_line_height(UI_FONT_ICON);
  const lv_coord_t block_h = symbol_h + TILE_SYMBOL_GAP +
                             TILE_CAPTION_LINES * lv_font_get_line_height(UI_FONT_BODY);
  const lv_coord_t symbol_y = (r.h - block_h) / 2;

  lv_obj_t* sym = lv_label_create(b);
  lv_label_set_text(sym, symbol);
  lv_obj_set_style_text_font(sym, UI_FONT_ICON, 0);
  lv_obj_set_style_text_color(sym, lv_color_hex(UI_COL_ACCENT), 0);
  lv_obj_align(sym, LV_ALIGN_TOP_MID, 0, symbol_y);

  lv_obj_t* l = lv_label_create(b);
  lv_label_set_text(l, caption);
  lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(l, r.w - 2 * TILE_TEXT_PAD_X);
  lv_obj_set_style_text_font(l, UI_FONT_BODY, 0);
  lv_obj_set_style_text_color(l, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(l, LV_ALIGN_TOP_MID, 0, symbol_y + symbol_h + TILE_SYMBOL_GAP);
  return b;
}

lv_obj_t* entryTileTitled(lv_obj_t* parent, const EntryRect& r, const char* symbol,
                          const char* title, const char* subtitle, lv_event_cb_t cb) {
  lv_obj_t* b = entryBase(parent, r, cb);
  neutralLook(b);

  // The title wraps like the other tiles' captions ("New from Filament" is
  // wider than 132 px in English); the subtitle follows right under its last
  // line, and symbol, title and subtitle are centred as one block.
  const lv_coord_t symbol_h = lv_font_get_line_height(UI_FONT_ICON);
  const lv_coord_t body_h = lv_font_get_line_height(UI_FONT_BODY);
  const lv_coord_t sub_h = lv_font_get_line_height(&lv_font_montserrat_ext_12);

  lv_obj_t* sym = lv_label_create(b);
  lv_label_set_text(sym, symbol);
  lv_obj_set_style_text_font(sym, UI_FONT_ICON, 0);
  lv_obj_set_style_text_color(sym, lv_color_hex(UI_COL_ACCENT), 0);

  lv_obj_t* t = lv_label_create(b);
  lv_label_set_text(t, title);
  lv_label_set_long_mode(t, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(t, r.w - 2 * TILE_TEXT_PAD_X);
  lv_obj_set_style_text_font(t, UI_FONT_BODY, 0);
  lv_obj_set_style_text_color(t, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_align(t, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_update_layout(t);
  const lv_coord_t title_h = lv_obj_get_height(t);
  const int title_lines = title_h > body_h + body_h / 2 ? 2 : 1;

  // One line of title keeps the two-line caption block of the other tiles,
  // with the subtitle in the second slot; two lines push the subtitle below.
  const lv_coord_t text_h = (title_lines == 1) ? TILE_CAPTION_LINES * body_h
                                               : title_lines * body_h + 2 + sub_h;
  const lv_coord_t block_h = symbol_h + TILE_SYMBOL_GAP + text_h;
  const lv_coord_t symbol_y = (r.h - block_h) / 2;
  const lv_coord_t title_y = symbol_y + symbol_h + TILE_SYMBOL_GAP;
  lv_obj_align(sym, LV_ALIGN_TOP_MID, 0, symbol_y);
  lv_obj_align(t, LV_ALIGN_TOP_MID, 0, title_y);

  lv_obj_t* sub = lv_label_create(b);
  lv_label_set_text(sub, subtitle);
  lv_label_set_long_mode(sub, LV_LABEL_LONG_DOT);
  lv_obj_set_width(sub, r.w - 2 * TILE_TEXT_PAD_X);
  lv_obj_set_style_text_font(sub, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_style_text_color(sub, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_align(sub, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(sub, LV_ALIGN_TOP_MID, 0, title_y + title_lines * body_h + 2);
  return b;
}

static lv_obj_t* entryLowButton(lv_obj_t* parent, const EntryRect& r, const char* caption,
                                bool cancel, lv_event_cb_t cb) {
  lv_obj_t* b = entryBase(parent, r, cb);
  if (!cancel) neutralLook(b);
  lv_obj_t* l = lv_label_create(b);
  lv_label_set_text(l, caption);
  lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
  lv_obj_set_width(l, r.w - 2 * TILE_TEXT_PAD_X);
  lv_obj_set_style_text_font(l, UI_FONT_BODY, 0);
  lv_obj_set_style_text_color(l, lv_color_hex(UI_COL_INK_2), 0);
  lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_center(l);
  return b;
}

void entryBottomRow(lv_obj_t* parent, const char* id_caption, lv_event_cb_t id_cb,
                    lv_event_cb_t cancel_cb) {
  const lv_coord_t half_w = (ENTRY_ROW_W - ENTRY_GAP) / 2;
  const EntryRect id_r = { ENTRY_X, ENTRY_LOW_Y, half_w, ENTRY_LOW_H };
  const EntryRect cancel_r = { (lv_coord_t)(ENTRY_X + half_w + ENTRY_GAP), ENTRY_LOW_Y,
                               half_w, ENTRY_LOW_H };
  entryLowButton(parent, id_r, id_caption, false, id_cb);
  styleLeaveButton(entryLowButton(parent, cancel_r, T(STR_CANCEL), true, cancel_cb));
}
