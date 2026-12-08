#include "ui/print_qr_hint.h"

#include "lang.h"
#include "ui/theme.h"

#define QH_PAD        12   // inside the box, all round
#define QH_GAP         6   // between the symbol, the title and the note
#define QH_TEXT_W     (PRINT_QR_HINT_W - 2 * QH_PAD)

// The children in the order they are built.
enum { QH_CHILD_ICON = 0, QH_CHILD_TITLE, QH_CHILD_NOTE };

static lv_obj_t* hintLabel(lv_obj_t* box, const lv_font_t* font, uint32_t colour) {
  lv_obj_t* l = lv_label_create(box);
  lv_obj_set_style_text_font(l, font, 0);
  lv_obj_set_style_text_color(l, lv_color_hex(colour), 0);
  lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(l, QH_TEXT_W);
  lv_label_set_text(l, "");
  return l;
}

lv_obj_t* printQrHintCreate(lv_obj_t* parent) {
  lv_obj_t* box = lv_obj_create(parent);
  lv_obj_set_size(box, PRINT_QR_HINT_W, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_color(box, lv_color_hex(UI_COL_AMBER_ROW), 0);
  lv_obj_set_style_border_color(box, lv_color_hex(UI_COL_AMBER_LINE), 0);
  lv_obj_set_style_border_width(box, 1, 0);
  lv_obj_set_style_radius(box, UI_RADIUS_ROW, 0);
  lv_obj_set_style_pad_all(box, QH_PAD, 0);
  lv_obj_set_style_pad_row(box, QH_GAP, 0);
  lv_obj_set_flex_flow(box, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(box, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_clear_flag(box, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_clear_flag(box, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_t* icon = hintLabel(box, UI_FONT_HEADLINE, UI_COL_WARN);
  lv_label_set_text(icon, LV_SYMBOL_WARNING);
  lv_obj_t* title = hintLabel(box, UI_FONT_BODY, UI_COL_WARN);
  lv_label_set_text(title, T(STR_QR_OFF_TITLE));
  hintLabel(box, UI_FONT_SMALL, UI_COL_INK_SOFT);
  lv_obj_add_flag(box, LV_OBJ_FLAG_HIDDEN);
  return box;
}

void printQrHintShow(lv_obj_t* hint, const char* note, lv_coord_t min_h) {
  if (!hint) return;
  lv_label_set_text(lv_obj_get_child(hint, QH_CHILD_NOTE), note ? note : "");
  lv_obj_set_style_min_height(hint, min_h, 0);
  lv_obj_clear_flag(hint, LV_OBJ_FLAG_HIDDEN);
}

void printQrHintHide(lv_obj_t* hint) {
  if (hint) lv_obj_add_flag(hint, LV_OBJ_FLAG_HIDDEN);
}
