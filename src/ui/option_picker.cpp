#include "option_picker.h"

#include <Arduino.h>
#include <lvgl.h>
#include <string.h>

#include "app/app_state.h"
#include "hardware/sd_logger.h"
#include "navigation.h"
#include "theme.h"
#include "ui_common.h"

// Room the note at the foot takes off the list: two lines of the small font
// and its gap to the edge.
#define PICKER_FOOTER_H     48
#define PICKER_FOOTER_W     440
#define PICKER_FOOTER_GAP   6
// The list's own height without a note (buildOptionList()).
#define PICKER_LIST_H       263

static void (*s_pick)(uint8_t) = nullptr;
static void (*s_back)() = nullptr;

static void onBack(lv_event_t*) {
  logSD("BTN: Picker -> back");
  if (s_back) s_back();
}

static void onRow(lv_event_t* e) {
  const uint8_t v = (uint8_t)(intptr_t)lv_obj_get_user_data(lv_event_get_target(e));
  logSDf("BTN: Picker -> %u", (unsigned)v);
  if (s_pick) s_pick(v);
  if (s_back) s_back();
}

static void addRow(lv_obj_t* list, const PickerEntry& en, bool chosen) {
  lv_obj_t* btn = makeListBtn(list, "", en.title ? en.title : "", en.sub ? en.sub : "", chosen);
  markListBtnChosen(btn, chosen);
  lv_obj_set_user_data(btn, (void*)(intptr_t)en.value);
  lv_obj_add_event_cb(btn, onRow, LV_EVENT_CLICKED, NULL);
}

static void addFooter(lv_obj_t* list, const char* text) {
  lv_obj_set_height(list, PICKER_LIST_H - PICKER_FOOTER_H);
  lv_obj_t* note = lv_label_create(scr_picker);
  lv_label_set_text(note, text);
  lv_obj_set_style_text_color(note, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(note, &lv_font_montserrat_ext_12, 0);
  lv_obj_set_style_text_align(note, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(note, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(note, PICKER_FOOTER_W);
  lv_obj_align(note, LV_ALIGN_BOTTOM_MID, 0, -PICKER_FOOTER_GAP);
}

void showOptionPicker(const PickerSpec& spec) {
  logSDf("BUILD: Picker '%s'", spec.title ? spec.title : "");
  releaseScreen(&scr_picker);
  s_pick = spec.pick;
  s_back = spec.back;
  scr_picker = buildOverlayScreen();
  buildSubHeader(scr_picker, spec.title ? spec.title : "", onBack);
  lv_obj_t* list = buildOptionList(scr_picker);
  const uint8_t n = spec.count < PICKER_MAX_ENTRIES ? spec.count : PICKER_MAX_ENTRIES;
  for (uint8_t i = 0; i < n; i++) addRow(list, spec.entries[i], spec.entries[i].value == spec.chosen);
  if (spec.footer && spec.footer[0]) addFooter(list, spec.footer);
  hideAllOverlays();
  lv_obj_clear_flag(scr_picker, LV_OBJ_FLAG_HIDDEN);
}

void releaseOptionPicker() { releaseScreen(&scr_picker); }
