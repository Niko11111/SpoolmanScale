#include "load_cell_ui.h"

#include <Arduino.h>
#include <lvgl.h>
#include <stdio.h>

#include "app/app_state.h"
#include "app/deferred_actions.h"
#include "hardware/sd_logger.h"
#include "info_popup.h"
#include "navigation.h"
#include "option_picker.h"
#include "scale_menu.h"
#include "services/load_cell.h"
#include "services/settings_registry.h"
#include "theme.h"
// Last, as everywhere: T() is a macro and collides with ArduinoJson's
// template parameter.
#include "lang.h"

// The settings table's id for the row, which is also its NVS key.
#define LOAD_CELL_SETTING_ID "cell_cap"

// Set by the picker's own event, carried out on the next pass: going back
// deletes the picker the event belongs to.
static bool s_back_pending = false;

// The value goes through the settings table, like the browser's: NVS, the
// variable and the log line in one place (settingSet()).
static void pick(uint8_t v) {
  const SettingDesc *d = settingById(LOAD_CELL_SETTING_ID);
  if (d) settingSet(*d, v);
}

static void back() { s_back_pending = true; }

static void openPicker() {
  // The names are built here; the picker copies them.
  static char names[LOAD_CELL_OPTION_COUNT][LOAD_CELL_NAME_BYTES];
  PickerEntry e[LOAD_CELL_OPTION_COUNT];
  for (uint8_t v = 0; v < LOAD_CELL_OPTION_COUNT; v++) {
    loadCellOptionName(v, names[v], sizeof(names[v]));
    const bool recommended = loadCellKgOf(v) == LOAD_CELL_RECOMMENDED_KG;
    e[v] = { v, names[v], recommended ? T(STR_LOAD_CELL_RECOMMENDED) : nullptr };
  }
  showOptionPicker({ T(STR_LOAD_CELL), e, LOAD_CELL_OPTION_COUNT, g_load_cell,
                     T(STR_LOAD_CELL_FOOTER), pick, back });
}

// Back to Spools & scale with the new value in its row, the scroll position
// kept, and only then the picker released (option_picker.h).
static void backToScaleMenu() {
  if (scr_scale_sub) {
    scaleSubScrollRemember();
    lv_obj_del(scr_scale_sub);
    scr_scale_sub = nullptr;
  }
  buildScaleSubScreen();
  hideAllOverlays();
  lv_obj_clear_flag(scr_scale_sub, LV_OBJ_FLAG_HIDDEN);
  releaseOptionPicker();
}

// Out of range in red, the same red as a status line that failed; otherwise
// the amber the live zone gives the scale's own figure.
//
// Read back from the label rather than remembered: the live zone rebuilds it
// with its default colour, and a new label can sit at the old one's address.
// Set only when it differs, so the label is not redrawn every pass.
static void tintWeight() {
  if (!lbl_scale_weight) return;
  const bool over = loadCellCurrent() == LOAD_OVER;
  const lv_color_t want = lv_color_hex(over ? UI_COL_BAD_TEXT : UI_COL_WARN);
  if (lv_obj_get_style_text_color(lbl_scale_weight, LV_PART_MAIN).full == want.full) return;
  lv_obj_set_style_text_color(lbl_scale_weight, want, LV_PART_MAIN);
}

// Why nothing was saved, after the gate refused (services/load_cell.h). The
// weight popup is gone by then and the automatic weighing has no popup at
// all, so without this the refusal would look like a save.
static void showRefusal() {
  char kg[LOAD_CELL_NAME_BYTES];
  loadCellOptionName(g_load_cell, kg, sizeof(kg));
  showInfoPopupArg(STR_LOAD_REFUSED_TITLE, STR_LOAD_REFUSED_TEXT, kg, INFO_WARN);
}

void loadCellUiTick() {
  // Judged from the filtered reading the scale block left. Between two
  // samples the same value comes in again, which changes nothing: the state
  // only moves when the reading does.
  loadCellNoteSample(scale_weight_g);
  if (show_load_cell_pending) {
    show_load_cell_pending = false;
    openPicker();
  }
  if (s_back_pending) {
    s_back_pending = false;
    backToScaleMenu();
  }
  if (loadCellTakeRefusal()) showRefusal();
  tintWeight();
}
