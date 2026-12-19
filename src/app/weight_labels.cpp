#include "app/weight_labels.h"

#include <lvgl.h>
#include <cstdio>

#include "app/app_state.h"
#include "services/tare_chain.h"
#include "ui/factor_screen.h"
#include "ui/theme.h"
#include "ui/weight_format.h"

// Moved here unchanged from app_loop.cpp (19.12.2026), which wrote them with
// every reading of the moving average. The fast strand of a NAU7802 writes
// them with every conversion now, so they take the weight as an argument.
void weightLabelsRefresh(float shown_g) {
  char w_str[16];
  // Fix 4: show filament netto (without spool) as big scale value
  if (sm_spool_weight > 0) {
    float netto = shown_g - sm_spool_weight;
    if (netto < 0) netto = 0;
    fmtG(w_str, sizeof(w_str), netto);
  } else {
    // No empty spool known for what is on the pad: the one taken off by
    // holding Tare, on the number shown only. The reading itself stays as
    // it is, so nothing written to a backend carries it.
    fmtG(w_str, sizeof(w_str), shown_g - g_spool_offset_g);
  }
  lv_label_set_text(lbl_scale_weight, w_str);
  // Also update live weight in calibration screen if open
  if (lbl_factor_cal_weight && scr_factor && !lv_obj_has_flag(scr_factor, LV_OBJ_FLAG_HIDDEN)) {
    char cal_str[48];
    factorLiveText(cal_str, sizeof(cal_str), shown_g);
    lv_label_set_text(lbl_factor_cal_weight, cal_str);
  }

  // Fix 4: update live/bag below, SM diff next to netto
  if (sm_found && sm_tare_source != TARE_NONE) {
    float netto = shown_g - sm_spool_weight;
    if (netto < 0) netto = 0;

    // SM diff: filament netto vs Spoolman remaining
    if (lbl_raw_info && sm_remaining > 0) {
      float sm_diff = netto - sm_remaining;
      char sd_str[16];
      snprintf(sd_str, sizeof(sd_str), sm_diff >= 0 ? "+%.0f g" : "%.0f g", sm_diff);
      lv_label_set_text(lbl_raw_info, sd_str);
      lv_obj_set_style_text_color(lbl_raw_info,
        sm_diff >= 0 ? lv_color_hex(UI_COL_OK_TEXT_2) : lv_color_hex(UI_COL_BAD), 0);
    }

    // Live total (with spool)
    if (lbl_spoolman_dried) {
      char lt_str[16];
      fmtG(lt_str, sizeof(lt_str), shown_g);
      lv_label_set_text(lbl_spoolman_dried, lt_str);
      lv_obj_set_style_text_color(lbl_spoolman_dried, lv_color_hex(UI_COL_VALUE_BLUE), 0);
    }
    // The spool weight behind the netto, so the sum is on the screen.
    // Only the bag-free layout has a row for it.
    if (lbl_spool_tare) {
      char st_str[16];
      fmtG(st_str, sizeof(st_str), sm_spool_weight);
      lv_label_set_text(lbl_spool_tare, st_str);
    }

    // Fix 4: without bag = live - spool - bag; fixed colour like the netto; diff green/red
    if (lbl_keys) {
      float ohne_beutel = shown_g - sm_spool_weight - bag_weight_g;
      if (ohne_beutel < 0) ohne_beutel = 0;
      char b_str[16];
      fmtG(b_str, sizeof(b_str), ohne_beutel);
      lv_label_set_text(lbl_keys, b_str);
      lv_obj_set_style_text_color(lbl_keys, lv_color_hex(UI_COL_WARN), 0);  // same as scale netto

      // bag SM diff
      if (lbl_bag_sm_diff && sm_remaining > 0) {
        float bag_diff = ohne_beutel - sm_remaining;
        char bd_str[16];
        snprintf(bd_str, sizeof(bd_str), bag_diff >= 0 ? "+%.0f g" : "%.0f g", bag_diff);
        lv_label_set_text(lbl_bag_sm_diff, bd_str);
        lv_obj_set_style_text_color(lbl_bag_sm_diff,
          bag_diff >= 0 ? lv_color_hex(UI_COL_OK_TEXT_2) : lv_color_hex(UI_COL_BAD), 0);
      }
    }
  } else if (sm_found) {
    if (lbl_raw_info) lv_label_set_text(lbl_raw_info, "");
    if (lbl_bag_sm_diff) lv_label_set_text(lbl_bag_sm_diff, "");
    if (lbl_spoolman_dried) {
      char lt_str[16];
      fmtG(lt_str, sizeof(lt_str), shown_g);
      lv_label_set_text(lbl_spoolman_dried, lt_str);
    }
    if (lbl_keys) lv_label_set_text(lbl_keys, "");
    // No spool weight on record: the dash says why netto equals total.
    if (lbl_spool_tare) lv_label_set_text(lbl_spool_tare, "-");
  } else {
    if (lbl_raw_info) lv_label_set_text(lbl_raw_info, "");
    if (lbl_bag_sm_diff) lv_label_set_text(lbl_bag_sm_diff, "");
    if (lbl_spoolman_dried) lv_label_set_text(lbl_spoolman_dried, "");
    if (lbl_keys) lv_label_set_text(lbl_keys, "");
    if (lbl_spool_tare) lv_label_set_text(lbl_spool_tare, "");
  }
}
