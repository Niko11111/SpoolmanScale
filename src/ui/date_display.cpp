#include "date_display.h"
#include "app/app_state.h"

#include <Arduino.h>
#include <cstring>
#include <time.h>

#include "hardware/sd_logger.h"
#include "lang.h"
#include "services/drying_climate.h"
#include "services/drying_climate_rules.h"
#include "services/drying_config.h"
#include "theme.h"

static int dryingAlertLevel(const char* last_dried_local, const char* material);

// ============================================================
//  DATE HELPER
// ============================================================

// ISO date "YYYY-MM-DD" -> local format based on g_date_fmt:
//   DATE_FMT_DMY = DD.MM.YYYY  (German style)
//   DATE_FMT_ISO = YYYY-MM-DD  (ISO)
//   DATE_FMT_US  = MM/DD/YYYY
void isoToLocal(const char* iso, char* out, size_t len) {
  if (strlen(iso) >= 10 && iso[4] == '-' && iso[7] == '-') {
    if (g_date_fmt == DATE_FMT_ISO) {
      // ISO belassen
      snprintf(out, len, "%.10s", iso);
    } else if (g_date_fmt == DATE_FMT_US) {
      snprintf(out, len, "%.2s/%.2s/%.4s", iso+5, iso+8, iso);
    } else {
      // DD.MM.YYYY
      snprintf(out, len, "%.2s.%.2s.%.4s", iso+8, iso+5, iso);
    }
  } else {
    strncpy(out, iso, len-1);
    out[len-1] = '\0';
  }
}
void isoToLabelDate(const char* iso, char* out, size_t len) {
  if (g_date_fmt == DATE_FMT_ISO || strlen(iso) < 10 || iso[4] != '-' || iso[7] != '-') {
    isoToLocal(iso, out, len);
    return;
  }
  if (g_date_fmt == DATE_FMT_US) snprintf(out, len, "%.2s/%.2s/%.2s", iso + 5, iso + 8, iso + 2);
  else                           snprintf(out, len, "%.2s.%.2s.%.2s", iso + 8, iso + 5, iso + 2);
}

// Legacy alias so all existing calls continue to work
void isoToDe(const char* iso, char* out, size_t len) { isoToLocal(iso, out, len); }

// Days since a date in the format isoToLocal() wrote it, until today
int daysSince(const char* local_date) {
  if (!local_date || strlen(local_date) < 10) return -1;
  int day, month, year;
  if (g_date_fmt == DATE_FMT_ISO) {
    // YYYY-MM-DD
    if (sscanf(local_date, "%d-%d-%d", &year, &month, &day) != 3) return -1;
  } else if (g_date_fmt == DATE_FMT_US) {
    if (sscanf(local_date, "%d/%d/%d", &month, &day, &year) != 3) return -1;
  } else {
    // DD.MM.YYYY
    if (sscanf(local_date, "%d.%d.%d", &day, &month, &year) != 3) return -1;
  }
  // Timeout 0, see nowIsoUtc(): the default polls five seconds while the
  // clock is unset, and a detail card with two dates asks four times.
  struct tm ti;
  if (!getLocalTime(&ti, 0)) return -1;
  // Datum als Unix-Timestamp
  struct tm then = {};
  then.tm_mday = day;
  then.tm_mon  = month - 1;
  then.tm_year = year - 1900;
  then.tm_hour = 12; then.tm_min = 0; then.tm_sec = 0;
  // tm_isdst must be -1, "work it out yourself". A zeroed struct means 0,
  // which claims standard time, and during summer time mktime then places
  // noon one hour off. The other timestamp comes from getLocalTime() and has
  // the flag set correctly, so the two disagree by 3600 seconds. A gap of one
  // full day becomes 23 hours, and the integer division below floors that to
  // zero: yesterday is reported as today, all summer long.
  then.tm_isdst = -1;
  // Heute Mittag
  struct tm today = ti;
  today.tm_hour = 12; today.tm_min = 0; today.tm_sec = 0;
  today.tm_isdst = -1;
  time_t t_then = mktime(&then);
  time_t t_today = mktime(&today);
  if (t_then < 0 || t_today < 0) return -1;
  int days = (int)((t_today - t_then) / 86400);
  return days >= 0 ? days : -1;
}

// Drying date as display string: "DD.MM.YYYY  (N days ago)" or just date
void driedDisplayStr(const char* de_date, char* out, size_t len) {
  if (!de_date || strcmp(de_date, "-") == 0 || strlen(de_date) < 8) {
    strncpy(out, "-", len-1);
    return;
  }
  int days = daysSince(de_date);
  if (days < 0) {
    strncpy(out, de_date, len-1);
  } else if (days == 0) {
    snprintf(out, len, "%s  (%s)", de_date, T(STR_TODAY));
  } else if (days == 1) {
    snprintf(out, len, "%s  (%s)", de_date, T(STR_YESTERDAY));
  } else {
    char rel[32]; snprintf(rel, sizeof(rel), T(STR_DAYS_AGO), days);
    snprintf(out, len, "%s  (%s)", de_date, rel);
  }
}

// Same logic for last used
// ── Ampel: last_dried Label mit Farbe + Symbol setzen ────────
// Ruft driedDisplayStr + dryingAlertLevel auf und setzt Farbe/Symbol.
// lbl_sym darf nullptr sein (kein Symbol-Label).
void applyDriedLabel(lv_obj_t* lbl_val, lv_obj_t* lbl_sym, const char* de_date) {
  if (!lbl_val) return;
  // Text
  char disp[56];
  driedDisplayStr(de_date, disp, sizeof(disp));
  lv_label_set_text(lbl_val, disp);
  // Ampel-Level
  uint32_t col = driedAlertColor(de_date, sm_material_global);
  lv_obj_set_style_text_color(lbl_val, lv_color_hex(col), 0);
  int level = dryingAlertLevel(de_date, sm_material_global);
  // Symbol (nur bei Warnung/Alarm)
  if (lbl_sym) {
    if (level == 1 || level == 2) {
      lv_label_set_text(lbl_sym, LV_SYMBOL_WARNING);
      lv_obj_set_style_text_color(lbl_sym, lv_color_hex(col), 0);
      lv_obj_clear_flag(lbl_sym, LV_OBJ_FLAG_HIDDEN);
    } else {
      lv_obj_add_flag(lbl_sym, LV_OBJ_FLAG_HIDDEN);
    }
  }
}

// The traffic light on its own, for a card that has room for a date but not
// for "(3 days ago)" beside it. The material is passed in rather than read
// from sm_material_global: an AMS bay holds a different spool than the pad
// does, and judging its drying date against the pad's material is how a PETG
// bay gets PLA's thresholds.
int driedAlertLevel(const char* de_date, const char* material) {
  return dryingAlertLevel(de_date, material);
}

uint32_t driedAlertColor(const char* de_date, const char* material) {
  switch (dryingAlertLevel(de_date, material)) {
    case 2:  return UI_COL_BAD;   // rot
    case 1:  return UI_COL_WARN;   // gelb
    case 0:  return UI_COL_GOOD;   // gruen
    default: return UI_COL_STATUS_BLUE;   // kein Modus / kein Datum -> neutral blau
  }
}

// ============================================================
//  HELPER: Ampel-Level fuer last_dried (0=gruen,1=gelb,2=rot,-1=kein Datum)
// ============================================================
static int dryingAlertLevel(const char* last_dried_local, const char* material) {
  if (g_dry_mode == DRY_MODE_OFF) return -1;
  if (!material) material = "";
  if (!last_dried_local || strlen(last_dried_local) < 8 || strcmp(last_dried_local, "-") == 0)
    return -1;
  int days = daysSince(last_dried_local);
  if (sd_verbose) logSDf("[verbose] dryingAlertLevel: date=%s days=%d mode=%d mat=%s", last_dried_local, days, g_dry_mode, material);
  if (days < 0) return -1;
  int yellow_thresh = g_dry_man_yellow;
  int red_thresh    = g_dry_man_red;
  bool sealed = false;
  if (g_dry_mode == DRY_MODE_MATERIAL) {
    int mat_idx = -1;
    for (int i = 0; i < DRY_MAT_COUNT; i++) {
      if (strncasecmp(material, DRY_MAT_NAMES[i], strlen(DRY_MAT_NAMES[i])) == 0) {
        mat_idx = i; break;
      }
    }
    if (mat_idx >= 0) {
      sealed = g_dry_mat_sealed[mat_idx];
      float mult = sealed ? g_dry_mult_sealed : 1.0f;
      yellow_thresh = (int)(g_dry_mat_yellow[mat_idx] * mult);
      red_thresh    = (int)(g_dry_mat_red[mat_idx]    * mult);
    } else {
      // Unbekanntes Material im Material-Mode -> kein Signal
      if (sd_verbose) logSDf("[verbose] dryingAlertLevel: material '%s' not in list -> no alert", material);
      return -1;
    }
  }
  // Humid days count more, dry ones less, for spools in the room air.
  if (dryClimateApplies(g_dry_climate, g_dry_mode, sealed)) days = dryingClimateDays(days);
  if (days >= red_thresh)    return 2;
  if (days >= yellow_thresh) return 1;
  return 0;
}
