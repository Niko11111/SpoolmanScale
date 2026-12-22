#include "app/label_spool_json.h"

#include <Arduino.h>

#include "app/app_state.h"
#include "services/backend_api.h"
#include "services/drying_sync.h"
#include "services/location_display_rules.h"
#include "services/spool_initial.h"
#include "services/spool_tare.h"
#include "services/text_util.h"
#include "ui/date_display.h"

// Above this a temperature is a typo or a unit mix-up, not a setting.
#define LABEL_TEMP_MAX_C 500

// "2026-03-03T10:00:00Z" as the servers send it, in the date format the
// display uses (Settings > Language), so label and screen agree; the year
// short, as a label has the room for it.
static void isoToDate(const char* iso, char* out, size_t n) {
  out[0] = '\0';
  int y = 0, m = 0, day = 0;
  if (!iso || sscanf(iso, "%4d-%2d-%2d", &y, &m, &day) != 3) return;
  char ymd[16];
  snprintf(ymd, sizeof(ymd), "%04d-%02d-%02d", y, m, day);
  isoToLabelDate(ymd, out, n);
}

// A temperature as the backend gave it, 0 for none or nonsense.
static int16_t tempOf(JsonVariantConst v) {
  const int t = v | 0;
  return t > 0 && t < LABEL_TEMP_MAX_C ? (int16_t)t : 0;
}

void labelExtrasInto(SpoolLabelData* d, const LabelExtras& e) {
  snprintf(d->first_used, sizeof(d->first_used), "%s", e.first);
  snprintf(d->added, sizeof(d->added), "%s", e.added);
  d->nozzle_min = e.nozzle_min;
  d->nozzle_max = e.nozzle_max;
  d->bed_temp = e.bed;
  snprintf(d->color_name, sizeof(d->color_name), "%s", e.color_name);
  // Known from the scan already; an answer without one takes nothing away.
  if (e.page_url[0]) snprintf(d->page_url, sizeof(d->page_url), "%s", e.page_url);
  // The backend's drying wins; without one the tag's from the scan stays.
  if (e.dry_c > 0 && e.dry_h > 0) {
    d->dry_temp_c = e.dry_c;
    d->dry_hours = e.dry_h;
  }
}

void labelExtrasFromJson(JsonObjectConst spool, LabelExtras* out) {
  LabelExtras e{};
  // The first use where the backend records one (Spoolman), and the day the
  // spool was added.
  isoToDate(spool["first_used"] | "", e.first, sizeof(e.first));
  isoToDate(spool["registered"] | "", e.added, sizeof(e.added));
  // A server on the Spoolman way may name the spool's page itself. Spooly does:
  // its link keeps working when its numbers are counted anew, which a link built
  // from the id would not.
  snprintf(e.page_url, sizeof(e.page_url), "%s", backendSpoolLink(spool));
  // Spoolman's filament settings; BamBuddy's range arrives under the same
  // name for its upper end and a name of the scale's own for the lower.
  JsonObjectConst f = spool["filament"];
  e.nozzle_max = tempOf(f["settings_extruder_temp"]);
  e.nozzle_min = tempOf(f["x_extruder_temp_min"]);
  e.bed = tempOf(f["settings_bed_temp"]);
  // The colour's name, a field of the scale's own that the BamBuddy and
  // FilaMan mappings fill; Spoolman keeps none.
  colorNameClean(f["x_color_name"] | "", e.color_name, sizeof(e.color_name));
  int dry_c = 0, dry_h = 0;
  if (dryingParse(dryingTextOf(spool), &dry_c, &dry_h)) {
    e.dry_c = (int16_t)dry_c;
    e.dry_h = (int16_t)dry_h;
  }
  *out = e;
}

// A text as the backend sent it, without the blanks around it, cut on a
// character boundary.
static void textInto(JsonVariantConst v, char* out, size_t n) {
  String s = v | "";
  s.trim();
  utf8Cut(s.c_str(), n - 1, out, n);
}

bool labelSpoolFromJson(JsonObjectConst spool, SpoolLabelData* out) {
  const int id = spool["id"] | 0;
  if (!out || id <= 0) return false;
  SpoolLabelData d{};
  JsonObjectConst filament = spool["filament"];
  d.id = id;
  d.filament_id = filament["id"] | 0;
  textInto(filament["name"], d.name, sizeof(d.name));
  textInto(filament["vendor"]["name"], d.vendor, sizeof(d.vendor));
  textInto(filament["material"], d.material, sizeof(d.material));
  textInto(filament["color_hex"], d.color, sizeof(d.color));
  textInto(filament["article_number"], d.article, sizeof(d.article));
  uint8_t tare_source = TARE_NONE;
  const float tare_g = spoolTare(spool, &tare_source);
  if (tare_source != TARE_NONE && tare_g > 0) d.spool_weight_g = tare_g;
  d.net_weight_g = spoolInitial(spool);
  char location[LOCATION_NAME_MAX];
  locationForDisplay(spool["location"] | "", location, sizeof(location));
  utf8Cut(location, sizeof(d.location) - 1, d.location, sizeof(d.location));
  LabelExtras e{};
  labelExtrasFromJson(spool, &e);
  labelExtrasInto(&d, e);
  *out = d;
  return true;
}
