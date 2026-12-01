#include "filaman_dried.h"

#include <Arduino.h>
#include <stdio.h>

#include "hardware/sd_logger.h"
#include "services/filaman_api.h"
#include "services/json_util.h"
#include "services/last_dried_rules.h"

#define FM_DRIED_FIELD      "last_dried_at"
#define FM_DRIED_CUSTOM     "last_dried"
// Shown with the drying in the spool's history on FilaMan, so it is clear
// where an entry came from. English, like FilaMan's own event names.
#define FM_DRIED_NOTE       "SpoolmanScale"
#define FM_DRIED_NOTE_MOVED "SpoolmanScale (moved from custom field last_dried)"
#define FM_DRIED_PATH_MAX   48

static bool s_has_field   = false;
static bool s_field_known = false;

// The date the scale kept in custom_fields. A spool the importer brought over
// from Spoolman keeps its whole extra block nested under spoolman_extra, so
// the date may sit one level deeper. Top level first: a drying recorded here
// lands there and is then the newer of the two.
static void customDate(JsonObjectConst cf, char* out, size_t n) {
  const char* raw = cf[FM_DRIED_CUSTOM] | (const char*)nullptr;
  if (!raw) raw = cf["spoolman_extra"][FM_DRIED_CUSTOM] | (const char*)nullptr;
  lastDriedUtc(raw, out, n);
}

void filamanDriedMap(JsonObjectConst src, JsonObject extra) {
  s_has_field   = jsonHasKey(src, FM_DRIED_FIELD);
  s_field_known = true;

  char own[LAST_DRIED_ISO_MAX];
  char custom[LAST_DRIED_ISO_MAX];
  lastDriedUtc(src[FM_DRIED_FIELD] | (const char*)nullptr, own, sizeof(own));
  customDate(src["custom_fields"], custom, sizeof(custom));

  const bool custom_later = lastDriedLater(custom, own);
  // A char array, so ArduinoJson keeps a copy rather than the pointer.
  if (custom_later)  extra["last_dried"] = custom;
  else if (own[0])   extra["last_dried"] = own;
  if (custom_later && s_has_field) extra["last_dried_move"] = true;
}

bool filamanHasDriedField() { return s_has_field; }

void filamanForgetDriedField() {
  s_has_field   = false;
  s_field_known = false;
}

bool filamanProbeDriedField(const char* base_url, const char* api_key, int spool_id,
                            uint32_t timeout_ms) {
  if (s_field_known) return s_has_field;
  if (spool_id <= 0) return false;

  char path[FM_DRIED_PATH_MAX];
  snprintf(path, sizeof(path), "/api/v1/spools/%d", spool_id);
  JsonDocument filter;
  filter[FM_DRIED_FIELD] = true;
  JsonDocument doc;
  if (filamanGetJson(base_url, api_key, path, doc, filter, timeout_ms) != 200) return false;
  s_has_field   = jsonHasKey(doc.as<JsonObjectConst>(), FM_DRIED_FIELD);
  s_field_known = true;
  logSDf("FilaMan: own drying date field %s (asked before a write)",
         s_has_field ? "present" : "absent");
  return s_has_field;
}

// One drying as FilaMan records it: when, and the note in its history.
struct DryEntry {
  const char* iso;
  const char* note;
};

static int postDried(const char* base_url, const char* api_key, int spool_id,
                     const DryEntry& entry, uint32_t timeout_ms) {
  if (spool_id <= 0 || !entry.iso || !entry.iso[0]) return -1;
  char path[FM_DRIED_PATH_MAX];
  snprintf(path, sizeof(path), "/api/v1/spools/%d/dry", spool_id);
  JsonDocument body;
  body["dried_at"] = entry.iso;
  body["note"]     = entry.note;
  String out;
  serializeJson(body, out);
  JsonDocument answer;
  return filamanPostJson(base_url, api_key, path, out, answer, timeout_ms);
}

int filamanRecordDried(const char* base_url, const char* api_key, int spool_id,
                       const char* iso, uint32_t timeout_ms) {
  const int code = postDried(base_url, api_key, spool_id, DryEntry{iso, FM_DRIED_NOTE}, timeout_ms);
  logSDf("FilaMan: drying of spool %d recorded at %s, HTTP %d", spool_id, iso ? iso : "-", code);
  return code;
}

int filamanMigrateDried(const char* base_url, const char* api_key, int spool_id,
                        uint32_t timeout_ms) {
  if (spool_id <= 0) return -1;

  // Read first: the dates may have changed since the scan. Every call of
  // /dry leaves an entry in the spool's history, even with an earlier date,
  // so the move goes out only when the custom date really is the later one.
  char path[FM_DRIED_PATH_MAX];
  snprintf(path, sizeof(path), "/api/v1/spools/%d", spool_id);
  JsonDocument filter;
  filter[FM_DRIED_FIELD] = true;
  filter["custom_fields"][FM_DRIED_CUSTOM] = true;
  filter["custom_fields"]["spoolman_extra"][FM_DRIED_CUSTOM] = true;
  JsonDocument doc;
  const int code = filamanGetJson(base_url, api_key, path, doc, filter, timeout_ms);
  if (code != 200) return code;
  JsonObjectConst sp = doc.as<JsonObjectConst>();
  if (!jsonHasKey(sp, FM_DRIED_FIELD)) return 0;   // before 2.4: nowhere to move it

  char own[LAST_DRIED_ISO_MAX];
  char custom[LAST_DRIED_ISO_MAX];
  lastDriedUtc(sp[FM_DRIED_FIELD] | (const char*)nullptr, own, sizeof(own));
  customDate(sp["custom_fields"], custom, sizeof(custom));
  if (!lastDriedLater(custom, own)) return 0;

  const int moved = postDried(base_url, api_key, spool_id, DryEntry{custom, FM_DRIED_NOTE_MOVED},
                              timeout_ms);
  logSDf("FilaMan: drying date of spool %d moved from custom_fields (%s, was %s), HTTP %d",
         spool_id, custom, own[0] ? own : "none", moved);
  return moved;
}
