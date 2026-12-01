#include "filaman_dried.h"

#include <Arduino.h>
#include <esp_heap_caps.h>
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

namespace {

// ArduinoJson has to be told to use PSRAM, and the allocator must be defined
// in every translation unit that needs it. A spool's custom_fields can carry a
// whole Spoolman import, and the cleanup writes them back whole.
struct SpiRamAllocator : ArduinoJson::Allocator {
  void* allocate(size_t size) override {
    void* ptr = heap_caps_malloc(size, MALLOC_CAP_SPIRAM);
    if (!ptr) ptr = malloc(size);
    return ptr;
  }
  void deallocate(void* pointer) override { heap_caps_free(pointer); }
  void* reallocate(void* ptr, size_t new_size) override {
    void* p = heap_caps_realloc(ptr, new_size, MALLOC_CAP_SPIRAM);
    if (!p) p = realloc(ptr, new_size);
    return p;
  }
};

}  // namespace

static bool s_has_field   = false;
static bool s_field_known = false;

// One of the two places the scale kept the date, normalised, and empty when
// the value there is no date.
static void customAt(JsonVariantConst v, char* out, size_t n) {
  lastDriedUtc(v | (const char*)nullptr, out, n);
  if (!lastDriedValid(out)) out[0] = '\0';
}

// The date the scale kept in custom_fields, the later where there are two: a
// spool the importer brought over from Spoolman keeps its whole extra block
// nested under spoolman_extra, so the date may also sit one level deeper.
static void customDate(JsonObjectConst cf, char* out, size_t n) {
  char nested[LAST_DRIED_ISO_MAX];
  customAt(cf[FM_DRIED_CUSTOM], out, n);
  customAt(cf["spoolman_extra"][FM_DRIED_CUSTOM], nested, sizeof(nested));
  if (lastDriedLater(nested, out)) snprintf(out, n, "%s", nested);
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
  // Any date left in custom_fields on a server with its own field is moved
  // (when later) and then removed, on the next scan of the spool.
  if (custom[0] && s_has_field) extra["last_dried_move"] = true;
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

// custom_fields without the date the scale kept there, both places, written
// back whole: a PATCH replaces the object rather than merging. Only a value
// that is a date goes; anything else someone typed there stays.
static int removeCustomDate(const char* base_url, const char* api_key, int spool_id,
                            JsonObjectConst cf, uint32_t timeout_ms) {
  SpiRamAllocator alloc;
  JsonDocument body(&alloc);
  body["custom_fields"] = cf;
  JsonObject out = body["custom_fields"];
  char probe[LAST_DRIED_ISO_MAX];
  customAt(cf[FM_DRIED_CUSTOM], probe, sizeof(probe));
  if (probe[0]) out.remove(FM_DRIED_CUSTOM);
  customAt(cf["spoolman_extra"][FM_DRIED_CUSTOM], probe, sizeof(probe));
  if (probe[0]) out["spoolman_extra"].as<JsonObject>().remove(FM_DRIED_CUSTOM);
  // A copy that ran out of memory would send a truncated object, and the
  // user's other fields would be gone with HTTP 200.
  if (body.overflowed()) {
    logSD("FilaMan: custom_fields copy overflowed, drying date cleanup aborted");
    return -2;
  }
  String payload;
  serializeJson(body, payload);
  return filamanPatchSpoolJson(base_url, api_key, spool_id, payload, timeout_ms);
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
  filter[FM_DRIED_FIELD]  = true;
  filter["custom_fields"] = true;
  SpiRamAllocator alloc;
  JsonDocument doc(&alloc);
  const int code = filamanGetJson(base_url, api_key, path, doc, filter, timeout_ms);
  if (code != 200) return code;
  JsonObjectConst sp = doc.as<JsonObjectConst>();
  if (!jsonHasKey(sp, FM_DRIED_FIELD)) return 0;   // before 2.4: nowhere to move it

  char own[LAST_DRIED_ISO_MAX];
  char custom[LAST_DRIED_ISO_MAX];
  lastDriedUtc(sp[FM_DRIED_FIELD] | (const char*)nullptr, own, sizeof(own));
  customDate(sp["custom_fields"], custom, sizeof(custom));
  if (!custom[0]) return 0;

  if (lastDriedLater(custom, own)) {
    const int moved = postDried(base_url, api_key, spool_id,
                                DryEntry{custom, FM_DRIED_NOTE_MOVED}, timeout_ms);
    logSDf("FilaMan: drying date of spool %d moved from custom_fields (%s, was %s), HTTP %d",
           spool_id, custom, own[0] ? own : "none", moved);
    if (moved != 200) return moved;   // the date stays where it is until the move worked
  }
  // From here FilaMan's own date is at least as late: the custom one goes, so
  // a date reset in FilaMan later on cannot bring it back.
  const int removed = removeCustomDate(base_url, api_key, spool_id, sp["custom_fields"], timeout_ms);
  logSDf("FilaMan: drying date removed from custom_fields of spool %d, HTTP %d", spool_id, removed);
  return removed;
}
