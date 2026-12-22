// ArduinoJson ahead of lang.h, whose T() macro it would otherwise meet.
#include <ArduinoJson.h>
#include <esp_heap_caps.h>

#include "app/label_pick.h"

#include <Arduino.h>

#include "app/backend_switch.h"
#include "app/label_link.h"
#include "app/label_spool_json.h"
#include "hardware/sd_logger.h"
#include "services/backend.h"
#include "services/backend_api.h"
#include "services/last_dried.h"
#include "services/time_service.h"
#include "ui/date_display.h"
#include "web/web_jobs.h"

#define LABEL_PICK_TIMEOUT_MS 6000
// One per browser that has a pick open; the oldest makes room for a new one.
#define LABEL_PICK_SLOTS      3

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

// The job's own data: the first block is set before it starts, the second
// read only once the job says it is done.
struct PickJob {
  int id;
  uint32_t gen;                       // backendGeneration() at the start
  BackendTarget at;
  bool want_link;                     // the QR code's address is due as well

  bool ok;
  SpoolLabelData spool;
  char dried_utc[LAST_DRIED_ISO_MAX]; // the loop turns it into the local day
  LabelLinkAnswer link;
};
static PickJob s_job;

// A pick: asked for with labelPickAsk(fresh) and held until a newer one needs
// the room or the server changes.
struct PickSlot {
  int id;                             // 0: free
  uint32_t age;                       // s_age when picked
  LabelPickState state;
  SpoolLabelData spool;               // with LPK_READY
};
static PickSlot s_slots[LABEL_PICK_SLOTS];
static uint32_t s_age = 0;

static PickSlot* slotOf(int spool_id) {
  if (spool_id <= 0) return nullptr;
  for (PickSlot& s : s_slots) if (s.id == spool_id) return &s;
  return nullptr;
}

// The spool's own slot, else the oldest one, emptied for it.
static PickSlot* slotTake(int spool_id) {
  PickSlot* slot = slotOf(spool_id);
  if (!slot) {
    slot = &s_slots[0];
    for (PickSlot& s : s_slots) if (s.age < slot->age) slot = &s;
  }
  *slot = PickSlot{};
  slot->id = spool_id;
  slot->age = ++s_age;
  slot->state = LPK_LOADING;
  return slot;
}

int labelPickRun() {
  if (s_job.want_link) labelLinkFetchAt(s_job.at, s_job.gen, &s_job.link);
  SpiRamAllocator alloc;
  JsonDocument doc(&alloc);
  const int code = backendGetSpoolJson(s_job.at.base, s_job.id, doc, LABEL_PICK_TIMEOUT_MS);
  if (code != 200) return code;
  JsonObjectConst spool = doc.as<JsonObjectConst>();
  s_job.ok = labelSpoolFromJson(spool, &s_job.spool) && s_job.spool.id == s_job.id;
  lastDriedNewest(spool["extra"], s_job.dried_utc, sizeof(s_job.dried_utc));
  return code;
}

static void start(int spool_id) {
  if (webJobLeftover()) webJobTake();
  // In use, by another pick or another job: asked for again with the page's
  // next look.
  if (webJobState() != WJS_IDLE) return;
  s_job = PickJob{};
  s_job.id = spool_id;
  s_job.gen = backendGeneration();
  backendTargetSnapshot(&s_job.at);
  s_job.want_link = labelLinkDue();
  webJobStart(WJ_LABEL_SPOOL, nullptr, false);
}

// Hands a finished job's answer to the pick it was for, if that still stands.
static void collect() {
  if (webJobState() != WJS_DONE || webJobKind() != WJ_LABEL_SPOOL) return;
  const int code = webJobResult().code;
  webJobTake();
  if (s_job.gen != backendGeneration()) return;
  if (s_job.want_link) labelLinkTake(s_job.link);
  PickSlot* slot = slotOf(s_job.id);
  if (!slot || slot->state != LPK_LOADING) return;
  if (!s_job.ok) {
    logSDf("Label: spool #%d picked in the browser could not be loaded (HTTP %d)", s_job.id, code);
    slot->state = code == 404 || code == 200 ? LPK_MISSING : LPK_FAILED;
    return;
  }
  slot->spool = s_job.spool;
  if (s_job.dried_utc[0]) {
    char day[LAST_DRIED_ISO_MAX];
    isoDayLocal(s_job.dried_utc, day, sizeof(day));
    isoToLabelDate(day, slot->spool.dried, sizeof(slot->spool.dried));
  }
  slot->state = LPK_READY;
  logSDf("Label: spool #%d picked in the browser", s_job.id);
}

LabelPickState labelPickAsk(int spool_id, bool fresh) {
  // First: an answer from before a fresh pick must not pass for its own.
  collect();
  PickSlot* slot = fresh ? slotTake(spool_id) : slotOf(spool_id);
  if (!slot) return LPK_GONE;
  if (slot->state == LPK_LOADING) start(spool_id);
  return slot->state;
}

bool labelPickInHand(int spool_id, SpoolLabelData* out) {
  const PickSlot* slot = slotOf(spool_id);
  if (!out || !slot || slot->state != LPK_READY) return false;
  *out = slot->spool;
  return true;
}

void labelPickForget() {
  for (PickSlot& s : s_slots) s = PickSlot{};
}
