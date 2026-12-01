#include "climate_days.h"

#include <Arduino.h>
#include <esp_attr.h>
#include <esp_partition.h>
#include <esp_rom_crc.h>
#include <time.h>

#include "hardware/sd_logger.h"
#include "services/climate_checkpoint.h"
#include "services/climate_ring.h"
#include "services/data_layout.h"
#include "services/time_service.h"

// Both regions have their fixed place in services/data_layout.h.
static_assert(CLIMATE_RING_BYTES == DATA_CLIMATE_DAYS_BYTES, "the ring fills its region");
static_assert(CLIMATE_RING_SECTOR_BYTES == DATA_CLIMATE_TODAY_BYTES, "the checkpoint is one sector");
static_assert(CLIMATE_RING_CAPACITY == CLIMATE_DAYS_CAPACITY, "the header names the ring's size");

// The day being collected, in RTC memory like the 24 hour history, with a
// closed day still waiting for the ring and whether a checkpoint is owed:
// both survive a restart, so a restart in between loses nothing.
#define DAYS_RTC_MAGIC     0x434C4402UL   // "CLD", layout 2
struct DaysRtc {
  uint32_t magic;
  ClimateDayAcc acc;
  ClimateDayRec pending;
  uint8_t pending_tries;   // > 0 while `pending` waits for the ring
  uint8_t cp_owed;         // a checkpoint is due and not written yet
  uint32_t crc;
};
RTC_NOINIT_ATTR static DaysRtc s_rtc;

static ClimateRing s_ring;
static bool s_ring_ready = false;
static bool s_scan_logged = false;
static bool s_ready_logged = false;
static uint32_t s_generation = 0;

static uint32_t rtcCrc() {
  return esp_rom_crc32_le(0, (const uint8_t *)&s_rtc, offsetof(DaysRtc, crc));
}

static void seal() {
  s_rtc.magic = DAYS_RTC_MAGIC;
  s_rtc.crc = rtcCrc();
}

static bool rtcValid() {
  return s_rtc.magic == DAYS_RTC_MAGIC && s_rtc.crc == rtcCrc();
}

// One region of the data partition; the ring and the checkpoint address
// their bytes from its start.
struct Region {
  const esp_partition_t *part;
  uint32_t base;
};
static Region s_days_region = { nullptr, DATA_CLIMATE_DAYS_OFFSET };
static Region s_today_region = { nullptr, DATA_CLIMATE_TODAY_OFFSET };

static bool flashRead(void *ctx, uint32_t off, uint8_t *buf, uint32_t len) {
  const Region *r = (const Region *)ctx;
  return esp_partition_read(r->part, r->base + off, buf, len) == ESP_OK;
}

static bool flashWrite(void *ctx, uint32_t off, const uint8_t *buf, uint32_t len) {
  const Region *r = (const Region *)ctx;
  return esp_partition_write(r->part, r->base + off, buf, len) == ESP_OK;
}

static bool flashErase(void *ctx, uint32_t off, uint32_t len) {
  const Region *r = (const Region *)ctx;
  return esp_partition_erase_range(r->part, r->base + off, len) == ESP_OK;
}

// The data partition, when it holds every fixed region.
static const esp_partition_t *dataPartition() {
  const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                      ESP_PARTITION_SUBTYPE_DATA_SPIFFS, NULL);
  return p && p->size >= DATA_FIXED_END ? p : nullptr;
}

// The ring over the data partition, scanned once. False without the
// partition or while the flash cannot be read; the next call tries again.
static bool ring() {
  if (!s_ring_ready) {
    s_days_region.part = dataPartition();
    if (!s_days_region.part) return false;
    climateRingInit(&s_ring, ClimateRingFlash{ &s_days_region, flashRead, flashWrite, flashErase });
    s_ring_ready = true;
  }
  if (!climateRingScan(&s_ring)) {
    if (!s_scan_logged) logSD("Climate: reading the kept days failed, trying again later");
    s_scan_logged = true;
    return false;
  }
  if (!s_ready_logged) {
    if (s_ring.head == CLIMATE_RING_NO_SECTOR) logSD("Climate: no days kept yet");
    else logSDf("Climate: days kept, sector %u seq %u, next slot %u", (unsigned)s_ring.head,
                (unsigned)s_ring.seq[s_ring.head], (unsigned)s_ring.next);
    s_ready_logged = true;
  }
  return true;
}

// A closed day that could not be stored yet is tried again with the next
// readings, a minute apart. A failed write uses up a slot, so the tries are
// counted: a flash that keeps failing must not eat the ring.
#define DAYS_STORE_TRIES 5
// Readings left out while the checkpoint cannot be read after a power cut,
// before the day starts afresh without it.
#define DAYS_RESTORE_TRIES 5
static uint16_t s_session_minutes = 0;
static uint8_t s_restore_tries = 0;

static bool append(const ClimateDayRec &r) {
  if (!ring() || !climateRingAppend(&s_ring, r)) {
    logSDf("Climate: storing day %u failed", (unsigned)r.day);
    return false;
  }
  logSDf("Climate: day %u stored, %u min, %.1f %%RH mean", (unsigned)r.day, (unsigned)r.minutes,
         r.rh_mean / CLIMATE_DAY_CENTI);
  s_generation++;
  return true;
}

static void storePending() {
  if (!s_rtc.pending_tries) return;
  if (append(s_rtc.pending)) {
    s_rtc.pending_tries = 0;
    return;
  }
  if (--s_rtc.pending_tries == 0) {
    logSDf("Climate: day %u given up after %u tries", (unsigned)s_rtc.pending.day, (unsigned)DAYS_STORE_TRIES);
  }
}

// The running day, saved against a power cut (climate_checkpoint.h).
static ClimateCheckpoint s_cp;
static bool s_cp_ready = false;

static bool checkpoint() {
  if (!s_cp_ready) {
    s_today_region.part = dataPartition();
    if (!s_today_region.part) return false;
    climateCheckpointInit(&s_cp, ClimateRingFlash{ &s_today_region, flashRead, flashWrite, flashErase });
    s_cp_ready = true;
  }
  return climateCheckpointScan(&s_cp);
}

// One try per due checkpoint: a flash that keeps failing is not hammered.
static void saveCheckpoint() {
  s_rtc.cp_owed = 0;
  if (!checkpoint() || !climateCheckpointSave(&s_cp, s_rtc.acc)) {
    logSDf("Climate: saving the running day failed (%u min)", (unsigned)s_rtc.acc.minutes);
    return;
  }
  if (sd_verbose) logSDf("[verbose] Climate: running day %u saved, %u min, slot %u", (unsigned)s_rtc.acc.day,
                         (unsigned)s_rtc.acc.minutes, (unsigned)(s_cp.next - 1));
}

// RTC memory lost, so the power was cut: the newest checkpoint takes the
// place of the running day. One of an earlier day is closed and stored by the
// day change in climateDaysAdd, as if the scale had been on at midnight.
// False while the checkpoint cannot be read: this reading is left out and the
// next one tries again, rather than losing the day the checkpoint holds.
static bool restoreRunningDay(uint16_t today) {
  if (!checkpoint() && ++s_restore_tries < DAYS_RESTORE_TRIES) return false;
  memset(&s_rtc, 0, sizeof(s_rtc));
  climateDayStart(&s_rtc.acc, today);
  if (!s_cp.scanned) {
    logSD("Climate: reading the saved running day failed, starting the day afresh");
    return true;
  }
  const ClimateRestore what = climateCheckpointRestore(s_cp, today);
  if (what == CLIMATE_RESTORE_NONE) return true;
  s_rtc.acc = s_cp.last;
  logSDf("Climate: day %u taken over from its checkpoint, %u min, %s", (unsigned)s_cp.last.day,
         (unsigned)s_cp.last.minutes, what == CLIMATE_RESTORE_RESUME ? "going on" : "to be stored");
  return true;
}

// The day is over: it waits for the ring, the new one starts. A day still
// waiting from before (two day changes within minutes, a clock that jumped)
// gets one more try first.
static void closeDay(uint16_t today) {
  // Only a day that is over is stored; a clock that went back starts over.
  if (s_rtc.acc.minutes > 0 && s_rtc.acc.day < today) {
    storePending();
    if (s_rtc.pending_tries) logSDf("Climate: day %u dropped for a newer one", (unsigned)s_rtc.pending.day);
    s_rtc.pending = climateDayClose(s_rtc.acc);
    s_rtc.pending_tries = DAYS_STORE_TRIES;
  }
  climateDayStart(&s_rtc.acc, today);
}

bool climateDayIndexToday(uint16_t *day) {
  if (!timeClockSet()) return false;
  const time_t now = time(nullptr);
  struct tm lt;
  localtime_r(&now, &lt);
  *day = climateDayIndex(lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday);
  return true;
}

void climateDaysAdd(float temp_c, float rh_pct) {
  uint16_t day = 0;
  if (!climateDayIndexToday(&day)) return;
  if (!rtcValid() && !restoreRunningDay(day)) return;
  if (s_rtc.acc.day != day) closeDay(day);
  climateDayAdd(&s_rtc.acc, temp_c, rh_pct);
  s_session_minutes++;
  if (climateCheckpointDue(s_rtc.acc.minutes, s_session_minutes)) s_rtc.cp_owed = 1;
  storePending();
  // The new day's checkpoint waits for the closed day: until that one is in
  // the ring, the checkpoint naming it is its only copy against a power cut.
  if (s_rtc.cp_owed && !s_rtc.pending_tries) saveCheckpoint();
  seal();
}

uint16_t climateDaysRead(ClimateDayRec *out, bool *complete) {
  *complete = false;
  if (!out || !ring()) return 0;
  return climateRingRead(&s_ring, out, complete);
}

bool climateDayToday(ClimateDayRec *out) {
  uint16_t today = 0;
  if (!rtcValid() || s_rtc.acc.minutes == 0) return false;
  // After a standby over midnight the collected day is an old one until the
  // next reading closes it.
  if (!climateDayIndexToday(&today) || s_rtc.acc.day != today) return false;
  *out = climateDayClose(s_rtc.acc);
  return true;
}

uint32_t climateDaysGeneration() {
  return s_generation;
}
