#include "climate_days.h"

#include <Arduino.h>
#include <esp_attr.h>
#include <esp_partition.h>
#include <esp_rom_crc.h>
#include <time.h>

#include "bambu/bambu_catalog.h"
#include "hardware/flash_log.h"
#include "hardware/sd_logger.h"
#include "services/filament_db_store.h"
#include "services/tag_family.h"
#include "services/time_service.h"

// Behind the log ring, the Bambu catalog, the tag family memory and the
// filament index. The label logos (PR #81) go to the end of the partition,
// so the space behind this stays in one piece.
#define DAYS_OFFSET        (FLASH_LOG_BYTES + BAMBU_CATALOG_BYTES + TAG_FAMILY_BYTES + FILAMENT_DB_STORE_BYTES)
#define DAYS_BYTES         (16UL * 1024UL)
#define DAYS_SECTOR        4096UL
#define DAYS_SLOTS         (DAYS_BYTES / CLIMATE_DAY_REC_BYTES)     // 1024
static_assert(DAYS_SLOTS == CLIMATE_DAYS_CAPACITY, "the header names the ring's size");
#define DAYS_PER_SECTOR    (DAYS_SECTOR / CLIMATE_DAY_REC_BYTES)    // 256
// Slots read per flash access while scanning: 512 bytes on the stack.
#define DAYS_READ_CHUNK    32
#define FLASH_ERASED_BYTE  0xFF
static_assert(DAYS_OFFSET % DAYS_SECTOR == 0, "the ring starts on a sector");
static_assert(DAYS_BYTES % DAYS_SECTOR == 0, "the ring is whole sectors");

// The day being collected, in RTC memory like the 24 hour history.
#define DAYS_RTC_MAGIC     0x434C4401UL   // "CLD", layout 1
struct DaysRtc {
  uint32_t magic;
  ClimateDayAcc acc;
  uint32_t crc;
};
RTC_NOINIT_ATTR static DaysRtc s_rtc;

static const esp_partition_t *s_part = nullptr;
static bool s_scanned = false;
static uint16_t s_next = 0;        // the slot the next day goes into
static uint16_t s_last_day = 0;    // the newest stored day, 0 for none
static uint32_t s_generation = 0;

static uint32_t rtcCrc() {
  return esp_rom_crc32_le(0, (const uint8_t *)&s_rtc, offsetof(DaysRtc, crc));
}

static void seal() {
  s_rtc.magic = DAYS_RTC_MAGIC;
  s_rtc.crc = rtcCrc();
}

static const esp_partition_t *part() {
  if (s_part) return s_part;
  const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                      ESP_PARTITION_SUBTYPE_DATA_SPIFFS, NULL);
  if (p && p->size >= DAYS_OFFSET + DAYS_BYTES) s_part = p;
  return s_part;
}

static uint32_t slotAddr(uint16_t slot) {
  return DAYS_OFFSET + (uint32_t)slot * CLIMATE_DAY_REC_BYTES;
}

// Reads slots [first, first + n) into buf. False on a flash error.
static bool readSlots(uint16_t first, uint16_t n, uint8_t *buf) {
  return esp_partition_read(part(), slotAddr(first), buf, (size_t)n * CLIMATE_DAY_REC_BYTES) == ESP_OK;
}

// The head is the slot after the newest day; days only grow, so the newest
// is the largest.
static void scan() {
  if (s_scanned || !part()) return;
  s_scanned = true;
  uint8_t buf[DAYS_READ_CHUNK * CLIMATE_DAY_REC_BYTES];
  int newest = -1;
  for (uint16_t first = 0; first < DAYS_SLOTS; first += DAYS_READ_CHUNK) {
    if (!readSlots(first, DAYS_READ_CHUNK, buf)) return;
    for (uint16_t i = 0; i < DAYS_READ_CHUNK; i++) {
      ClimateDayRec r;
      if (!climateDayDecode(buf + i * CLIMATE_DAY_REC_BYTES, &r) || r.day <= s_last_day) continue;
      s_last_day = r.day;
      newest = first + i;
    }
  }
  s_next = (uint16_t)((newest + 1) % DAYS_SLOTS);
  logSDf("Climate: %s days kept, next slot %u", newest < 0 ? "no" : "some", (unsigned)s_next);
}

static bool slotErased(uint16_t slot) {
  uint8_t b[CLIMATE_DAY_REC_BYTES];
  if (!readSlots(slot, 1, b)) return false;
  for (uint8_t v : b) if (v != FLASH_ERASED_BYTE) return false;
  return true;
}

// Never writes over anything: a slot that is not erased - the oldest days
// after a lap, or whatever the area held before - has its sector erased first.
static void append(const ClimateDayRec &r) {
  scan();
  if (!part()) return;
  if (s_last_day && r.day <= s_last_day) {
    logSDf("Climate: day %u not after %u, not stored", (unsigned)r.day, (unsigned)s_last_day);
    return;
  }
  if (!slotErased(s_next)) {
    const uint32_t sector = slotAddr(s_next) - slotAddr(s_next) % DAYS_SECTOR;
    if (esp_partition_erase_range(part(), sector, DAYS_SECTOR) != ESP_OK) {
      logSD("Climate: erasing a day sector failed");
      return;
    }
  }
  uint8_t b[CLIMATE_DAY_REC_BYTES];
  climateDayEncode(r, b);
  if (esp_partition_write(part(), slotAddr(s_next), b, sizeof(b)) != ESP_OK) {
    logSD("Climate: writing a day failed");
    return;
  }
  logSDf("Climate: day %u stored, %u min, %.1f %%RH mean", (unsigned)r.day, (unsigned)r.minutes,
         r.rh_mean / CLIMATE_DAY_CENTI);
  s_last_day = r.day;
  s_next = (uint16_t)((s_next + 1) % DAYS_SLOTS);
  s_generation++;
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
  if (s_rtc.magic != DAYS_RTC_MAGIC || s_rtc.crc != rtcCrc()) climateDayStart(&s_rtc.acc, day);
  if (s_rtc.acc.day != day) {
    // Only a day that is over is stored; a clock that went back starts over.
    if (s_rtc.acc.minutes > 0 && s_rtc.acc.day < day) append(climateDayClose(s_rtc.acc));
    climateDayStart(&s_rtc.acc, day);
  }
  climateDayAdd(&s_rtc.acc, temp_c, rh_pct);
  seal();
}

uint16_t climateDaysRead(ClimateDayRec *out, uint16_t max) {
  scan();
  if (!part() || !out || !max) return 0;
  // Oldest first is the ring from the head onwards. Two passes: count, then
  // keep only the newest `max`.
  uint16_t total = 0, kept = 0;
  uint8_t b[CLIMATE_DAY_REC_BYTES];
  for (int pass = 0; pass < 2; pass++) {
    uint16_t seen = 0;
    for (uint16_t k = 0; k < DAYS_SLOTS; k++) {
      ClimateDayRec r;
      if (!readSlots((uint16_t)((s_next + k) % DAYS_SLOTS), 1, b) || !climateDayDecode(b, &r)) continue;
      if (pass == 0) { total++; continue; }
      if (seen++ >= (total > max ? total - max : 0)) out[kept++] = r;
    }
  }
  return kept;
}

bool climateDayToday(ClimateDayRec *out) {
  if (s_rtc.magic != DAYS_RTC_MAGIC || s_rtc.crc != rtcCrc() || s_rtc.acc.minutes == 0) return false;
  *out = climateDayClose(s_rtc.acc);
  return true;
}

uint32_t climateDaysGeneration() {
  return s_generation;
}
