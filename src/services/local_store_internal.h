#pragma once

#include <string.h>

#include "services/local_store.h"

// Record header layout shared by every fixed-size record.
#define LS_REC_OFF_VERSION    0u
#define LS_REC_OFF_TYPE       1u
#define LS_REC_OFF_FLAGS      2u
#define LS_REC_OFF_ID         4u
#define LS_REC_OFF_KEY        8u
#define LS_REC_OFF_REV        16u
#define LS_REC_OFF_UPDATED    20u
#define LS_REC_OFF_CRC        24u
#define LS_REC_HEADER_BYTES   28u

// Flash sector header layout.
#define LS_SEC_OFF_MAGIC      0u
#define LS_SEC_OFF_VERSION    4u
#define LS_SEC_OFF_SEQ        8u
#define LS_SEC_OFF_CRC        12u
#define LS_SEC_HEADER_BYTES   16u

// State image offsets. Every segment starts on a 4 KB piece boundary; the
// gaps between the data size and the next segment are zero padding (each
// record stays in one piece).
#define LS_ST_OFF_MAGIC        0u
#define LS_ST_OFF_VERSION      4u
#define LS_ST_OFF_INV          8u
#define LS_ST_OFF_SEQ          16u
#define LS_ST_OFF_COMPLETE     20u
#define LS_ST_OFF_HEAD         24u
#define LS_ST_OFF_COUNT        26u
#define LS_ST_OFF_SPOOLMAX     28u
#define LS_ST_OFF_CRC          32u
#define LS_ST_OFF_BASE         36u
#define LS_ST_OFF_CURRENCY     40u
#define LS_ST_OFF_ROUND        48u
#define LS_ST_DATA             64u

#define LS_ST_VENDOR_BYTES     (LS_MAX_VENDORS * LS_VENDOR_RECORD_BYTES)
#define LS_ST_FILAMENT_BYTES   (LS_MAX_FILAMENTS * LS_FILAMENT_RECORD_BYTES)
#define LS_ST_SPOOL_BYTES      (LS_MAX_ACTIVE_SPOOLS * LS_SPOOL_RECORD_BYTES)
#define LS_ST_TAG_BYTES        (LS_MAX_TAGS * LS_TAG_SLOT_BYTES)
#define LS_ST_TAGFORMAT_BYTES  (LS_MAX_TAGS * LS_TAG_FORMAT_BYTES)
#define LS_ST_FIELD_BYTES      (LS_MAX_FIELD_DEFS * LS_FIELD_DEF_RECORD_BYTES)
#define LS_ST_CHOICES_BYTES    (LS_MAX_FIELD_DEFS * LS_FIELDDEF_CHOICES_MAX)
#define LS_ST_MARK_BYTES       (LS_DELETE_MARKS * LS_DELETE_MARK_BYTES)
#define LS_ST_CONSUMER_BYTES   (LS_CONSUMER_SLOTS * LS_CONSUMER_BYTES)

#define LS_ST_OFF_VENDORS      4096u
#define LS_ST_OFF_FILAMENTS    20480u
#define LS_ST_OFF_SPOOLS       122880u
#define LS_ST_OFF_TAGS         176128u
#define LS_ST_OFF_TAGFORMATS   241664u
#define LS_ST_OFF_FIELDDEFS    274432u
#define LS_ST_OFF_CHOICES      278528u
#define LS_ST_OFF_MARKS        282624u
#define LS_ST_OFF_CONSUMERS    290816u
#define LS_ST_END              294912u
static_assert(LS_ST_END == LS_STATE_BYTES, "state layout matches LS_STATE_BYTES");
static_assert(LS_ST_OFF_VENDORS + LS_ST_VENDOR_BYTES <= LS_ST_OFF_FILAMENTS, "vendor segment fits");
static_assert(LS_ST_OFF_FILAMENTS + LS_ST_FILAMENT_BYTES <= LS_ST_OFF_SPOOLS, "filament segment fits");
static_assert(LS_ST_OFF_SPOOLS + LS_ST_SPOOL_BYTES <= LS_ST_OFF_TAGS, "spool segment fits");
static_assert(LS_ST_OFF_TAGS + LS_ST_TAG_BYTES <= LS_ST_OFF_TAGFORMATS, "tag segment fits");
static_assert(LS_ST_OFF_TAGFORMATS + LS_ST_TAGFORMAT_BYTES <= LS_ST_OFF_FIELDDEFS, "tag formats fit");
static_assert(LS_ST_OFF_FIELDDEFS + LS_ST_FIELD_BYTES <= LS_ST_OFF_CHOICES, "field defs fit");
static_assert(LS_ST_OFF_CHOICES + LS_ST_CHOICES_BYTES <= LS_ST_OFF_MARKS, "field choices fit");
static_assert(LS_ST_OFF_MARKS + LS_ST_MARK_BYTES <= LS_ST_OFF_CONSUMERS, "marks fit");
static_assert(LS_ST_OFF_CONSUMERS + LS_ST_CONSUMER_BYTES <= LS_ST_END, "consumers fit");

// Field ids carried inside an LS_ENTRY_FIELDS payload.
enum LsFieldId : uint8_t {
  LS_FID_UPDATED_AT = 1,
  LS_FID_VALID = 2,
  LS_FID_NAME = 10,
  LS_FID_EMPTY_SPOOL_WEIGHT = 11,
  LS_FID_VENDOR_ID = 20,
  LS_FID_MATERIAL = 21,
  LS_FID_PRICE = 22,
  LS_FID_DENSITY = 23,
  LS_FID_DIAMETER = 24,
  LS_FID_WEIGHT = 25,
  LS_FID_FIL_SPOOL_WEIGHT = 26,
  LS_FID_EXTRUDER_TEMP = 27,
  LS_FID_BED_TEMP = 28,
  LS_FID_COLOR_HEX = 29,
  LS_FID_MULTI_COLOR_HEXES = 30,
  LS_FID_MULTI_COLOR_DIRECTION = 31,
  LS_FID_ARTICLE_NUMBER = 32,
  LS_FID_EXTERNAL_ID = 33,
  LS_FID_FILAMENT_ID = 40,
  LS_FID_REMAINING_WEIGHT = 41,  // used_weight (kept id for replay of tests)
  LS_FID_INITIAL_WEIGHT = 42,
  LS_FID_SPOOL_WEIGHT = 43,
  LS_FID_REGISTERED = 44,
  LS_FID_FIRST_USED = 45,
  LS_FID_LAST_USED = 46,
  LS_FID_ARCHIVED = 47,
  LS_FID_LOCATION = 48,
  LS_FID_LOT_NR = 49,
  LS_FID_TAGS = 50,
  LS_FID_OLD_IDS = 51,
  LS_FID_EXTRA = 52,
  LS_FID_USED_WEIGHT = 53,
};

// Restore entry payload (LS_ENTRY_RESTORE): flags, the seq of an optional
// recreated vendor and filament, then those hot records, cold records and the
// spool hot record (existing layout kept for replay compatibility).
#define LS_RESTORE_OFF_FLAGS       0u
#define LS_RESTORE_OFF_VENDOR_SEQ  1u
#define LS_RESTORE_OFF_FIL_SEQ     5u
#define LS_RESTORE_OFF_RECORDS     9u
#define LS_RESTORE_FLAG_VENDOR     1u
#define LS_RESTORE_FLAG_FILAMENT   2u

// Archive record internal layout (fixed 4 KB).
#define LS_AR_OFF_SPOOL      0u
#define LS_AR_OFF_FIL        128u
#define LS_AR_OFF_VEN        384u
#define LS_AR_OFF_COLD_SPOOL 512u
#define LS_AR_OFF_COLD_FIL   (LS_AR_OFF_COLD_SPOOL + LS_SPOOL_COLD_BYTES)
#define LS_AR_OFF_COLD_VEN   (LS_AR_OFF_COLD_FIL + LS_FILAMENT_COLD_BYTES)
#define LS_AR_OFF_COMMENTS   (LS_AR_OFF_COLD_VEN + LS_VENDOR_COLD_BYTES)
#define LS_AR_OFF_CRC        (LS_ARCHIVE_RECORD_BYTES - 4u)
#define LS_AR_COMMENT_SPACE  (LS_AR_OFF_CRC - LS_AR_OFF_COMMENTS)
static_assert(LS_AR_COMMENT_SPACE >= 3u * (2u + LS_MAX_COMMENT_BYTES),
              "three maximum archive comments fit");

// Little-endian writer / reader over a fixed byte buffer.
struct LsW {
  uint8_t* p;
  size_t cap;
  size_t pos;
  bool ok;
};

struct LsR {
  const uint8_t* p;
  size_t cap;
  size_t pos;
  bool ok;
};

static inline void lsWInit(LsW* w, uint8_t* p, size_t cap, size_t start) {
  w->p = p; w->cap = cap; w->pos = start; w->ok = (start <= cap);
}

static inline void lsWU8(LsW* w, uint8_t v) {
  if (!w->ok || w->pos + 1 > w->cap) { w->ok = false; return; }
  w->p[w->pos++] = v;
}

static inline void lsWU16(LsW* w, uint16_t v) {
  lsWU8(w, (uint8_t)(v & 0xFF));
  lsWU8(w, (uint8_t)(v >> 8));
}

static inline void lsWU32(LsW* w, uint32_t v) {
  for (int i = 0; i < 4; i++) lsWU8(w, (uint8_t)((v >> (8 * i)) & 0xFF));
}

static inline void lsWI16(LsW* w, int16_t v) { lsWU16(w, (uint16_t)v); }

static inline void lsWF32(LsW* w, float v) {
  uint32_t u;
  memcpy(&u, &v, sizeof(u));
  lsWU32(w, u);
}

static inline void lsWBytes(LsW* w, const void* data, size_t len) {
  if (!w->ok || w->pos + len > w->cap) { w->ok = false; return; }
  memcpy(w->p + w->pos, data, len);
  w->pos += len;
}

// Fixed-size string field: UTF-8 safe copy, rest zero.
static inline void lsWStr(LsW* w, const char* s, size_t field_size) {
  if (!w->ok || w->pos + field_size > w->cap) { w->ok = false; return; }
  memset(w->p + w->pos, 0, field_size);
  if (s) lsUtf8Copy((char*)(w->p + w->pos), field_size, s);
  w->pos += field_size;
}

static inline void lsRInit(LsR* r, const uint8_t* p, size_t cap, size_t start) {
  r->p = p; r->cap = cap; r->pos = start; r->ok = (start <= cap);
}

static inline uint8_t lsRU8(LsR* r) {
  if (!r->ok || r->pos + 1 > r->cap) { r->ok = false; return 0; }
  return r->p[r->pos++];
}

static inline uint16_t lsRU16(LsR* r) {
  uint16_t a = lsRU8(r);
  uint16_t b = lsRU8(r);
  return (uint16_t)(a | (b << 8));
}

static inline uint32_t lsRU32(LsR* r) {
  uint32_t v = 0;
  for (int i = 0; i < 4; i++) v |= ((uint32_t)lsRU8(r)) << (8 * i);
  return v;
}

static inline int16_t lsRI16(LsR* r) { return (int16_t)lsRU16(r); }

static inline float lsRF32(LsR* r) {
  uint32_t u = lsRU32(r);
  float v;
  memcpy(&v, &u, sizeof(v));
  return v;
}

static inline void lsRBytes(LsR* r, void* out, size_t len) {
  if (!r->ok || r->pos + len > r->cap) { r->ok = false; return; }
  memcpy(out, r->p + r->pos, len);
  r->pos += len;
}

static inline void lsRStr(LsR* r, char* out, size_t field_size) {
  if (!r->ok || r->pos + field_size > r->cap) { r->ok = false; out[0] = '\0'; return; }
  size_t n = field_size < 1 ? 0 : field_size - 1;
  memcpy(out, r->p + r->pos, n);
  out[n] = '\0';
  r->pos += field_size;
}

uint32_t lsCrc32Parts(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen);
uint32_t lsCrc32Begin(void);
uint32_t lsCrc32Add(uint32_t state, const void* data, size_t len);
uint32_t lsCrc32End(uint32_t state);
void lsExtraWrite(LsW* w, const LsExtra& e);
void lsExtraRead(LsR* r, LsExtra& e);

struct LsRecHead {
  uint8_t type;
  uint32_t id;
  const char* key;
  uint32_t rev_seq;
  uint32_t updated_at;
};
void lsWriteRecordHeader(uint8_t* out, const LsRecHead& h);
void lsFinishRecord(uint8_t* out, size_t rec_size);
LsStatus lsCheckHeader(const uint8_t* in, size_t in_size, uint8_t expected_type, size_t rec_size);

static inline uint32_t lsGetU32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void lsPutU32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)((v >> 8) & 0xFF);
  p[2] = (uint8_t)((v >> 16) & 0xFF); p[3] = (uint8_t)((v >> 24) & 0xFF);
}
static inline uint16_t lsGetU16(const uint8_t* p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static inline void lsPutU16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)(v >> 8); }
