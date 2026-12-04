#include "tigertag/tigertag_tag.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// Byte offsets into the 80 data bytes, page 4 at 0 (spec v2.3, section 2).
#define OFS_ID         0
#define OFS_PRODUCT    4
#define OFS_MATERIAL   8
#define OFS_ASPECT1    10
#define OFS_ASPECT2    11
#define OFS_TYPE       12
#define OFS_DIAMETER   13
#define OFS_BRAND      14
#define OFS_COLOR1     16
#define OFS_MEASURE    20
#define OFS_UNIT       23
#define OFS_NOZZLE_MIN 24
#define OFS_NOZZLE_MAX 26
#define OFS_DRY_C      28
#define OFS_DRY_H      29
#define OFS_BED_MIN    30
#define OFS_BED_MAX    31
#define OFS_STAMP      32
#define OFS_COLOR2     36
#define OFS_INDEX      39
#define OFS_COLOR3     40
#define OFS_TD         44
#define OFS_MESSAGE    48
#define OFS_AVAILABLE  76

// The marker of a record this scale wrote, followed by the spool id.
#define TIGER_OWN_PREFIX  "SpoolmanScale #"
// The largest spool id read out of it.
#define TIGER_OWN_ID_MAX  2147483647L

// The first byte of the display font's accented range, and the last.
#define DISPLAY_LATIN1_FIRST 0xC0
#define DISPLAY_LATIN1_LAST  0xFF

static uint16_t rdU16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rdU24(const uint8_t* p) {
  return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}
static uint32_t rdU32(const uint8_t* p) { return (rdU24(p) << 8) | p[3]; }
static void wrU16(uint8_t* p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wrU24(uint8_t* p, uint32_t v) {
  if (v > TIGER_U24_MAX) v = TIGER_U24_MAX;
  p[0] = (uint8_t)(v >> 16); p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)v;
}
static void wrU32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)(v >> 24); wrU24(p + 1, v & TIGER_U24_MAX); }

TigerKind tigerKindOf(const uint8_t page4[4]) {
  switch (rdU32(page4)) {
    case TIGER_ID_V1:   return TIGER_V1;
    case TIGER_ID_PLUS: return TIGER_PLUS;
    case TIGER_ID_INIT: return TIGER_INIT;
    default:            return TIGER_NONE;
  }
}

static uint32_t idOfKind(uint8_t kind) {
  if (kind == TIGER_PLUS) return TIGER_ID_PLUS;
  if (kind == TIGER_INIT) return TIGER_ID_INIT;
  return TIGER_ID_V1;
}

// The length of the UTF-8 sequence starting at p (at most n bytes), 0 when it
// is not a valid one.
static size_t utf8SeqLen(const uint8_t* p, size_t n) {
  size_t len = p[0] < 0x80 ? 1 : (p[0] & 0xE0) == 0xC0 ? 2 : (p[0] & 0xF0) == 0xE0 ? 3
             : (p[0] & 0xF8) == 0xF0 ? 4 : 0;
  if (!len || len > n) return 0;
  if (len == 2 && p[0] < 0xC2) return 0;   // overlong
  for (size_t i = 1; i < len; i++) if ((p[i] & 0xC0) != 0x80) return 0;
  return len;
}

void tigerMessageClean(const uint8_t* raw, size_t raw_len, char* out, size_t out_size) {
  if (!out || !out_size) return;
  size_t o = 0;
  for (size_t i = 0; raw && i < raw_len && raw[i];) {
    const size_t len = utf8SeqLen(raw + i, raw_len - i);
    if (!len) break;
    if (len == 1 && raw[i] < 0x20) { i++; continue; }
    if (o + len >= out_size) break;
    memcpy(out + o, raw + i, len);
    o += len;
    i += len;
  }
  out[o] = '\0';
}

// The code point of a valid sequence of len bytes.
static uint32_t codePoint(const uint8_t* p, size_t len) {
  if (len == 1) return p[0];
  uint32_t cp = p[0] & (0xFF >> (len + 1));
  for (size_t i = 1; i < len; i++) cp = (cp << 6) | (p[i] & 0x3F);
  return cp;
}

void tigerMessageForDisplay(const char* clean, char* out, size_t out_size) {
  if (!out || !out_size) return;
  const uint8_t* p = (const uint8_t*)(clean ? clean : "");
  const size_t n = strlen((const char*)p);
  size_t o = 0;
  for (size_t i = 0; i < n;) {
    size_t len = utf8SeqLen(p + i, n - i);
    if (!len) len = 1;
    const uint32_t cp = codePoint(p + i, len);
    const bool drawn = cp < 0x80 || (cp >= DISPLAY_LATIN1_FIRST && cp <= DISPLAY_LATIN1_LAST);
    const size_t put = drawn ? len : 1;
    if (o + put >= out_size) break;
    if (drawn) memcpy(out + o, p + i, len);
    else out[o] = '?';
    o += put;
    i += len;
  }
  out[o] = '\0';
}

static void decodeColours(const uint8_t* d, TigerTag* t) {
  memcpy(t->rgba1, d + OFS_COLOR1, 4);
  memcpy(t->rgb2, d + OFS_COLOR2, 3);
  memcpy(t->rgb3, d + OFS_COLOR3, 3);
}

bool tigerDecode(const uint8_t data[TIGER_DATA_BYTES], TigerTag* out) {
  if (!data || !out) return false;
  memset(out, 0, sizeof(*out));
  out->kind = tigerKindOf(data + OFS_ID);
  if (out->kind == TIGER_NONE) return false;
  if (out->kind == TIGER_INIT) return true;
  out->product_id  = rdU32(data + OFS_PRODUCT);
  out->material_id = rdU16(data + OFS_MATERIAL);
  out->aspect1     = data[OFS_ASPECT1];
  out->aspect2     = data[OFS_ASPECT2];
  out->type_id     = data[OFS_TYPE];
  out->diameter_id = data[OFS_DIAMETER];
  out->brand_id    = rdU16(data + OFS_BRAND);
  decodeColours(data, out);
  out->measure     = rdU24(data + OFS_MEASURE);
  out->unit_id     = data[OFS_UNIT];
  out->nozzle_min  = rdU16(data + OFS_NOZZLE_MIN);
  out->nozzle_max  = rdU16(data + OFS_NOZZLE_MAX);
  out->dry_c = data[OFS_DRY_C];    out->dry_h = data[OFS_DRY_H];
  out->bed_min = data[OFS_BED_MIN]; out->bed_max = data[OFS_BED_MAX];
  out->stamp       = rdU32(data + OFS_STAMP);
  out->tag_index   = data[OFS_INDEX] >> 4;
  out->tag_count   = data[OFS_INDEX] & 0x0F;
  const uint16_t td = rdU16(data + OFS_TD);
  out->td_x10 = (td >= TIGER_TD_MIN && td <= TIGER_TD_MAX) ? td : 0;
  tigerMessageClean(data + OFS_MESSAGE, TIGER_MESSAGE_BYTES, out->message, sizeof(out->message));
  out->available   = rdU24(data + OFS_AVAILABLE);
  return true;
}

// The longest prefix of s that fits n bytes without cutting a character.
static size_t utf8Fit(const char* s, size_t n) {
  size_t i = 0;
  const size_t len = strlen(s);
  while (i < len) {
    size_t step = utf8SeqLen((const uint8_t*)s + i, len - i);
    if (!step || i + step > n) break;
    i += step;
  }
  return i;
}

void tigerEncode(const TigerTag& in, uint8_t data[TIGER_DATA_BYTES]) {
  memset(data, 0, TIGER_DATA_BYTES);
  wrU32(data + OFS_ID, idOfKind(in.kind));
  if (in.kind == TIGER_INIT) return;
  wrU32(data + OFS_PRODUCT, in.product_id);
  wrU16(data + OFS_MATERIAL, in.material_id);
  data[OFS_ASPECT1] = in.aspect1;
  data[OFS_ASPECT2] = in.aspect2;
  data[OFS_TYPE] = in.type_id;
  data[OFS_DIAMETER] = in.diameter_id;
  wrU16(data + OFS_BRAND, in.brand_id);
  memcpy(data + OFS_COLOR1, in.rgba1, 4);
  wrU24(data + OFS_MEASURE, in.measure);
  data[OFS_UNIT] = in.unit_id;
  wrU16(data + OFS_NOZZLE_MIN, in.nozzle_min);
  wrU16(data + OFS_NOZZLE_MAX, in.nozzle_max);
  data[OFS_DRY_C] = in.dry_c;    data[OFS_DRY_H] = in.dry_h;
  data[OFS_BED_MIN] = in.bed_min; data[OFS_BED_MAX] = in.bed_max;
  wrU32(data + OFS_STAMP, in.stamp);
  memcpy(data + OFS_COLOR2, in.rgb2, 3);
  data[OFS_INDEX] = (uint8_t)(((in.tag_index & 0x0F) << 4) | (in.tag_count & 0x0F));
  memcpy(data + OFS_COLOR3, in.rgb3, 3);
  wrU16(data + OFS_TD, in.td_x10 <= TIGER_TD_MAX ? in.td_x10 : 0);
  memcpy(data + OFS_MESSAGE, in.message, utf8Fit(in.message, TIGER_MESSAGE_BYTES));
  wrU24(data + OFS_AVAILABLE, in.available);
}

static bool hasAspect(const TigerTag& t, uint8_t id) { return t.aspect1 == id || t.aspect2 == id; }
static bool anyColour(const uint8_t rgb[3]) { return rgb[0] || rgb[1] || rgb[2]; }

TigerColourLayout tigerColourLayout(const TigerTag& t) {
  if (hasAspect(t, TIGER_ASPECT_BICOLOR) || hasAspect(t, TIGER_ASPECT_TRICOLOR)) return TIGER_LAYOUT_SIDE;
  if (hasAspect(t, TIGER_ASPECT_RAINBOW)) return TIGER_LAYOUT_GRADIENT;
  return TIGER_LAYOUT_SINGLE;
}

bool tigerIsClear(const TigerTag& t) { return t.rgba1[3] == 0; }

bool tigerHasColour2(const TigerTag& t) {
  return tigerColourLayout(t) == TIGER_LAYOUT_SIDE || anyColour(t.rgb2);
}

bool tigerHasColour3(const TigerTag& t) {
  return hasAspect(t, TIGER_ASPECT_TRICOLOR) || anyColour(t.rgb3);
}

// The quantity in grams, 0 when the unit is not a weight or it does not fit.
static uint32_t gramsOf(uint32_t value, uint8_t unit) {
  uint32_t g = 0;
  if (unit == TIGER_UNIT_G) g = value;
  else if (unit == TIGER_UNIT_KG && value <= TIGER_GRAMS_MAX / TIGER_GRAMS_PER_KG)
    g = value * TIGER_GRAMS_PER_KG;
  return g <= TIGER_GRAMS_MAX ? g : 0;
}

uint16_t tigerFullGrams(const TigerTag& t) {
  return (uint16_t)gramsOf(t.measure, t.unit_id);
}

bool tigerRemainingGrams(const TigerTag& t, uint16_t* grams) {
  if (!t.available || t.available > t.measure) return false;
  const uint32_t g = gramsOf(t.available, t.unit_id);
  if (!g) return false;
  if (grams) *grams = (uint16_t)g;
  return true;
}

void tigerStampDate(uint32_t stamp, char* out, size_t out_size) {
  if (!out || !out_size) return;
  out[0] = '\0';
  if (!stamp) return;
  const time_t t = (time_t)stamp + (time_t)TIGER_EPOCH_UNIX;
  struct tm tm_utc;
  if (!gmtime_r(&t, &tm_utc)) return;
  strftime(out, out_size, "%Y-%m-%d", &tm_utc);
}

// Days from 1970-01-01 to the given date (proleptic Gregorian), without
// timegm(), which the host and the chip do not agree on.
static long daysFromCivil(long y, unsigned m, unsigned d) {
  y -= m <= 2;
  const long era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (long)doe - 719468;
}

#define SECONDS_PER_DAY 86400L

uint32_t tigerStampFromIso(const char* iso) {
  int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
  char sep = 0;
  if (!iso || sscanf(iso, "%4d-%2d-%2d%c%2d:%2d:%2d", &y, &mo, &d, &sep, &h, &mi, &s) != 7) return 0;
  if (sep != 'T' && sep != ' ') return 0;
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return 0;
  const long long unix_s = (long long)daysFromCivil(y, (unsigned)mo, (unsigned)d) * SECONDS_PER_DAY +
                           h * 3600L + mi * 60L + s;
  if (unix_s < (long long)TIGER_EPOCH_UNIX) return 0;
  const long long stamp = unix_s - (long long)TIGER_EPOCH_UNIX;
  return stamp > 0xFFFFFFFFLL ? 0 : (uint32_t)stamp;
}

uint32_t tigerSpoolStamp(uint32_t registered, int spool_id) {
  if (!registered || spool_id <= 0) return registered;
  return registered - registered % SECONDS_PER_DAY + (uint32_t)(spool_id % SECONDS_PER_DAY);
}

uint32_t tigerClampAvailable(uint32_t grams, uint32_t measure) {
  if (grams > measure) grams = measure;
  return grams > TIGER_U24_MAX ? TIGER_U24_MAX : grams;
}

// Halfway between the two diameters the spec knows.
#define TIGER_DIAMETER_SPLIT_MM  2.3f

uint8_t tigerDiameterId(float diameter_mm) {
  return diameter_mm > TIGER_DIAMETER_SPLIT_MM ? TIGER_DIAMETER_285 : TIGER_DIAMETER_175;
}

void tigerOwnMessage(int spool_id, char* out, size_t out_size) {
  if (!out || !out_size) return;
  snprintf(out, out_size, "%s%d", TIGER_OWN_PREFIX, spool_id > 0 ? spool_id : 0);
}

int tigerOwnSpoolId(const char* message) {
  if (!message) return 0;
  const size_t n = strlen(TIGER_OWN_PREFIX);
  if (strncmp(message, TIGER_OWN_PREFIX, n) != 0) return 0;
  const char* digits = message + n;
  if (!*digits) return 0;
  for (const char* p = digits; *p; p++) if (!isdigit((unsigned char)*p)) return 0;
  const long id = strtol(digits, nullptr, 10);
  return (id > 0 && id <= TIGER_OWN_ID_MAX) ? (int)id : 0;
}
