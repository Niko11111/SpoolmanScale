#include "services/local_store.h"

#include <string.h>

#include "services/local_store_internal.h"
#include "services/material_family.h"

// ------------------------------------------------------------
//  CRC32 (IEEE 802.3)
// ------------------------------------------------------------

static uint32_t crcUpdate(uint32_t crc, const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int k = 0; k < 8; k++) {
      crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
  }
  return crc;
}

uint32_t lsCrc32(const void* data, size_t len) {
  uint32_t c = 0xFFFFFFFFu;
  c = crcUpdate(c, (const uint8_t*)data, len);
  return ~c;
}

uint32_t lsCrc32Parts(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen) {
  uint32_t c = 0xFFFFFFFFu;
  c = crcUpdate(c, a, alen);
  c = crcUpdate(c, b, blen);
  return ~c;
}

uint32_t lsCrc32Begin(void) { return 0xFFFFFFFFu; }
uint32_t lsCrc32Add(uint32_t state, const void* data, size_t len) {
  return crcUpdate(state, (const uint8_t*)data, len);
}
uint32_t lsCrc32End(uint32_t state) { return ~state; }

// ------------------------------------------------------------
//  UTF-8 and comments
// ------------------------------------------------------------

static size_t utf8SeqLen(unsigned char c) {
  if (c < 0x80) return 1;
  if ((c & 0xE0) == 0xC0) return 2;
  if ((c & 0xF0) == 0xE0) return 3;
  if ((c & 0xF8) == 0xF0) return 4;
  return 1;
}

size_t lsUtf8Copy(char* dst, size_t dst_size, const char* src) {
  if (!dst || dst_size == 0) return 0;
  dst[0] = '\0';
  if (!src) return 0;
  const size_t slen = strlen(src);
  size_t i = 0, o = 0;
  while (i < slen) {
    size_t n = utf8SeqLen((unsigned char)src[i]);
    if (n > slen - i) n = slen - i;
    if (o + n + 1 > dst_size) break;
    memcpy(dst + o, src + i, n);
    i += n;
    o += n;
  }
  dst[o] = '\0';
  return o;
}

size_t lsUtf8Chars(const char* s) {
  if (!s) return 0;
  size_t n = 0;
  for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
    if ((*p & 0xC0) != 0x80) n++;
  }
  return n;
}

bool lsCommentValid(const char* s) {
  if (!s) return true;
  return strlen(s) <= LS_MAX_COMMENT_BYTES && lsUtf8Chars(s) <= LS_MAX_COMMENT_CHARS;
}

size_t lsCommentPreview(const char* s, char* out, size_t out_size) {
  if (!out || out_size == 0) return 0;
  out[0] = '\0';
  if (!s) return 0;
  const size_t slen = strlen(s);
  size_t i = 0, o = 0, chars = 0;
  while (i < slen && chars < LS_COMMENT_PREVIEW_CHARS) {
    size_t n = utf8SeqLen((unsigned char)s[i]);
    if (n > slen - i) n = slen - i;
    if (o + n + 1 > out_size) break;
    memcpy(out + o, s + i, n);
    o += n;
    i += n;
    chars++;
  }
  out[o] = '\0';
  return o;
}

// ------------------------------------------------------------
//  ss_key: 8 characters of Crockford Base32 (no I, L, O, U)
// ------------------------------------------------------------

static const char KEY_ALPHABET[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

void lsKeyMake(uint64_t bits, char out[LS_KEY_CHARS + 1u]) {
  for (int i = (int)LS_KEY_CHARS - 1; i >= 0; i--) {
    out[i] = KEY_ALPHABET[bits & 31u];
    bits >>= 5;
  }
  out[LS_KEY_CHARS] = '\0';
}

bool lsKeyValid(const char* key) {
  if (!key || strlen(key) != LS_KEY_CHARS) return false;
  for (size_t i = 0; i < LS_KEY_CHARS; i++) {
    if (!key[i] || !strchr(KEY_ALPHABET, key[i])) return false;
  }
  return true;
}

// ------------------------------------------------------------
//  Extra fields (TLV: klen u8, key, vlen u16, value)
// ------------------------------------------------------------

struct LsExtraCur {
  const uint8_t* d;
  size_t len;
  size_t pos;
  const uint8_t* k;
  size_t klen;
  const uint8_t* v;
  size_t vlen;
};

static bool extraNext(LsExtraCur* c) {
  if (c->pos >= c->len) return false;
  size_t p = c->pos;
  size_t kl = c->d[p++];
  if (p + kl + 2 > c->len) return false;
  const uint8_t* kp = c->d + p;
  p += kl;
  size_t vl = (size_t)c->d[p] | ((size_t)c->d[p + 1] << 8);
  p += 2;
  if (p + vl > c->len) return false;
  c->k = kp;
  c->klen = kl;
  c->v = c->d + p;
  c->vlen = vl;
  c->pos = p + vl;
  return true;
}

struct LsPairRef {
  const uint8_t* k;
  size_t klen;
  const uint8_t* v;
  size_t vlen;
};

static bool extraAppendPair(uint8_t* out, size_t* out_len, const LsPairRef& p) {
  const size_t need = *out_len + 1 + p.klen + 2 + p.vlen;
  if (p.klen == 0 || p.klen > LS_EXTRA_KEY_MAX || p.vlen > LS_EXTRA_VALUE_MAX) return false;
  if (need > LS_EXTRA_BYTES) return false;
  size_t pos = *out_len;
  out[pos++] = (uint8_t)p.klen;
  memcpy(out + pos, p.k, p.klen);
  pos += p.klen;
  out[pos++] = (uint8_t)(p.vlen & 0xFF);
  out[pos++] = (uint8_t)((p.vlen >> 8) & 0xFF);
  if (p.vlen) memcpy(out + pos, p.v, p.vlen);
  pos += p.vlen;
  *out_len = pos;
  return true;
}

static bool extraKeyIs(const LsExtraCur* c, const char* key) {
  const size_t kl = strlen(key);
  return c->klen == kl && memcmp(c->k, key, kl) == 0;
}

void lsExtraClear(LsExtra* e) {
  if (!e) return;
  e->len = 0;
  memset(e->data, 0, sizeof(e->data));
}

bool lsExtraSet(LsExtra* e, const char* key, const char* value) {
  if (!e || !key || !key[0] || !value) return false;
  uint8_t tmp[LS_EXTRA_BYTES];
  size_t used = 0;
  LsExtraCur c = { e->data, e->len, 0, nullptr, 0, nullptr, 0 };
  while (extraNext(&c)) {
    if (extraKeyIs(&c, key)) continue;
    const LsPairRef old = { c.k, c.klen, c.v, c.vlen };
    if (!extraAppendPair(tmp, &used, old)) return false;
  }
  const LsPairRef nw = { (const uint8_t*)key, strlen(key), (const uint8_t*)value, strlen(value) };
  if (!extraAppendPair(tmp, &used, nw)) return false;
  memset(e->data, 0, sizeof(e->data));
  memcpy(e->data, tmp, used);
  e->len = (uint16_t)used;
  return true;
}

bool lsExtraGet(const LsExtra* e, const char* key, char* out, size_t out_size) {
  if (!e || !key || !out || out_size == 0) return false;
  out[0] = '\0';
  LsExtraCur c = { e->data, e->len, 0, nullptr, 0, nullptr, 0 };
  while (extraNext(&c)) {
    if (!extraKeyIs(&c, key)) continue;
    if (c.vlen + 1 > out_size) return false;
    memcpy(out, c.v, c.vlen);
    out[c.vlen] = '\0';
    return true;
  }
  return false;
}

bool lsExtraRemove(LsExtra* e, const char* key) {
  if (!e || !key) return false;
  uint8_t tmp[LS_EXTRA_BYTES];
  size_t used = 0;
  bool removed = false;
  LsExtraCur c = { e->data, e->len, 0, nullptr, 0, nullptr, 0 };
  while (extraNext(&c)) {
    if (extraKeyIs(&c, key)) { removed = true; continue; }
    const LsPairRef old = { c.k, c.klen, c.v, c.vlen };
    if (!extraAppendPair(tmp, &used, old)) return false;
  }
  if (!removed) return false;
  memset(e->data, 0, sizeof(e->data));
  memcpy(e->data, tmp, used);
  e->len = (uint16_t)used;
  return true;
}

void lsExtraWrite(LsW* w, const LsExtra& e) {
  const uint16_t len = e.len > LS_EXTRA_BYTES ? (uint16_t)LS_EXTRA_BYTES : e.len;
  lsWU16(w, len);
  lsWBytes(w, e.data, len);
}

void lsExtraRead(LsR* r, LsExtra& e) {
  lsExtraClear(&e);
  const uint16_t len = lsRU16(r);
  if (!r->ok || len > LS_EXTRA_BYTES) { r->ok = false; return; }
  lsRBytes(r, e.data, len);
  e.len = r->ok ? len : 0;
}

// ------------------------------------------------------------
//  Tag UIDs and material defaults
// ------------------------------------------------------------

void lsUidUnpack(const uint8_t* packed, uint8_t len, char* out, size_t out_size) {
  if (!out || out_size == 0) return;
  out[0] = '\0';
  if (!packed) return;
  if (len > LS_UID_PACK_BYTES) len = LS_UID_PACK_BYTES;
  static const char HEX[] = "0123456789ABCDEF";
  size_t o = 0;
  for (uint8_t i = 0; i < len && o + 2 < out_size; i++) {
    out[o++] = HEX[(packed[i] >> 4) & 0x0F];
    out[o++] = HEX[packed[i] & 0x0F];
  }
  out[o] = '\0';
}

void lsUidNormalize(const char* in, char* out, size_t out_size) {
  if (!out || out_size == 0) return;
  out[0] = '\0';
  if (!in) return;
  size_t o = 0;
  for (const char* p = in; *p && o + 1 < out_size; p++) {
    const char c = *p;
    if (c >= '0' && c <= '9') out[o++] = c;
    else if (c >= 'a' && c <= 'f') out[o++] = (char)(c - 'a' + 'A');
    else if (c >= 'A' && c <= 'F') out[o++] = c;
  }
  out[o] = '\0';
}

static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

uint8_t lsUidPack(const char* uid, uint8_t out[LS_UID_PACK_BYTES]) {
  char norm[LS_UID_CHARS_MAX + 4];
  lsUidNormalize(uid, norm, sizeof(norm));
  const size_t n = strlen(norm);
  if (n == 0 || (n & 1u) != 0 || n / 2 > LS_UID_PACK_BYTES) return 0;
  memset(out, 0, LS_UID_PACK_BYTES);
  for (size_t i = 0; i < n / 2; i++) {
    const int hi = hexNibble(norm[2 * i]);
    const int lo = hexNibble(norm[2 * i + 1]);
    if (hi < 0 || lo < 0) return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return (uint8_t)(n / 2);
}

void lsFilamentApplyDefaults(LsFilamentRec* rec) {
  if (!rec) return;
  if (!(rec->density > 0.0f)) {
    const MatFamily* fam = matchFamily(rec->material);
    if (fam) rec->density = fam->density;
  }
  if (!(rec->diameter > 0.0f)) rec->diameter = LS_DEFAULT_DIAMETER_MM;
}

float lsSpoolRemainingWeight(const LsSpoolRec& rec) {
  if (!(rec.valid & LS_SPV_INITIAL)) return 0.0f;
  const float used = (rec.valid & LS_SPV_USED) ? rec.used_weight : 0.0f;
  float rem = rec.initial_weight - used;
  if (rem < 0.0f) rem = 0.0f;
  return rem;
}

bool lsSpoolUsedLength(const LsSpoolRec& sp, const LsFilamentRec* fil, float* used_m, float* rem_m) {
  if (used_m) *used_m = 0.0f;
  if (rem_m) *rem_m = 0.0f;
  if (!fil || !(fil->density > 0.0f) || !(fil->diameter > 0.0f)) return false;
  if (!(sp.valid & LS_SPV_INITIAL)) return false;
  const float k = 4.0f / (fil->density * 3.14159265f * fil->diameter * fil->diameter);
  const float used = (sp.valid & LS_SPV_USED) ? sp.used_weight : 0.0f;
  if (used_m) *used_m = used * k;
  if (rem_m) *rem_m = lsSpoolRemainingWeight(sp) * k;
  return true;
}
bool lsSpoolHasOldId(const LsSpoolRec& rec, uint32_t number) {
  if (!number) return false;
  for (uint8_t i = 0; i < rec.old_id_count && i < LS_MAX_OLD_IDS; i++) {
    if (rec.old_ids[i] == number) return true;
  }
  return false;
}


// ------------------------------------------------------------
//  Record header and accessors
// ------------------------------------------------------------

void lsWriteRecordHeader(uint8_t* out, const LsRecHead& h) {
  out[LS_REC_OFF_VERSION] = LS_FORMAT_VERSION;
  out[LS_REC_OFF_TYPE] = h.type;
  out[LS_REC_OFF_FLAGS] = 0;
  out[LS_REC_OFF_FLAGS + 1] = 0;
  lsPutU32(out + LS_REC_OFF_ID, h.id);
  memset(out + LS_REC_OFF_KEY, 0, LS_KEY_CHARS);
  if (h.key) {
    for (size_t i = 0; i < LS_KEY_CHARS && h.key[i]; i++) out[LS_REC_OFF_KEY + i] = (uint8_t)h.key[i];
  }
  lsPutU32(out + LS_REC_OFF_REV, h.rev_seq);
  lsPutU32(out + LS_REC_OFF_UPDATED, h.updated_at);
}

void lsFinishRecord(uint8_t* out, size_t rec_size) {
  const uint32_t crc = lsCrc32Parts(out, LS_REC_OFF_CRC, out + LS_REC_HEADER_BYTES,
                                    rec_size - LS_REC_HEADER_BYTES);
  lsPutU32(out + LS_REC_OFF_CRC, crc);
}

LsStatus lsCheckHeader(const uint8_t* in, size_t in_size, uint8_t expected_type, size_t rec_size) {
  if (!in || in_size < rec_size) return LS_ERR_BAD_ARG;
  const uint8_t ver = in[LS_REC_OFF_VERSION];
  if (ver == 0) return LS_ERR_CORRUPT;
  if (ver > LS_FORMAT_VERSION) return LS_ERR_FORMAT_NEWER;
  if (ver < LS_FORMAT_VERSION) return LS_ERR_FORMAT_OLD;
  if (in[LS_REC_OFF_TYPE] != expected_type) return LS_ERR_CORRUPT;
  const uint32_t stored = lsGetU32(in + LS_REC_OFF_CRC);
  const uint32_t calc = lsCrc32Parts(in, LS_REC_OFF_CRC, in + LS_REC_HEADER_BYTES,
                                     rec_size - LS_REC_HEADER_BYTES);
  return stored == calc ? LS_OK : LS_ERR_CORRUPT;
}

uint8_t  lsRecordVersion(const uint8_t* rec)   { return rec ? rec[LS_REC_OFF_VERSION] : 0; }
uint8_t  lsRecordType(const uint8_t* rec)      { return rec ? rec[LS_REC_OFF_TYPE] : 0; }
uint32_t lsRecordId(const uint8_t* rec)        { return rec ? lsGetU32(rec + LS_REC_OFF_ID) : 0; }
uint32_t lsRecordRevSeq(const uint8_t* rec)    { return rec ? lsGetU32(rec + LS_REC_OFF_REV) : 0; }
uint32_t lsRecordUpdatedAt(const uint8_t* rec) { return rec ? lsGetU32(rec + LS_REC_OFF_UPDATED) : 0; }
bool     lsRecordEmpty(const uint8_t* rec)     { return !rec || rec[LS_REC_OFF_VERSION] == 0; }

void lsRecordKey(const uint8_t* rec, char out[LS_KEY_CHARS + 1u]) {
  if (!out) return;
  out[0] = '\0';
  if (!rec) return;
  memcpy(out, rec + LS_REC_OFF_KEY, LS_KEY_CHARS);
  out[LS_KEY_CHARS] = '\0';
}

static void readHead(const uint8_t* in, uint32_t* id, char key[LS_KEY_CHARS + 1u],
                     uint32_t* rev, uint32_t* upd) {
  *id = lsGetU32(in + LS_REC_OFF_ID);
  memcpy(key, in + LS_REC_OFF_KEY, LS_KEY_CHARS);
  key[LS_KEY_CHARS] = '\0';
  *rev = lsGetU32(in + LS_REC_OFF_REV);
  *upd = lsGetU32(in + LS_REC_OFF_UPDATED);
}

// ------------------------------------------------------------
//  Vendor record (hot: 128 B, cold: 770 B)
// ------------------------------------------------------------

LsStatus lsVendorEncode(const LsVendorRec& rec, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_VENDOR_RECORD_BYTES) return LS_ERR_BAD_ARG;
  memset(out, 0, LS_VENDOR_RECORD_BYTES);
  LsW w;
  lsWInit(&w, out, LS_VENDOR_RECORD_BYTES, LS_REC_HEADER_BYTES);
  lsWStr(&w, rec.name, LS_VENDOR_NAME_MAX);
  lsWU32(&w, rec.valid);
  lsWF32(&w, rec.empty_spool_weight);
  if (!w.ok) return LS_ERR_BAD_ARG;
  LsRecHead h = { LS_TYPE_VENDOR, rec.id, rec.ss_key, rec.rev_seq, rec.updated_at };
  lsWriteRecordHeader(out, h);
  lsFinishRecord(out, LS_VENDOR_RECORD_BYTES);
  return LS_OK;
}

LsStatus lsVendorDecode(const uint8_t* in, size_t in_size, LsVendorRec& out) {
  const LsStatus st = lsCheckHeader(in, in_size, LS_TYPE_VENDOR, LS_VENDOR_RECORD_BYTES);
  if (st != LS_OK) return st;
  memset(&out, 0, sizeof(out));
  readHead(in, &out.id, out.ss_key, &out.rev_seq, &out.updated_at);
  LsR r;
  lsRInit(&r, in, LS_VENDOR_RECORD_BYTES, LS_REC_HEADER_BYTES);
  lsRStr(&r, out.name, LS_VENDOR_NAME_MAX);
  out.valid = lsRU32(&r);
  out.empty_spool_weight = lsRF32(&r);
  return r.ok ? LS_OK : LS_ERR_CORRUPT;
}

LsStatus lsVendorColdEncode(const LsVendorRec& rec, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_VENDOR_COLD_BYTES) return LS_ERR_BAD_ARG;
  memset(out, 0, LS_VENDOR_COLD_BYTES);
  LsW w;
  lsWInit(&w, out, LS_VENDOR_COLD_BYTES, 0);
  lsWStr(&w, rec.external_id, LS_VENDOR_EXTID_MAX);
  lsExtraWrite(&w, rec.extra);
  return w.ok ? LS_OK : LS_ERR_BAD_ARG;
}

LsStatus lsVendorColdDecode(const uint8_t* in, size_t in_size, LsVendorRec& out) {
  if (!in || in_size < LS_VENDOR_COLD_BYTES) return LS_ERR_BAD_ARG;
  LsR r;
  lsRInit(&r, in, LS_VENDOR_COLD_BYTES, 0);
  lsRStr(&r, out.external_id, LS_VENDOR_EXTID_MAX);
  lsExtraRead(&r, out.extra);
  return r.ok ? LS_OK : LS_ERR_CORRUPT;
}

// ------------------------------------------------------------
//  Filament record (hot: 256 B, cold: 966 B)
// ------------------------------------------------------------

LsStatus lsFilamentEncode(const LsFilamentRec& rec, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_FILAMENT_RECORD_BYTES) return LS_ERR_BAD_ARG;
  memset(out, 0, LS_FILAMENT_RECORD_BYTES);
  LsW w;
  lsWInit(&w, out, LS_FILAMENT_RECORD_BYTES, LS_REC_HEADER_BYTES);
  lsWStr(&w, rec.material, LS_FIL_MATERIAL_MAX);
  lsWStr(&w, rec.name, LS_FIL_NAME_MAX);
  lsWStr(&w, rec.color_hex, LS_FIL_COLOR_MAX);
  lsWStr(&w, rec.multi_color_direction, LS_FIL_DIRECTION_MAX);
  lsWU32(&w, rec.vendor_id);
  lsWF32(&w, rec.density);
  lsWF32(&w, rec.diameter);
  lsWF32(&w, rec.weight);
  lsWF32(&w, rec.spool_weight);
  lsWI16(&w, rec.extruder_temp);
  lsWI16(&w, rec.bed_temp);
  lsWU32(&w, rec.valid);
  if (!w.ok) return LS_ERR_BAD_ARG;
  LsRecHead h = { LS_TYPE_FILAMENT, rec.id, rec.ss_key, rec.rev_seq, rec.updated_at };
  lsWriteRecordHeader(out, h);
  lsFinishRecord(out, LS_FILAMENT_RECORD_BYTES);
  return LS_OK;
}

LsStatus lsFilamentDecode(const uint8_t* in, size_t in_size, LsFilamentRec& out) {
  const LsStatus st = lsCheckHeader(in, in_size, LS_TYPE_FILAMENT, LS_FILAMENT_RECORD_BYTES);
  if (st != LS_OK) return st;
  memset(&out, 0, sizeof(out));
  readHead(in, &out.id, out.ss_key, &out.rev_seq, &out.updated_at);
  LsR r;
  lsRInit(&r, in, LS_FILAMENT_RECORD_BYTES, LS_REC_HEADER_BYTES);
  lsRStr(&r, out.material, LS_FIL_MATERIAL_MAX);
  lsRStr(&r, out.name, LS_FIL_NAME_MAX);
  lsRStr(&r, out.color_hex, LS_FIL_COLOR_MAX);
  lsRStr(&r, out.multi_color_direction, LS_FIL_DIRECTION_MAX);
  out.vendor_id = lsRU32(&r);
  out.density = lsRF32(&r);
  out.diameter = lsRF32(&r);
  out.weight = lsRF32(&r);
  out.spool_weight = lsRF32(&r);
  out.extruder_temp = lsRI16(&r);
  out.bed_temp = lsRI16(&r);
  out.valid = lsRU32(&r);
  return r.ok ? LS_OK : LS_ERR_CORRUPT;
}

LsStatus lsFilamentColdEncode(const LsFilamentRec& rec, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_FILAMENT_COLD_BYTES) return LS_ERR_BAD_ARG;
  memset(out, 0, LS_FILAMENT_COLD_BYTES);
  LsW w;
  lsWInit(&w, out, LS_FILAMENT_COLD_BYTES, 0);
  lsWStr(&w, rec.article_number, LS_FIL_ARTICLE_MAX);
  lsWStr(&w, rec.external_id, LS_FIL_EXTID_MAX);
  lsWStr(&w, rec.multi_color_hexes, LS_FIL_MULTI_MAX);
  lsWF32(&w, rec.price);
  lsExtraWrite(&w, rec.extra);
  return w.ok ? LS_OK : LS_ERR_BAD_ARG;
}

LsStatus lsFilamentColdDecode(const uint8_t* in, size_t in_size, LsFilamentRec& out) {
  if (!in || in_size < LS_FILAMENT_COLD_BYTES) return LS_ERR_BAD_ARG;
  LsR r;
  lsRInit(&r, in, LS_FILAMENT_COLD_BYTES, 0);
  lsRStr(&r, out.article_number, LS_FIL_ARTICLE_MAX);
  lsRStr(&r, out.external_id, LS_FIL_EXTID_MAX);
  lsRStr(&r, out.multi_color_hexes, LS_FIL_MULTI_MAX);
  out.price = lsRF32(&r);
  lsExtraRead(&r, out.extra);
  return r.ok ? LS_OK : LS_ERR_CORRUPT;
}

// ------------------------------------------------------------
//  Spool record (hot: 128 B, cold: 647 B)
// ------------------------------------------------------------

LsStatus lsSpoolEncode(const LsSpoolRec& rec, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_SPOOL_RECORD_BYTES) return LS_ERR_BAD_ARG;
  memset(out, 0, LS_SPOOL_RECORD_BYTES);
  LsW w;
  lsWInit(&w, out, LS_SPOOL_RECORD_BYTES, LS_REC_HEADER_BYTES);
  lsWU32(&w, rec.filament_id);
  lsWF32(&w, rec.used_weight);
  lsWF32(&w, rec.initial_weight);
  lsWF32(&w, rec.spool_weight);
  lsWU32(&w, rec.registered);
  lsWU32(&w, rec.first_used);
  lsWU32(&w, rec.last_used);
  lsWU8(&w, rec.archived ? 1 : 0);
  lsWU8(&w, 0);
  lsWU16(&w, 0);
  lsWU32(&w, rec.valid);
  lsWStr(&w, rec.location, LS_SPOOL_LOCATION_MAX);
  if (!w.ok) return LS_ERR_BAD_ARG;
  LsRecHead h = { LS_TYPE_SPOOL, rec.id, rec.ss_key, rec.rev_seq, rec.updated_at };
  lsWriteRecordHeader(out, h);
  lsFinishRecord(out, LS_SPOOL_RECORD_BYTES);
  return LS_OK;
}

LsStatus lsSpoolDecode(const uint8_t* in, size_t in_size, LsSpoolRec& out) {
  const LsStatus st = lsCheckHeader(in, in_size, LS_TYPE_SPOOL, LS_SPOOL_RECORD_BYTES);
  if (st != LS_OK) return st;
  memset(&out, 0, sizeof(out));
  readHead(in, &out.id, out.ss_key, &out.rev_seq, &out.updated_at);
  LsR r;
  lsRInit(&r, in, LS_SPOOL_RECORD_BYTES, LS_REC_HEADER_BYTES);
  out.filament_id = lsRU32(&r);
  out.used_weight = lsRF32(&r);
  out.initial_weight = lsRF32(&r);
  out.spool_weight = lsRF32(&r);
  out.registered = lsRU32(&r);
  out.first_used = lsRU32(&r);
  out.last_used = lsRU32(&r);
  out.archived = lsRU8(&r) ? 1 : 0;
  (void)lsRU8(&r);
  (void)lsRU16(&r);
  out.valid = lsRU32(&r);
  lsRStr(&r, out.location, LS_SPOOL_LOCATION_MAX);
  return r.ok ? LS_OK : LS_ERR_CORRUPT;
}

LsStatus lsSpoolColdEncode(const LsSpoolRec& rec, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_SPOOL_COLD_BYTES) return LS_ERR_BAD_ARG;
  memset(out, 0, LS_SPOOL_COLD_BYTES);
  LsW w;
  lsWInit(&w, out, LS_SPOOL_COLD_BYTES, 0);
  lsWStr(&w, rec.lot_nr, LS_SPOOL_LOT_MAX);
  lsWF32(&w, rec.price);
  const uint8_t oc = rec.old_id_count > LS_MAX_OLD_IDS ? (uint8_t)LS_MAX_OLD_IDS : rec.old_id_count;
  lsWU8(&w, oc);
  for (uint8_t i = 0; i < oc; i++) lsWU32(&w, rec.old_ids[i]);
  lsExtraWrite(&w, rec.extra);
  return w.ok ? LS_OK : LS_ERR_BAD_ARG;
}

LsStatus lsSpoolColdDecode(const uint8_t* in, size_t in_size, LsSpoolRec& out) {
  if (!in || in_size < LS_SPOOL_COLD_BYTES) return LS_ERR_BAD_ARG;
  LsR r;
  lsRInit(&r, in, LS_SPOOL_COLD_BYTES, 0);
  lsRStr(&r, out.lot_nr, LS_SPOOL_LOT_MAX);
  out.price = lsRF32(&r);
  out.old_id_count = lsRU8(&r);
  if (out.old_id_count > LS_MAX_OLD_IDS) return LS_ERR_CORRUPT;
  for (uint8_t i = 0; i < out.old_id_count; i++) out.old_ids[i] = lsRU32(&r);
  lsExtraRead(&r, out.extra);
  return r.ok ? LS_OK : LS_ERR_CORRUPT;
}

// ------------------------------------------------------------
//  Field definition record (hot: 128 B)
// ------------------------------------------------------------

LsStatus lsFieldDefEncode(const LsFieldDef& rec, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_FIELD_DEF_RECORD_BYTES) return LS_ERR_BAD_ARG;
  memset(out, 0, LS_FIELD_DEF_RECORD_BYTES);
  LsW w;
  lsWInit(&w, out, LS_FIELD_DEF_RECORD_BYTES, LS_REC_HEADER_BYTES);
  lsWU8(&w, rec.target);
  lsWU8(&w, rec.field_type);
  lsWU8(&w, rec.multi_choice ? 1 : 0);
  lsWU8(&w, rec.entity_type ? rec.entity_type : rec.target);
  lsWI16(&w, rec.order);
  lsWStr(&w, rec.key, LS_FIELDDEF_KEY_MAX);
  lsWStr(&w, rec.name, LS_FIELDDEF_NAME_MAX);
  lsWStr(&w, rec.default_value, LS_FIELDDEF_DEFAULT_MAX);
  lsWStr(&w, rec.unit, LS_FIELDDEF_UNIT_MAX);
  if (!w.ok) return LS_ERR_BAD_ARG;
  LsRecHead h = { LS_TYPE_FIELD_DEF, rec.id, "", rec.rev_seq, rec.updated_at };
  lsWriteRecordHeader(out, h);
  lsFinishRecord(out, LS_FIELD_DEF_RECORD_BYTES);
  return LS_OK;
}

LsStatus lsFieldDefDecode(const uint8_t* in, size_t in_size, LsFieldDef& out) {
  const LsStatus st = lsCheckHeader(in, in_size, LS_TYPE_FIELD_DEF, LS_FIELD_DEF_RECORD_BYTES);
  if (st != LS_OK) return st;
  memset(&out, 0, sizeof(out));
  out.id = lsGetU32(in + LS_REC_OFF_ID);
  out.rev_seq = lsGetU32(in + LS_REC_OFF_REV);
  out.updated_at = lsGetU32(in + LS_REC_OFF_UPDATED);
  LsR r;
  lsRInit(&r, in, LS_FIELD_DEF_RECORD_BYTES, LS_REC_HEADER_BYTES);
  out.target = lsRU8(&r);
  out.field_type = lsRU8(&r);
  out.multi_choice = lsRU8(&r) ? 1 : 0;
  out.entity_type = lsRU8(&r);
  out.order = lsRI16(&r);
  lsRStr(&r, out.key, LS_FIELDDEF_KEY_MAX);
  lsRStr(&r, out.name, LS_FIELDDEF_NAME_MAX);
  lsRStr(&r, out.default_value, LS_FIELDDEF_DEFAULT_MAX);
  lsRStr(&r, out.unit, LS_FIELDDEF_UNIT_MAX);
  return r.ok ? LS_OK : LS_ERR_CORRUPT;
}
