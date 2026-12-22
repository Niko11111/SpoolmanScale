#include "services/local_store.h"

#include <string.h>

#include "services/local_store_internal.h"

// ------------------------------------------------------------
//  Flash buffer entry
// ------------------------------------------------------------

size_t lsEntryEncode(const LsEntryView& view, uint8_t* out, size_t out_size) {
  if (!out || (!view.payload && view.payload_len)) return 0;
  const size_t total = LS_ENTRY_OVERHEAD + (size_t)view.payload_len;
  if (out_size < total) return 0;
  lsPutU32(out, LS_ENTRY_MAGIC);
  out[4] = LS_FORMAT_VERSION;
  out[5] = view.type;
  lsPutU16(out + 6, view.payload_len);
  lsPutU32(out + 8, view.seq);
  memset(out + 12, 0, LS_INV_ID_CHARS);
  for (size_t i = 0; i < LS_INV_ID_CHARS && view.inventory_id[i]; i++)
    out[12 + i] = (uint8_t)view.inventory_id[i];
  if (view.payload_len) memcpy(out + LS_ENTRY_HEADER_BYTES, view.payload, view.payload_len);
  const uint32_t crc = lsCrc32(out, LS_ENTRY_HEADER_BYTES + view.payload_len);
  lsPutU32(out + LS_ENTRY_HEADER_BYTES + view.payload_len, crc);
  return total;
}

LsStatus lsEntryDecode(const uint8_t* in, size_t len, LsEntryView& out, size_t* consumed) {
  if (!in || len < LS_ENTRY_OVERHEAD) return LS_ERR_BAD_ARG;
  if (lsGetU32(in) != LS_ENTRY_MAGIC) return LS_ERR_CORRUPT;
  const uint8_t ver = in[4];
  if (ver > LS_FORMAT_VERSION) return LS_ERR_FORMAT_NEWER;
  if (ver < LS_FORMAT_VERSION) return LS_ERR_FORMAT_OLD;
  const uint16_t plen = lsGetU16(in + 6);
  const size_t total = LS_ENTRY_OVERHEAD + (size_t)plen;
  if (len < total) return LS_ERR_CORRUPT;
  const uint32_t stored = lsGetU32(in + LS_ENTRY_HEADER_BYTES + plen);
  const uint32_t calc = lsCrc32(in, LS_ENTRY_HEADER_BYTES + plen);
  if (stored != calc) return LS_ERR_CORRUPT;
  memset(&out, 0, sizeof(out));
  out.type = in[5];
  out.seq = lsGetU32(in + 8);
  memcpy(out.inventory_id, in + 12, LS_INV_ID_CHARS);
  out.inventory_id[LS_INV_ID_CHARS] = '\0';
  out.payload = in + LS_ENTRY_HEADER_BYTES;
  out.payload_len = plen;
  if (consumed) *consumed = total;
  return LS_OK;
}

// ------------------------------------------------------------
//  Patch payload builder (LS_ENTRY_FIELDS)
//  Layout: target u8, id u32, count u16, then [fid u8][0 u8][len u16][value]
// ------------------------------------------------------------

struct LsPatchW {
  uint8_t* out;
  size_t cap;
  size_t pos;
  uint16_t count;
  bool ok;
};

static void patchBegin(LsPatchW* p, uint8_t* out, size_t cap, uint8_t target, uint32_t id) {
  p->out = out;
  p->cap = cap;
  p->pos = 0;
  p->count = 0;
  p->ok = (out != nullptr && cap >= 7);
  if (!p->ok) return;
  out[0] = target;
  lsPutU32(out + 1, id);
  lsPutU16(out + 5, 0);
  p->pos = 7;
}

static void patchRaw(LsPatchW* p, uint8_t fid, const void* data, uint16_t len) {
  if (!p->ok || p->pos + 4 + len > p->cap) { p->ok = false; return; }
  p->out[p->pos++] = fid;
  p->out[p->pos++] = 0;
  lsPutU16(p->out + p->pos, len);
  p->pos += 2;
  if (len) memcpy(p->out + p->pos, data, len);
  p->pos += len;
  p->count++;
}

static void patchU32(LsPatchW* p, uint8_t fid, uint32_t v) {
  uint8_t b[4];
  lsPutU32(b, v);
  patchRaw(p, fid, b, 4);
}

static void patchI16(LsPatchW* p, uint8_t fid, int16_t v) {
  uint8_t b[2];
  lsPutU16(b, (uint16_t)v);
  patchRaw(p, fid, b, 2);
}

static void patchF32(LsPatchW* p, uint8_t fid, float v) {
  uint32_t u;
  memcpy(&u, &v, sizeof(u));
  patchU32(p, fid, u);
}

static void patchU8(LsPatchW* p, uint8_t fid, uint8_t v) {
  patchRaw(p, fid, &v, 1);
}

static void patchStrIfDiff(LsPatchW* p, uint8_t fid, const char* a, const char* b) {
  if (strcmp(a, b) == 0) return;
  const size_t n = strlen(b);
  patchRaw(p, fid, b, (uint16_t)n);
}

static bool patchU32IfDiff(LsPatchW* p, uint8_t fid, uint32_t a, uint32_t b) {
  if (a == b) return false;
  patchU32(p, fid, b);
  return true;
}

static void patchF32IfDiff(LsPatchW* p, uint8_t fid, float a, float b) {
  if (memcmp(&a, &b, sizeof(float)) == 0) return;
  patchF32(p, fid, b);
}

static bool fdiff(float a, float b) { return memcmp(&a, &b, sizeof(float)) != 0; }

static bool patchEnd(LsPatchW* p, size_t* out_len) {
  if (!p->ok) return false;
  lsPutU16(p->out + 5, p->count);
  if (out_len) *out_len = p->pos;
  return true;
}

bool lsPatchEncodeVendor(const LsVendorRec& before, const LsVendorRec& after,
                         uint8_t* out, size_t out_size, size_t* out_len) {
  LsPatchW p;
  patchBegin(&p, out, out_size, LS_TYPE_VENDOR, after.id);
  patchU32IfDiff(&p, LS_FID_UPDATED_AT, before.updated_at, after.updated_at);
  patchStrIfDiff(&p, LS_FID_NAME, before.name, after.name);
  patchU32IfDiff(&p, LS_FID_VALID, before.valid, after.valid);
  if (fdiff(before.empty_spool_weight, after.empty_spool_weight))
    patchF32(&p, LS_FID_EMPTY_SPOOL_WEIGHT, after.empty_spool_weight);
  return patchEnd(&p, out_len);
}

bool lsPatchEncodeFilament(const LsFilamentRec& before, const LsFilamentRec& after,
                           uint8_t* out, size_t out_size, size_t* out_len) {
  LsPatchW p;
  patchBegin(&p, out, out_size, LS_TYPE_FILAMENT, after.id);
  patchU32IfDiff(&p, LS_FID_UPDATED_AT, before.updated_at, after.updated_at);
  patchStrIfDiff(&p, LS_FID_MATERIAL, before.material, after.material);
  patchStrIfDiff(&p, LS_FID_NAME, before.name, after.name);
  patchStrIfDiff(&p, LS_FID_COLOR_HEX, before.color_hex, after.color_hex);
  patchStrIfDiff(&p, LS_FID_MULTI_COLOR_DIRECTION, before.multi_color_direction, after.multi_color_direction);
  patchU32IfDiff(&p, LS_FID_VALID, before.valid, after.valid);
  patchU32IfDiff(&p, LS_FID_VENDOR_ID, before.vendor_id, after.vendor_id);
  patchF32IfDiff(&p, LS_FID_DENSITY, before.density, after.density);
  patchF32IfDiff(&p, LS_FID_DIAMETER, before.diameter, after.diameter);
  patchF32IfDiff(&p, LS_FID_WEIGHT, before.weight, after.weight);
  patchF32IfDiff(&p, LS_FID_FIL_SPOOL_WEIGHT, before.spool_weight, after.spool_weight);
  if (before.extruder_temp != after.extruder_temp) patchI16(&p, LS_FID_EXTRUDER_TEMP, after.extruder_temp);
  if (before.bed_temp != after.bed_temp) patchI16(&p, LS_FID_BED_TEMP, after.bed_temp);
  return patchEnd(&p, out_len);
}

bool lsPatchEncodeSpool(const LsSpoolRec& before, const LsSpoolRec& after,
                        uint8_t* out, size_t out_size, size_t* out_len) {
  LsPatchW p;
  patchBegin(&p, out, out_size, LS_TYPE_SPOOL, after.id);
  patchU32IfDiff(&p, LS_FID_UPDATED_AT, before.updated_at, after.updated_at);
  patchU32IfDiff(&p, LS_FID_VALID, before.valid, after.valid);
  patchU32IfDiff(&p, LS_FID_FILAMENT_ID, before.filament_id, after.filament_id);
  patchF32IfDiff(&p, LS_FID_USED_WEIGHT, before.used_weight, after.used_weight);
  patchF32IfDiff(&p, LS_FID_INITIAL_WEIGHT, before.initial_weight, after.initial_weight);
  patchF32IfDiff(&p, LS_FID_SPOOL_WEIGHT, before.spool_weight, after.spool_weight);
  patchU32IfDiff(&p, LS_FID_REGISTERED, before.registered, after.registered);
  patchU32IfDiff(&p, LS_FID_FIRST_USED, before.first_used, after.first_used);
  patchU32IfDiff(&p, LS_FID_LAST_USED, before.last_used, after.last_used);
  const uint8_t a0 = before.archived ? 1 : 0, a1 = after.archived ? 1 : 0;
  if (a0 != a1) patchU8(&p, LS_FID_ARCHIVED, a1);
  patchStrIfDiff(&p, LS_FID_LOCATION, before.location, after.location);
  return patchEnd(&p, out_len);
}

size_t lsPayloadDelete(uint8_t target, uint32_t id, uint8_t out[5]) {
  if (!out) return 0;
  out[0] = target;
  lsPutU32(out + 1, id);
  return 5;
}

size_t lsPayloadAck(uint8_t slot, uint32_t ack_seq, uint8_t out[5]) {
  if (!out) return 0;
  out[0] = slot;
  lsPutU32(out + 1, ack_seq);
  return 5;
}

// ------------------------------------------------------------
//  History events (N-08): 32 bytes with CRC and format version
// ------------------------------------------------------------

size_t lsHistoryEncode(const LsHistoryEvent& e, uint8_t out[LS_HISTORY_EVENT_BYTES]) {
  if (!out) return 0;
  memset(out, 0, LS_HISTORY_EVENT_BYTES);
  lsPutU32(out, e.seq);
  lsPutU32(out + 4, e.time);
  for (size_t i = 0; i < LS_KEY_CHARS && e.ss_key[i]; i++) out[8 + i] = (uint8_t)e.ss_key[i];
  out[16] = e.source;
  out[17] = e.kind;
  out[18] = e.field_id;
  out[19] = LS_FORMAT_VERSION;
  uint32_t ub, ua;
  memcpy(&ub, &e.before, sizeof(ub));
  memcpy(&ua, &e.after, sizeof(ua));
  lsPutU32(out + 20, ub);
  lsPutU32(out + 24, ua);
  lsPutU32(out + 28, lsCrc32(out, 28));
  return LS_HISTORY_EVENT_BYTES;
}

LsStatus lsHistoryDecode(const uint8_t* in, size_t len, LsHistoryEvent& out) {
  if (!in || len < LS_HISTORY_EVENT_BYTES) return LS_ERR_BAD_ARG;
  const uint8_t ver = in[19];
  if (ver > LS_FORMAT_VERSION) return LS_ERR_FORMAT_NEWER;
  if (ver < LS_FORMAT_VERSION) return LS_ERR_FORMAT_OLD;
  if (lsGetU32(in + 28) != lsCrc32(in, 28)) return LS_ERR_CORRUPT;
  memset(&out, 0, sizeof(out));
  out.seq = lsGetU32(in);
  out.time = lsGetU32(in + 4);
  memcpy(out.ss_key, in + 8, LS_KEY_CHARS);
  out.ss_key[LS_KEY_CHARS] = '\0';
  out.source = in[16];
  out.kind = in[17];
  out.field_id = in[18];
  const uint32_t ub = lsGetU32(in + 20), ua = lsGetU32(in + 24);
  memcpy(&out.before, &ub, sizeof(out.before));
  memcpy(&out.after, &ua, sizeof(out.after));
  return LS_OK;
}

const char* lsHistoryKindName(uint8_t kind) {
  if (kind == LS_HIST_WEIGH) return "weigh";
  if (kind == LS_HIST_ARCHIVED) return "archived";
  if (kind == LS_HIST_RESTORED) return "restored";
  return "change";
}

void lsHistoryInit(LsHistoryFile* f, uint8_t* mem, uint32_t capacity) {
  if (!f) return;
  f->mem = mem;
  f->capacity = capacity;
  f->used = 0;
  if (mem && capacity) memset(mem, 0, capacity);
}

bool lsHistoryAppend(LsHistoryFile* f, const LsHistoryEvent& e) {
  if (!f || !f->mem) return false;
  if (f->used + LS_HISTORY_EVENT_BYTES > f->capacity) return false;
  uint8_t buf[LS_HISTORY_EVENT_BYTES];
  lsHistoryEncode(e, buf);
  memcpy(f->mem + f->used, buf, LS_HISTORY_EVENT_BYTES);
  f->used += LS_HISTORY_EVENT_BYTES;
  return true;
}

uint32_t lsHistoryCount(const LsHistoryFile* f) {
  return f ? f->used / LS_HISTORY_EVENT_BYTES : 0;
}

bool lsHistoryRead(const LsHistoryFile* f, uint32_t index, LsHistoryEvent& out) {
  if (!f || !f->mem) return false;
  if (index >= lsHistoryCount(f)) return false;
  return lsHistoryDecode(f->mem + (size_t)index * LS_HISTORY_EVENT_BYTES,
                         LS_HISTORY_EVENT_BYTES, out) == LS_OK;
}
