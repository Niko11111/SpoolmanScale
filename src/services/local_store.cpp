#include "services/local_store.h"

#include <string.h>

#include "services/local_store_internal.h"
#include "services/local_store_tags.inc"

// ------------------------------------------------------------
//  Store basics
// ------------------------------------------------------------

void lsStoreInit(LsStore* s, const char* inventory_id, uint32_t start_seq) {
  if (!s) return;
  memset(s, 0, sizeof(*s));
  if (inventory_id) lsUtf8Copy(s->inventory_id, sizeof(s->inventory_id), inventory_id);
  s->seq = start_seq;
  s->spool_number_max = 0;
}

uint32_t lsStoreNextSeq(LsStore* s) {
  if (!s) return 0;
  s->seq++;
  if (s->seq == 0) s->seq = 1;
  return s->seq;
}

uint32_t lsStoreNextSpoolNumber(LsStore* s) {
  if (!s) return 0;
  s->spool_number_max++;
  if (s->spool_number_max == 0) s->spool_number_max = 1;
  return s->spool_number_max;
}

void lsStoreNoteSpoolNumber(LsStore* s, uint32_t number) {
  if (s && number > s->spool_number_max) s->spool_number_max = number;
}

static int freeSlot(const uint8_t* base, size_t rec_size, uint32_t max) {
  for (uint32_t i = 0; i < max; i++) {
    if (lsRecordEmpty(base + (size_t)i * rec_size)) return (int)i;
  }
  return -1;
}

static bool keyUsedIn(const uint8_t* base, size_t rec_size, uint32_t max, const char* key) {
  char k[LS_KEY_CHARS + 1u];
  for (uint32_t i = 0; i < max; i++) {
    const uint8_t* rec = base + (size_t)i * rec_size;
    if (lsRecordEmpty(rec)) continue;
    lsRecordKey(rec, k);
    if (strncmp(k, key, LS_KEY_CHARS) == 0) return true;
  }
  return false;
}

bool lsStoreKeyTaken(const LsStore* s, const char* key) {
  if (!s || !key || strlen(key) != LS_KEY_CHARS) return false;
  return keyUsedIn(&s->vendors[0][0], LS_VENDOR_RECORD_BYTES, LS_MAX_VENDORS, key) ||
         keyUsedIn(&s->filaments[0][0], LS_FILAMENT_RECORD_BYTES, LS_MAX_FILAMENTS, key) ||
         keyUsedIn(&s->spools[0][0], LS_SPOOL_RECORD_BYTES, LS_MAX_ACTIVE_SPOOLS, key);
}

// ------------------------------------------------------------
//  Adding records
// ------------------------------------------------------------

LsStatus lsStoreAddVendor(LsStore* s, const LsVendorRec& rec) {
  if (!s || !lsKeyValid(rec.ss_key)) return LS_ERR_BAD_ARG;
  if (lsStoreFindVendorById(s, rec.id) >= 0) return LS_ERR_DUPLICATE;
  if (lsStoreKeyTaken(s, rec.ss_key)) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->vendors[0][0], LS_VENDOR_RECORD_BYTES, LS_MAX_VENDORS);
  if (slot < 0) return LS_ERR_LIMIT;
  return lsVendorEncode(rec, s->vendors[slot], LS_VENDOR_RECORD_BYTES);
}

LsStatus lsStoreAddFilament(LsStore* s, const LsFilamentRec& rec) {
  if (!s || !lsKeyValid(rec.ss_key)) return LS_ERR_BAD_ARG;
  if (lsStoreFindFilamentById(s, rec.id) >= 0) return LS_ERR_DUPLICATE;
  if (lsStoreKeyTaken(s, rec.ss_key)) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->filaments[0][0], LS_FILAMENT_RECORD_BYTES, LS_MAX_FILAMENTS);
  if (slot < 0) return LS_ERR_LIMIT;
  return lsFilamentEncode(rec, s->filaments[slot], LS_FILAMENT_RECORD_BYTES);
}

LsStatus lsStoreAddSpool(LsStore* s, const LsSpoolRec& rec) {
  if (!s || !lsKeyValid(rec.ss_key)) return LS_ERR_BAD_ARG;
  if (lsStoreFindSpoolById(s, rec.id) >= 0) return LS_ERR_DUPLICATE;
  if (lsStoreKeyTaken(s, rec.ss_key)) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->spools[0][0], LS_SPOOL_RECORD_BYTES, LS_MAX_ACTIVE_SPOOLS);
  if (slot < 0) return LS_ERR_LIMIT;  // LS-09: 400 active spools
  const LsStatus st = lsSpoolEncode(rec, s->spools[slot], LS_SPOOL_RECORD_BYTES);
  if (st == LS_OK) {
    lsStoreNoteSpoolNumber(s, rec.id);
    lsStoreTagSeedLegacy(s, LS_TYPE_SPOOL, rec.id, rec);
  }
  return st;
}

LsStatus lsStoreAddFieldDef(LsStore* s, const LsFieldDef& rec) {
  if (!s || !rec.key[0]) return LS_ERR_BAD_ARG;
  if (lsStoreFindFieldDef(s, rec.target, rec.key) >= 0) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->field_defs[0][0], LS_FIELD_DEF_RECORD_BYTES, LS_MAX_FIELD_DEFS);
  if (slot < 0) return LS_ERR_LIMIT;
  const LsStatus st = lsFieldDefEncode(rec, s->field_defs[slot], LS_FIELD_DEF_RECORD_BYTES);
  if (st == LS_OK) {
    lsUtf8Copy(s->field_choices[slot], LS_FIELDDEF_CHOICES_MAX, rec.choices);
  }
  return st;
}

// ------------------------------------------------------------
//  Finding and reading records
// ------------------------------------------------------------

static int findById(const uint8_t* base, size_t rec_size, uint32_t max, uint32_t id) {
  for (uint32_t i = 0; i < max; i++) {
    const uint8_t* rec = base + (size_t)i * rec_size;
    if (!lsRecordEmpty(rec) && lsRecordId(rec) == id) return (int)i;
  }
  return -1;
}

int lsStoreFindSpoolById(const LsStore* s, uint32_t id) {
  return s ? findById(&s->spools[0][0], LS_SPOOL_RECORD_BYTES, LS_MAX_ACTIVE_SPOOLS, id) : -1;
}

int lsStoreFindVendorById(const LsStore* s, uint32_t id) {
  return s ? findById(&s->vendors[0][0], LS_VENDOR_RECORD_BYTES, LS_MAX_VENDORS, id) : -1;
}

int lsStoreFindFilamentById(const LsStore* s, uint32_t id) {
  return s ? findById(&s->filaments[0][0], LS_FILAMENT_RECORD_BYTES, LS_MAX_FILAMENTS, id) : -1;
}

int lsStoreFindSpoolByNumber(const LsStore* s, uint32_t number) {
  return lsStoreFindSpoolById(s, number);
}

int lsStoreFindSpoolByTag(const LsStore* s, const char* uid) {
  if (!s) return -1;
  uint8_t type = 0; uint32_t id = 0;
  if (!lsStoreTagOwner(s, uid, &type, &id) || type != LS_TYPE_SPOOL) return -1;
  return lsStoreFindSpoolById(s, id);
}

int lsStoreFindFieldDef(const LsStore* s, uint8_t target, const char* key) {
  if (!s || !key) return -1;
  for (uint32_t i = 0; i < LS_MAX_FIELD_DEFS; i++) {
    const uint8_t* rec = s->field_defs[i];
    if (lsRecordEmpty(rec)) continue;
    LsFieldDef fd;
    if (lsFieldDefDecode(rec, LS_FIELD_DEF_RECORD_BYTES, fd) != LS_OK) continue;
    if (fd.target == target && strcmp(fd.key, key) == 0) return (int)i;
  }
  return -1;
}

int lsStoreFindFieldDefById(const LsStore* s, uint32_t id) {
  if (!s) return -1;
  for (uint32_t i = 0; i < LS_MAX_FIELD_DEFS; i++) {
    const uint8_t* rec = s->field_defs[i];
    if (!lsRecordEmpty(rec) && lsRecordId(rec) == id) return (int)i;
  }
  return -1;
}

static void fillLegacyTags(const LsStore* s, LsSpoolRec& out) {
  out.tag_count = 0;
  memset(out.tags, 0, sizeof(out.tags));
  uint16_t n = 0;
  for (uint32_t i = 0; i < LS_MAX_TAGS && n < LS_MAX_TAGS_PER_SPOOL; i++) {
    const LsTagSlot* t = &s->tags[i];
    if (!t->uid_len || t->owner_type != LS_TYPE_SPOOL || t->owner_id != out.id) continue;
    lsUidUnpack(t->uid, t->uid_len, out.tags[n].uid, sizeof(out.tags[n].uid));
    out.tags[n].format = strcmp(s->tag_formats[i], "bambu") == 0 ? LS_TAGFMT_BAMBU : LS_TAGFMT_NTAG;
    n++;
  }
  out.tag_count = (uint8_t)n;
}

LsStatus lsStoreGetSpool(const LsStore* s, int slot, LsSpoolRec& out) {
  if (!s || slot < 0 || (uint32_t)slot >= LS_MAX_ACTIVE_SPOOLS) return LS_ERR_BAD_ARG;
  const LsStatus st = lsSpoolDecode(s->spools[slot], LS_SPOOL_RECORD_BYTES, out);
  if (st == LS_OK) fillLegacyTags(s, out);
  return st;
}

LsStatus lsStoreGetFilament(const LsStore* s, int slot, LsFilamentRec& out) {
  if (!s || slot < 0 || (uint32_t)slot >= LS_MAX_FILAMENTS) return LS_ERR_BAD_ARG;
  return lsFilamentDecode(s->filaments[slot], LS_FILAMENT_RECORD_BYTES, out);
}

LsStatus lsStoreGetVendor(const LsStore* s, int slot, LsVendorRec& out) {
  if (!s || slot < 0 || (uint32_t)slot >= LS_MAX_VENDORS) return LS_ERR_BAD_ARG;
  return lsVendorDecode(s->vendors[slot], LS_VENDOR_RECORD_BYTES, out);
}

LsStatus lsStoreGetFieldDef(const LsStore* s, int slot, LsFieldDef& out) {
  if (!s || slot < 0 || (uint32_t)slot >= LS_MAX_FIELD_DEFS) return LS_ERR_BAD_ARG;
  const LsStatus st = lsFieldDefDecode(s->field_defs[slot], LS_FIELD_DEF_RECORD_BYTES, out);
  if (st == LS_OK) lsUtf8Copy(out.choices, sizeof(out.choices), s->field_choices[slot]);
  return st;
}

LsStatus lsStoreFindSpoolRec(const LsStore* s, uint32_t id, LsSpoolRec& out) {
  const int slot = lsStoreFindSpoolById(s, id);
  if (slot < 0) return LS_ERR_NOT_FOUND;
  return lsStoreGetSpool(s, slot, out);
}

#include "services/local_store_apply.inc"


// ------------------------------------------------------------
//  Flash ring buffer (N-03)
// ------------------------------------------------------------

struct LsSectorInfo {
  bool header_ok;
  uint32_t header_seq;
  uint32_t entry_count;
  uint32_t end_off;
  bool unreleased;
};

static const uint8_t* sectorPtr(const LsFlashBuffer* b, uint32_t idx) {
  return b->mem + (size_t)idx * LS_FLASH_SECTOR_BYTES;
}

static void sectorScan(const uint8_t* sec, uint32_t released_seq, LsSectorInfo* info) {
  memset(info, 0, sizeof(*info));
  info->header_ok = lsGetU32(sec) == LS_SECTOR_MAGIC && sec[LS_SEC_OFF_VERSION] == LS_FORMAT_VERSION &&
                    lsGetU32(sec + LS_SEC_OFF_CRC) == lsCrc32(sec, LS_SEC_OFF_CRC);
  info->header_seq = lsGetU32(sec + LS_SEC_OFF_SEQ);
  uint32_t pos = LS_FLASH_SECTOR_HEADER_BYTES;
  while (pos + LS_ENTRY_OVERHEAD <= LS_FLASH_SECTOR_BYTES) {
    LsEntryView v;
    size_t consumed = 0;
    if (lsEntryDecode(sec + pos, LS_FLASH_SECTOR_BYTES - pos, v, &consumed) != LS_OK) break;
    info->entry_count++;
    if (v.seq > released_seq) info->unreleased = true;
    pos += (uint32_t)consumed;
  }
  info->end_off = pos;
}

static void sectorWriteHeader(uint8_t* sec, uint32_t seq) {
  memset(sec, 0xFF, LS_FLASH_SECTOR_BYTES);
  lsPutU32(sec + LS_SEC_OFF_MAGIC, LS_SECTOR_MAGIC);
  sec[LS_SEC_OFF_VERSION] = LS_FORMAT_VERSION;
  sec[LS_SEC_OFF_VERSION + 1] = 0;
  sec[LS_SEC_OFF_VERSION + 2] = 0;
  sec[LS_SEC_OFF_VERSION + 3] = 0;
  lsPutU32(sec + LS_SEC_OFF_SEQ, seq);
  lsPutU32(sec + LS_SEC_OFF_CRC, lsCrc32(sec, LS_SEC_OFF_CRC));
}

void lsFlashEraseAll(LsFlashBuffer* b, uint8_t* mem) {
  if (!b) return;
  memset(b, 0, sizeof(*b));
  b->mem = mem;
  if (!mem) return;
  memset(mem, 0xFF, LS_FLASH_BUFFER_BYTES);
  b->write_sector = 0;
  b->write_off = LS_FLASH_SECTOR_HEADER_BYTES;
  b->next_sector_seq = 1;
  b->released_seq = 0;
  b->started = 0;
}

LsStatus lsFlashResume(LsFlashBuffer* b, uint8_t* mem) {
  if (!b || !mem) return LS_ERR_BAD_ARG;
  memset(b, 0, sizeof(*b));
  b->mem = mem;
  int best = -1;
  uint32_t best_seq = 0;
  for (uint32_t i = 0; i < LS_FLASH_SECTORS; i++) {
    LsSectorInfo info;
    sectorScan(sectorPtr(b, i), 0, &info);
    if (!info.header_ok) continue;
    if (best < 0 || info.header_seq > best_seq) {
      best = (int)i;
      best_seq = info.header_seq;
    }
  }
  if (best < 0) {
    sectorWriteHeader(mem, 1);
    b->write_sector = 0;
    b->write_off = LS_FLASH_SECTOR_HEADER_BYTES;
    b->next_sector_seq = 2;
    b->released_seq = 0;
    b->started = 1;
    return LS_OK;
  }
  LsSectorInfo info;
  sectorScan(sectorPtr(b, (uint32_t)best), 0, &info);
  b->write_sector = (uint32_t)best;
  b->write_off = info.end_off;
  b->next_sector_seq = best_seq + 1;
  b->released_seq = 0;
  b->started = 1;
  return LS_OK;
}

LsStatus lsFlashAppend(LsFlashBuffer* b, const uint8_t* entry, size_t len) {
  if (!b || !b->mem || !entry) return LS_ERR_BAD_ARG;
  if (len < LS_ENTRY_OVERHEAD || len > LS_FLASH_SECTOR_BYTES - LS_FLASH_SECTOR_HEADER_BYTES)
    return LS_ERR_FULL;
  if (!b->started) {
    sectorWriteHeader(b->mem + (size_t)b->write_sector * LS_FLASH_SECTOR_BYTES, b->next_sector_seq++);
    b->write_off = LS_FLASH_SECTOR_HEADER_BYTES;
    b->started = 1;
  }
  if ((size_t)b->write_off + len > LS_FLASH_SECTOR_BYTES) {
    const uint32_t next = (b->write_sector + 1u) % LS_FLASH_SECTORS;
    LsSectorInfo info;
    sectorScan(sectorPtr(b, next), b->released_seq, &info);
    if (info.unreleased) return LS_ERR_FULL;  // LS-05: next sector holds unreleased entries
    sectorWriteHeader(b->mem + (size_t)next * LS_FLASH_SECTOR_BYTES, b->next_sector_seq++);
    b->write_sector = next;
    b->write_off = LS_FLASH_SECTOR_HEADER_BYTES;
  }
  memcpy(b->mem + (size_t)b->write_sector * LS_FLASH_SECTOR_BYTES + b->write_off, entry, len);
  b->write_off += (uint32_t)len;
  return LS_OK;
}

LsStatus lsFlashRelease(LsFlashBuffer* b, uint32_t upto_seq) {
  if (!b) return LS_ERR_BAD_ARG;
  if (upto_seq > b->released_seq) b->released_seq = upto_seq;
  return LS_OK;
}

uint32_t lsFlashCollect(const LsFlashBuffer* b, LsFlashEntryRef* out, uint32_t max) {
  if (!b || !b->mem) return 0;
  uint32_t written = 0;
  bool have_last = false;
  uint32_t last_seq = 0;
  for (;;) {
    int best = -1;
    uint32_t best_seq = 0;
    for (uint32_t i = 0; i < LS_FLASH_SECTORS; i++) {
      const uint8_t* sec = sectorPtr(b, i);
      if (lsGetU32(sec) != LS_SECTOR_MAGIC || sec[LS_SEC_OFF_VERSION] != LS_FORMAT_VERSION ||
          lsGetU32(sec + LS_SEC_OFF_CRC) != lsCrc32(sec, LS_SEC_OFF_CRC)) continue;
      const uint32_t seq = lsGetU32(sec + LS_SEC_OFF_SEQ);
      if (have_last && seq <= last_seq) continue;
      if (best < 0 || seq < best_seq) { best = (int)i; best_seq = seq; }
    }
    if (best < 0) break;
    const uint8_t* sec = sectorPtr(b, (uint32_t)best);
    uint32_t pos = LS_FLASH_SECTOR_HEADER_BYTES;
    while (pos + LS_ENTRY_OVERHEAD <= LS_FLASH_SECTOR_BYTES) {
      LsEntryView v;
      size_t consumed = 0;
      if (lsEntryDecode(sec + pos, LS_FLASH_SECTOR_BYTES - pos, v, &consumed) != LS_OK) break;
      if (written < max) {
        out[written].data = sec + pos;
        out[written].len = (uint32_t)consumed;
        written++;
      }
      pos += (uint32_t)consumed;
    }
    have_last = true;
    last_seq = best_seq;
  }
  return written;
}
