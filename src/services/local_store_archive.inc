// Archive index and archive record (included by local_store.cpp).

static const char TAG_KEY_ALPHABET[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static int keyCharIndex(char c) {
  const char* p = strchr(TAG_KEY_ALPHABET, c);
  return p ? (int)(p - TAG_KEY_ALPHABET) : -1;
}

static uint16_t archiveCrc16(const uint8_t* p, size_t n) {
  uint16_t c = 0xFFFFu;
  for (size_t i = 0; i < n; i++) {
    c ^= (uint16_t)p[i] << 8;
    for (int k = 0; k < 8; k++) c = (c & 0x8000u) ? (uint16_t)((c << 1) ^ 0x1021u) : (uint16_t)(c << 1);
  }
  return c;
}

void lsArchiveIndexEntrySetKey(LsArchiveIndexEntry* e, const char* key) {
  if (!e) return;
  uint64_t bits = 0;
  for (size_t i = 0; i < LS_KEY_CHARS; i++) {
    int idx = key && key[i] ? keyCharIndex(key[i]) : 0;
    if (idx < 0) idx = 0;
    bits = (bits << 5) | (uint64_t)idx;
  }
  for (int i = 0; i < 5; i++) e->key5[i] = (uint8_t)((bits >> (32 - 8 * i)) & 0xFFu);
}

void lsArchiveIndexEntryKey(const LsArchiveIndexEntry* e, char out[LS_KEY_CHARS + 1u]) {
  if (!out) return;
  out[0] = '\0';
  if (!e) return;
  uint64_t bits = 0;
  for (int i = 0; i < 5; i++) bits = (bits << 8) | e->key5[i];
  for (int i = (int)LS_KEY_CHARS - 1; i >= 0; i--) {
    out[i] = TAG_KEY_ALPHABET[bits & 31u];
    bits >>= 5;
  }
  out[LS_KEY_CHARS] = '\0';
}

bool lsArchiveIndexEntryKeyIs(const LsArchiveIndexEntry* e, const char* key) {
  char k[LS_KEY_CHARS + 1u];
  lsArchiveIndexEntryKey(e, k);
  return key && strncmp(k, key, LS_KEY_CHARS) == 0;
}

void lsArchiveIndexSeal(LsArchiveIndexEntry* e) {
  if (!e) return;
  const uint16_t c = archiveCrc16((const uint8_t*)e, offsetof(LsArchiveIndexEntry, seal));
  e->seal[0] = 0xA5;
  e->seal[1] = (uint8_t)(c & 0xFF);
  e->seal[2] = (uint8_t)(c >> 8);
}

bool lsArchiveIndexEntryValid(const LsArchiveIndexEntry* e) {
  if (!e) return false;
  if (e->seal[0] != 0xA5) return false;
  const uint16_t c = archiveCrc16((const uint8_t*)e, offsetof(LsArchiveIndexEntry, seal));
  const uint16_t stored = (uint16_t)(e->seal[1] | ((uint16_t)e->seal[2] << 8));
  return c == stored && e->spool_id != 0;
}

void lsArchiveInit(LsArchiveIndex* a) {
  if (a) memset(a, 0, sizeof(*a));
}

bool lsArchiveKeyTaken(const LsArchiveIndex* a, const char* key) {
  if (!a || !key) return false;
  for (uint32_t i = 0; i < a->count; i++) {
    if (lsArchiveIndexEntryKeyIs(&a->entries[i], key)) return true;
  }
  return false;
}

int lsArchiveFindByNumber(const LsArchiveIndex* a, uint32_t id) {
  if (!a) return -1;
  for (uint32_t i = 0; i < a->count; i++) {
    if (a->entries[i].spool_id == id) return (int)i;
  }
  return -1;
}

int lsArchiveFindByTag(const LsStore* store, const LsArchiveIndex* a, const char* uid) {
  if (!store || !a) return -1;
  uint8_t type = 0;
  uint32_t id = 0;
  if (!lsStoreTagOwner(store, uid, &type, &id) || type != LS_TYPE_SPOOL) return -1;
  return lsArchiveFindByNumber(a, id);
}

// Old two argument form: the slim index carries no tags, so it cannot answer
// a tag lookup without the common tag table; kept for source compatibility.
int lsArchiveFindByTag(const LsArchiveIndex* a, const char* uid) {
  (void)a;
  (void)uid;
  return -1;
}

static void indexEntryFromSpool(const LsSpoolRec& spool, LsArchiveIndexEntry* e) {
  memset(e, 0, sizeof(*e));
  e->spool_id = spool.id;
  e->rev_seq = spool.rev_seq;
  lsArchiveIndexEntrySetKey(e, spool.ss_key);
  lsArchiveIndexSeal(e);
}

LsStatus lsArchiveIndexAdd(LsArchiveIndex* a, const LsSpoolRec& spool) {
  if (!a || !lsKeyValid(spool.ss_key)) return LS_ERR_BAD_ARG;
  if (a->count >= LS_MAX_ARCHIVE_SPOOLS) return LS_ERR_ARCHIVE_FULL;  // LS-18
  if (lsArchiveFindByNumber(a, spool.id) >= 0) return LS_ERR_DUPLICATE;
  if (lsArchiveKeyTaken(a, spool.ss_key)) return LS_ERR_DUPLICATE;
  indexEntryFromSpool(spool, &a->entries[a->count]);
  a->count++;
  return LS_OK;
}

bool lsArchiveIndexRemove(LsArchiveIndex* a, uint32_t spool_id) {
  if (!a) return false;
  const int idx = lsArchiveFindByNumber(a, spool_id);
  if (idx < 0) return false;
  for (uint32_t i = (uint32_t)idx; i + 1 < a->count; i++) a->entries[i] = a->entries[i + 1];
  a->count--;
  memset(&a->entries[a->count], 0, sizeof(a->entries[a->count]));
  return true;
}

static size_t archiveEncodeParts(const LsArchiveInput& in, uint8_t* out) {
  memset(out, 0, LS_ARCHIVE_RECORD_BYTES);
  if (lsSpoolEncode(*in.spool, out + LS_AR_OFF_SPOOL, LS_SPOOL_RECORD_BYTES) != LS_OK) return 0;
  if (lsFilamentEncode(*in.fil, out + LS_AR_OFF_FIL, LS_FILAMENT_RECORD_BYTES) != LS_OK) return 0;
  if (lsVendorEncode(*in.ven, out + LS_AR_OFF_VEN, LS_VENDOR_RECORD_BYTES) != LS_OK) return 0;
  if (lsSpoolColdEncode(*in.spool, out + LS_AR_OFF_COLD_SPOOL, LS_SPOOL_COLD_BYTES) != LS_OK) return 0;
  if (lsFilamentColdEncode(*in.fil, out + LS_AR_OFF_COLD_FIL, LS_FILAMENT_COLD_BYTES) != LS_OK) return 0;
  if (lsVendorColdEncode(*in.ven, out + LS_AR_OFF_COLD_VEN, LS_VENDOR_COLD_BYTES) != LS_OK) return 0;
  size_t pos = LS_AR_OFF_COMMENTS;
  for (int i = 0; i < 3; i++) {
    const char* c = in.comments[i];
    size_t n = c ? strlen(c) : 0;
    if (n > LS_MAX_COMMENT_BYTES) return 0;
    if (pos + 2 + n > LS_AR_OFF_CRC) return 0;
    out[pos++] = (uint8_t)(n & 0xFF);
    out[pos++] = (uint8_t)(n >> 8);
    if (n) memcpy(out + pos, c, n);
    pos += n;
  }
  lsPutU32(out + LS_AR_OFF_CRC, lsCrc32(out, LS_AR_OFF_CRC));
  return LS_ARCHIVE_RECORD_BYTES;
}

size_t lsArchiveRecordEncodeFull(const LsArchiveInput& in, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_ARCHIVE_RECORD_BYTES || !in.spool || !in.fil || !in.ven) return 0;
  return archiveEncodeParts(in, out);
}

size_t lsArchiveRecordEncode(const LsSpoolRec& spool, const LsFilamentRec& fil,
                             const LsVendorRec& ven, uint8_t* out, size_t out_size) {
  if (!out || out_size < LS_ARCHIVE_RECORD_BYTES) return 0;
  LsArchiveInput in = { &spool, &fil, &ven, { nullptr, nullptr, nullptr } };
  return archiveEncodeParts(in, out);
}

LsStatus lsArchiveRecordDecodeInto(const uint8_t* in, size_t in_size, LsArchiveDecoded& out) {
  if (!in || in_size < LS_ARCHIVE_RECORD_BYTES || !out.spool || !out.fil || !out.ven)
    return LS_ERR_BAD_ARG;
  if (lsGetU32(in + LS_AR_OFF_CRC) != lsCrc32(in, LS_AR_OFF_CRC)) return LS_ERR_CORRUPT;
  LsStatus st = lsSpoolDecode(in + LS_AR_OFF_SPOOL, LS_SPOOL_RECORD_BYTES, *out.spool);
  if (st != LS_OK) return st;
  st = lsFilamentDecode(in + LS_AR_OFF_FIL, LS_FILAMENT_RECORD_BYTES, *out.fil);
  if (st != LS_OK) return st;
  st = lsVendorDecode(in + LS_AR_OFF_VEN, LS_VENDOR_RECORD_BYTES, *out.ven);
  if (st != LS_OK) return st;
  st = lsSpoolColdDecode(in + LS_AR_OFF_COLD_SPOOL, LS_SPOOL_COLD_BYTES, *out.spool);
  if (st != LS_OK) return st;
  st = lsFilamentColdDecode(in + LS_AR_OFF_COLD_FIL, LS_FILAMENT_COLD_BYTES, *out.fil);
  if (st != LS_OK) return st;
  st = lsVendorColdDecode(in + LS_AR_OFF_COLD_VEN, LS_VENDOR_COLD_BYTES, *out.ven);
  if (st != LS_OK) return st;
  size_t pos = LS_AR_OFF_COMMENTS;
  for (int i = 0; i < 3; i++) {
    if (pos + 2 > LS_AR_OFF_CRC) return LS_ERR_CORRUPT;
    const size_t n = (size_t)in[pos] | ((size_t)in[pos + 1] << 8);
    pos += 2;
    if (pos + n > LS_AR_OFF_CRC) return LS_ERR_CORRUPT;
    if (out.comments.buf[i] && out.comments.cap[i]) {
      size_t copy = n < out.comments.cap[i] - 1 ? n : out.comments.cap[i] - 1;
      if (copy) memcpy(out.comments.buf[i], in + pos, copy);
      out.comments.buf[i][copy] = '\0';
    }
    pos += n;
  }
  return LS_OK;
}

LsStatus lsArchiveRecordDecode(const uint8_t* in, size_t in_size, LsSpoolRec& spool,
                               LsFilamentRec& fil, LsVendorRec& ven) {
  LsArchiveDecoded d = { &spool, &fil, &ven, { { nullptr, nullptr, nullptr }, { 0, 0, 0 } } };
  return lsArchiveRecordDecodeInto(in, in_size, d);
}

LsStatus lsArchiveRecordReadIndex(const uint8_t* in, size_t in_size, LsArchiveIndexEntry& out) {
  if (!in || in_size < LS_ARCHIVE_RECORD_BYTES) return LS_ERR_BAD_ARG;
  LsSpoolRec sp;
  const LsStatus st = lsSpoolDecode(in + LS_AR_OFF_SPOOL, LS_SPOOL_RECORD_BYTES, sp);
  if (st != LS_OK) return st;
  indexEntryFromSpool(sp, &out);
  return LS_OK;
}
