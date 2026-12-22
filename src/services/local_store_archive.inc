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

static bool archiveTagMatches(const LsArchiveTag* t, const uint8_t* q, uint8_t qlen) {
  return t && t->uid_len != 0 && t->uid_len == qlen && memcmp(t->uid, q, qlen) == 0;
}

LsStatus lsArchiveIndexAddTag(LsArchiveIndex* a, uint16_t archive_slot, const char* uid) {
  if (!a || !uid || archive_slot >= a->count) return LS_ERR_BAD_ARG;
  uint8_t q[LS_UID_PACK_BYTES];
  const uint8_t qlen = lsUidPack(uid, q);
  if (!qlen) return LS_ERR_BAD_ARG;
  for (uint32_t i = 0; i < a->tag_count; i++) {
    if (archiveTagMatches(&a->tags[i], q, qlen) &&
        a->tags[i].archive_slot == archive_slot) return LS_OK;
  }
  if (a->tag_count >= LS_MAX_ARCHIVE_TAGS) return LS_ERR_ARCHIVE_TAG_FULL;
  LsArchiveTag* t = &a->tags[a->tag_count++];
  memset(t, 0, sizeof(*t));
  memcpy(t->uid, q, qlen);
  t->uid_len = qlen;
  t->archive_slot = archive_slot;
  return LS_OK;
}

bool lsArchiveIndexRemoveTag(LsArchiveIndex* a, uint16_t archive_slot, const char* uid) {
  if (!a || !uid) return false;
  uint8_t q[LS_UID_PACK_BYTES];
  const uint8_t qlen = lsUidPack(uid, q);
  if (!qlen) return false;
  for (uint32_t i = 0; i < a->tag_count; i++) {
    if (a->tags[i].archive_slot != archive_slot ||
        !archiveTagMatches(&a->tags[i], q, qlen)) continue;
    for (uint32_t j = i; j + 1 < a->tag_count; j++) a->tags[j] = a->tags[j + 1];
    a->tag_count--;
    memset(&a->tags[a->tag_count], 0, sizeof(a->tags[a->tag_count]));
    return true;
  }
  return false;
}

static void archiveIndexDropTagsForSlot(LsArchiveIndex* a, uint16_t slot) {
  uint32_t out = 0;
  for (uint32_t i = 0; i < a->tag_count; i++) {
    if (a->tags[i].archive_slot == slot) continue;
    if (a->tags[i].archive_slot > slot) a->tags[i].archive_slot--;
    if (out != i) a->tags[out] = a->tags[i];
    out++;
  }
  for (uint32_t i = out; i < a->tag_count; i++) memset(&a->tags[i], 0, sizeof(a->tags[i]));
  a->tag_count = out;
}

int lsArchiveFindByTag(const LsArchiveIndex* a, const char* uid) {
  if (!a || !uid) return -1;
  uint8_t q[LS_UID_PACK_BYTES];
  const uint8_t qlen = lsUidPack(uid, q);
  if (!qlen) return -1;
  int best = -1;
  for (uint32_t i = 0; i < a->tag_count; i++) {
    if (!archiveTagMatches(&a->tags[i], q, qlen)) continue;
    const uint16_t slot = a->tags[i].archive_slot;
    if (slot < a->count && (int)slot > best) best = (int)slot;
  }
  return best;
}

int lsArchiveFindByTag(const LsStore* store, const LsArchiveIndex* a, const char* uid) {
  (void)store;  // active lookup is separate; this answers the former tag pool
  return lsArchiveFindByTag(a, uid);
}

int lsArchiveTagCountForSlot(const LsArchiveIndex* a, uint16_t archive_slot) {
  if (!a) return 0;
  int n = 0;
  for (uint32_t i = 0; i < a->tag_count; i++) {
    if (a->tags[i].archive_slot == archive_slot) n++;
  }
  return n;
}

bool lsArchiveTagGetForSlot(const LsArchiveIndex* a, uint16_t archive_slot, uint16_t index,
                            LsTagRec& out) {
  if (!a) return false;
  uint16_t n = 0;
  for (uint32_t i = 0; i < a->tag_count; i++) {
    const LsArchiveTag* t = &a->tags[i];
    if (t->archive_slot != archive_slot) continue;
    if (n == index) {
      memset(&out, 0, sizeof(out));
      memcpy(out.uid, t->uid, sizeof(out.uid));
      out.uid_len = t->uid_len;
      out.owner_type = LS_TYPE_SPOOL;
      out.owner_id = a->entries[archive_slot].spool_id;
      out.format[0] = '\0';
      return true;
    }
    n++;
  }
  return false;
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
  const uint16_t slot = (uint16_t)a->count;
  indexEntryFromSpool(spool, &a->entries[slot]);
  a->count++;
  const uint8_t n = spool.tag_count > LS_MAX_TAGS_PER_SPOOL ? LS_MAX_TAGS_PER_SPOOL : spool.tag_count;
  for (uint8_t i = 0; i < n; i++) {
    if (!spool.tags[i].uid[0]) continue;
    const LsStatus st = lsArchiveIndexAddTag(a, slot, spool.tags[i].uid);
    if (st != LS_OK) {
      a->count--;
      archiveIndexDropTagsForSlot(a, slot);
      memset(&a->entries[slot], 0, sizeof(a->entries[slot]));
      return st;
    }
  }
  return LS_OK;
}

bool lsArchiveIndexRemove(LsArchiveIndex* a, uint32_t spool_id) {
  if (!a) return false;
  const int idx = lsArchiveFindByNumber(a, spool_id);
  if (idx < 0) return false;
  archiveIndexDropTagsForSlot(a, (uint16_t)idx);
  for (uint32_t i = (uint32_t)idx; i + 1 < a->count; i++) a->entries[i] = a->entries[i + 1];
  a->count--;
  memset(&a->entries[a->count], 0, sizeof(a->entries[a->count]));
  return true;
}

LsStatus lsStoreArchiveSpool(LsStore* s, LsArchiveIndex* a, uint32_t id) {
  if (!s || !a) return LS_ERR_BAD_ARG;
  const int slot = lsStoreFindSpoolById(s, id);
  if (slot < 0) return LS_ERR_NOT_FOUND;
  LsSpoolRec sp;
  LsStatus st = lsStoreGetSpool(s, slot, sp);
  if (st != LS_OK) return st;
  sp.tag_count = 0;
  memset(sp.tags, 0, sizeof(sp.tags));
  st = lsArchiveIndexAdd(a, sp);
  if (st != LS_OK) return st;
  const uint16_t aslot = (uint16_t)(a->count - 1);
  for (uint32_t i = 0; i < LS_MAX_TAGS; i++) {
    const LsTagSlot* t = &s->tags[i];
    if (!t->uid_len || t->owner_type != LS_TYPE_SPOOL || t->owner_id != id) continue;
    char uid[LS_UID_CHARS_MAX + 1u];
    lsUidUnpack(t->uid, t->uid_len, uid, sizeof(uid));
    st = lsArchiveIndexAddTag(a, aslot, uid);
    if (st != LS_OK) {
      (void)lsArchiveIndexRemove(a, id);
      return st;
    }
  }
  return lsStoreUnslotSpool(s, id);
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
    if (c && !lsCommentValid(c)) return 0;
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
