// Tag table operations for local_store.cpp (included there).

static bool tagMatchesPacked(const LsTagRec* t, const uint8_t* q, uint8_t qlen) {
  return t && t->uid_len != 0 && t->uid_len == qlen && memcmp(t->uid, q, qlen) == 0;
}

int lsStoreFindTag(const LsStore* s, const char* uid) {
  if (!s || !uid) return -1;
  uint8_t q[LS_UID_PACK_BYTES];
  const uint8_t qlen = lsUidPack(uid, q);
  if (!qlen) return -1;
  for (uint32_t i = 0; i < LS_MAX_TAGS; i++) {
    if (tagMatchesPacked(&s->tags[i], q, qlen)) return (int)i;
  }
  return -1;
}

bool lsStoreTagOwner(const LsStore* s, const char* uid, uint8_t* owner_type, uint32_t* owner_id) {
  const int idx = lsStoreFindTag(s, uid);
  if (idx < 0) return false;
  const LsTagRec* t = &s->tags[idx];
  if (owner_type) *owner_type = t->owner_type;
  if (owner_id) *owner_id = t->owner_id;
  return true;
}

static int tagFreeSlot(const LsStore* s) {
  for (uint32_t i = 0; i < LS_MAX_TAGS; i++) {
    if (s->tags[i].uid_len == 0) return (int)i;
  }
  return -1;
}

static void tagFill(LsTagRec* t, const uint8_t* q, uint8_t qlen, uint8_t owner_type,
                    uint32_t owner_id, const char* format, uint32_t added) {
  memset(t, 0, sizeof(*t));
  memcpy(t->uid, q, qlen);
  t->uid_len = qlen;
  t->owner_type = owner_type;
  t->owner_id = owner_id;
  t->added = added;
  lsUtf8Copy(t->format, sizeof(t->format), format && format[0] ? format : "ntag");
}

LsStatus lsStoreTagAdd(LsStore* s, const char* uid, uint8_t owner_type, uint32_t owner_id,
                       const char* format, uint32_t added) {
  if (!s || !uid || (owner_type != LS_TYPE_SPOOL && owner_type != LS_TYPE_FILAMENT) || !owner_id)
    return LS_ERR_BAD_ARG;
  uint8_t q[LS_UID_PACK_BYTES];
  const uint8_t qlen = lsUidPack(uid, q);
  if (!qlen) return LS_ERR_BAD_ARG;
  if (lsStoreFindTag(s, uid) >= 0) return LS_ERR_DUPLICATE;
  const int slot = tagFreeSlot(s);
  if (slot < 0) return LS_ERR_LIMIT;
  tagFill(&s->tags[slot], q, qlen, owner_type, owner_id, format, added);
  return LS_OK;
}

LsStatus lsStoreTagUpsert(LsStore* s, const char* uid, uint8_t owner_type, uint32_t owner_id,
                          const char* format, uint32_t added) {
  if (!s || !uid || (owner_type != LS_TYPE_SPOOL && owner_type != LS_TYPE_FILAMENT) || !owner_id)
    return LS_ERR_BAD_ARG;
  uint8_t q[LS_UID_PACK_BYTES];
  const uint8_t qlen = lsUidPack(uid, q);
  if (!qlen) return LS_ERR_BAD_ARG;
  int slot = lsStoreFindTag(s, uid);
  if (slot < 0) slot = tagFreeSlot(s);
  if (slot < 0) return LS_ERR_LIMIT;
  tagFill(&s->tags[slot], q, qlen, owner_type, owner_id, format, added);
  return LS_OK;
}

bool lsStoreTagRemove(LsStore* s, const char* uid, uint8_t owner_type, uint32_t owner_id) {
  const int idx = lsStoreFindTag(s, uid);
  if (idx < 0) return false;
  if (s->tags[idx].owner_type != owner_type || s->tags[idx].owner_id != owner_id) return false;
  memset(&s->tags[idx], 0, sizeof(s->tags[idx]));
  return true;
}

void lsStoreTagRemoveOwner(LsStore* s, uint8_t owner_type, uint32_t owner_id) {
  if (!s) return;
  for (uint32_t i = 0; i < LS_MAX_TAGS; i++) {
    if (s->tags[i].uid_len && s->tags[i].owner_type == owner_type &&
        s->tags[i].owner_id == owner_id) memset(&s->tags[i], 0, sizeof(s->tags[i]));
  }
}

uint32_t lsStoreTagCount(const LsStore* s) {
  if (!s) return 0;
  uint32_t n = 0;
  for (uint32_t i = 0; i < LS_MAX_TAGS; i++) if (s->tags[i].uid_len) n++;
  return n;
}

uint16_t lsStoreTagCountForOwner(const LsStore* s, uint8_t owner_type, uint32_t owner_id) {
  if (!s) return 0;
  uint16_t n = 0;
  for (uint32_t i = 0; i < LS_MAX_TAGS; i++) {
    if (s->tags[i].uid_len && s->tags[i].owner_type == owner_type &&
        s->tags[i].owner_id == owner_id) n++;
  }
  return n;
}

bool lsStoreTagGetForOwner(const LsStore* s, uint8_t owner_type, uint32_t owner_id, uint16_t index,
                           LsTagRec& out) {
  if (!s) return false;
  uint16_t n = 0;
  for (uint32_t i = 0; i < LS_MAX_TAGS; i++) {
    const LsTagRec* t = &s->tags[i];
    if (!t->uid_len || t->owner_type != owner_type || t->owner_id != owner_id) continue;
    if (n == index) { out = *t; return true; }
    n++;
  }
  return false;
}

void lsStoreTagSeedLegacy(LsStore* s, uint8_t owner_type, uint32_t owner_id,
                          const LsSpoolRec& sp) {
  if (!s || !sp.tag_count) return;
  const uint32_t now = 0;
  for (uint8_t i = 0; i < sp.tag_count && i < LS_MAX_TAGS_PER_SPOOL; i++) {
    if (!sp.tags[i].uid[0]) continue;
    (void)lsStoreTagAdd(s, sp.tags[i].uid, owner_type, owner_id,
                        sp.tags[i].format == LS_TAGFMT_BAMBU ? "bambu" : "ntag", now);
  }
}
