// Entry application for local_store.cpp (included there).

// ------------------------------------------------------------
//  Applying field patches
// ------------------------------------------------------------

static bool tlvNext(LsR* r, uint8_t* fid, const uint8_t** val, uint16_t* len) {
  *fid = lsRU8(r);
  (void)lsRU8(r);
  const uint16_t l = lsRU16(r);
  if (!r->ok || r->pos + l > r->cap) return false;
  *val = r->p + r->pos;
  *len = l;
  r->pos += l;
  return true;
}

static bool getF32(const uint8_t* v, uint16_t len, float* out) {
  if (len != 4) return false;
  const uint32_t u = lsGetU32(v);
  memcpy(out, &u, sizeof(*out));
  return true;
}

static bool getU32(const uint8_t* v, uint16_t len, uint32_t* out) {
  if (len != 4) return false;
  *out = lsGetU32(v);
  return true;
}

static bool getI16(const uint8_t* v, uint16_t len, int16_t* out) {
  if (len != 2) return false;
  *out = (int16_t)lsGetU16(v);
  return true;
}

static void setStr(char* dst, size_t dst_size, const uint8_t* v, uint16_t len) {
  char tmp[258];
  const size_t n = len < sizeof(tmp) - 1 ? len : sizeof(tmp) - 1;
  memcpy(tmp, v, n);
  tmp[n] = '\0';
  lsUtf8Copy(dst, dst_size, tmp);
}

static LsStatus applyVendorTlv(LsVendorRec* r, uint8_t fid, const uint8_t* v, uint16_t len) {
  switch (fid) {
    case LS_FID_UPDATED_AT: return getU32(v, len, &r->updated_at) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_NAME: setStr(r->name, sizeof(r->name), v, len); return LS_OK;
    case LS_FID_VALID: return getU32(v, len, &r->valid) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_EMPTY_SPOOL_WEIGHT:
      return getF32(v, len, &r->empty_spool_weight) ? LS_OK : LS_ERR_CORRUPT;
    default: return LS_ERR_CORRUPT;
  }
}

static LsStatus applyFilamentTlv(LsFilamentRec* r, uint8_t fid, const uint8_t* v, uint16_t len) {
  switch (fid) {
    case LS_FID_UPDATED_AT: return getU32(v, len, &r->updated_at) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_MATERIAL: setStr(r->material, sizeof(r->material), v, len); return LS_OK;
    case LS_FID_NAME: setStr(r->name, sizeof(r->name), v, len); return LS_OK;
    case LS_FID_COLOR_HEX: setStr(r->color_hex, sizeof(r->color_hex), v, len); return LS_OK;
    case LS_FID_MULTI_COLOR_DIRECTION: setStr(r->multi_color_direction, sizeof(r->multi_color_direction), v, len); return LS_OK;
    case LS_FID_VALID: return getU32(v, len, &r->valid) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_VENDOR_ID: return getU32(v, len, &r->vendor_id) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_DENSITY: return getF32(v, len, &r->density) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_DIAMETER: return getF32(v, len, &r->diameter) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_WEIGHT: return getF32(v, len, &r->weight) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_FIL_SPOOL_WEIGHT: return getF32(v, len, &r->spool_weight) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_EXTRUDER_TEMP: return getI16(v, len, &r->extruder_temp) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_BED_TEMP: return getI16(v, len, &r->bed_temp) ? LS_OK : LS_ERR_CORRUPT;
    default: return LS_ERR_CORRUPT;
  }
}

static LsStatus applySpoolTlv(LsSpoolRec* r, uint8_t fid, const uint8_t* v, uint16_t len) {
  switch (fid) {
    case LS_FID_UPDATED_AT: return getU32(v, len, &r->updated_at) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_VALID: return getU32(v, len, &r->valid) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_FILAMENT_ID: return getU32(v, len, &r->filament_id) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_USED_WEIGHT:
    case LS_FID_REMAINING_WEIGHT: return getF32(v, len, &r->used_weight) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_INITIAL_WEIGHT: return getF32(v, len, &r->initial_weight) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_SPOOL_WEIGHT: return getF32(v, len, &r->spool_weight) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_REGISTERED: return getU32(v, len, &r->registered) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_FIRST_USED: return getU32(v, len, &r->first_used) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_LAST_USED: return getU32(v, len, &r->last_used) ? LS_OK : LS_ERR_CORRUPT;
    case LS_FID_ARCHIVED:
      if (len != 1) return LS_ERR_CORRUPT;
      r->archived = v[0] ? 1 : 0;
      return LS_OK;
    case LS_FID_LOCATION: setStr(r->location, sizeof(r->location), v, len); return LS_OK;
    default: return LS_ERR_CORRUPT;
  }
}

static LsStatus applyFieldList(const LsEntryView& view, uint16_t expected,
                               LsVendorRec* vr, LsFilamentRec* fr, LsSpoolRec* sr) {
  LsR r;
  lsRInit(&r, view.payload, view.payload_len, 7);
  uint16_t seen = 0;
  while (r.pos < r.cap) {
    uint8_t fid;
    const uint8_t* val;
    uint16_t len;
    if (!tlvNext(&r, &fid, &val, &len)) return LS_ERR_CORRUPT;
    LsStatus st;
    if (vr) st = applyVendorTlv(vr, fid, val, len);
    else if (fr) st = applyFilamentTlv(fr, fid, val, len);
    else st = applySpoolTlv(sr, fid, val, len);
    if (st != LS_OK) return st;
    seen++;
  }
  if (!r.ok || seen != expected) return LS_ERR_CORRUPT;
  return LS_OK;
}

static LsStatus applyFieldsEntry(LsStore* s, const LsEntryView& view) {
  if (view.payload_len < 7) return LS_ERR_CORRUPT;
  const uint8_t target = view.payload[0];
  const uint32_t id = lsGetU32(view.payload + 1);
  const uint16_t count = lsGetU16(view.payload + 5);
  if (target == LS_TYPE_VENDOR) {
    const int slot = lsStoreFindVendorById(s, id);
    if (slot < 0) return view.seq < s->seq ? LS_OK : LS_ERR_NOT_FOUND;
    LsVendorRec rec;
    LsStatus st = lsStoreGetVendor(s, slot, rec);
    if (st == LS_OK && view.seq < rec.rev_seq) return LS_OK;
    if (st == LS_OK) st = applyFieldList(view, count, &rec, nullptr, nullptr);
    if (st != LS_OK) return st;
    if (count) rec.rev_seq = view.seq;
    return lsVendorEncode(rec, s->vendors[slot], LS_VENDOR_RECORD_BYTES);
  }
  if (target == LS_TYPE_FILAMENT) {
    const int slot = lsStoreFindFilamentById(s, id);
    if (slot < 0) return view.seq < s->seq ? LS_OK : LS_ERR_NOT_FOUND;
    LsFilamentRec rec;
    LsStatus st = lsStoreGetFilament(s, slot, rec);
    if (st == LS_OK && view.seq < rec.rev_seq) return LS_OK;
    if (st == LS_OK) st = applyFieldList(view, count, nullptr, &rec, nullptr);
    if (st != LS_OK) return st;
    if (count) rec.rev_seq = view.seq;
    return lsFilamentEncode(rec, s->filaments[slot], LS_FILAMENT_RECORD_BYTES);
  }
  if (target == LS_TYPE_SPOOL) {
    const int slot = lsStoreFindSpoolById(s, id);
    if (slot < 0) return view.seq < s->seq ? LS_OK : LS_ERR_NOT_FOUND;
    LsSpoolRec rec;
    LsStatus st = lsStoreGetSpool(s, slot, rec);
    if (st == LS_OK && view.seq < rec.rev_seq) return LS_OK;
    if (st == LS_OK) st = applyFieldList(view, count, nullptr, nullptr, &rec);
    if (st != LS_OK) return st;
    if (count) rec.rev_seq = view.seq;
    st = lsSpoolEncode(rec, s->spools[slot], LS_SPOOL_RECORD_BYTES);
    if (st == LS_OK) lsStoreNoteSpoolNumber(s, rec.id);
    return st;
  }
  return LS_ERR_BAD_ARG;
}

// ------------------------------------------------------------
//  Deletion marks, acks and whole-record entries
// ------------------------------------------------------------

static void markAdd(LsStore* s, uint8_t type, const char* key, uint32_t seq) {
  LsDeleteMark m;
  memset(&m, 0, sizeof(m));
  for (size_t i = 0; i < LS_KEY_CHARS && key && key[i]; i++) m.ss_key[i] = key[i];
  m.type = type;
  m.seq = seq;
  uint32_t idx;
  if (s->marks_count == LS_DELETE_MARKS) {
    idx = s->marks_head;
    if (s->marks[idx].seq > s->marks_complete_from) s->marks_complete_from = s->marks[idx].seq;
    s->marks[idx] = m;
    s->marks_head = (uint16_t)((s->marks_head + 1u) % LS_DELETE_MARKS);
  } else {
    idx = (uint32_t)((s->marks_head + s->marks_count) % LS_DELETE_MARKS);
    s->marks[idx] = m;
    s->marks_count++;
  }
}

static bool markHas(const LsStore* s, uint8_t type, uint32_t seq) {
  for (uint16_t i = 0; i < s->marks_count; i++) {
    if (s->marks[i].type == type && s->marks[i].seq == seq) return true;
  }
  return false;
}

static bool markHasKeySeq(const LsStore* s, uint8_t type, const char* key, uint32_t seq) {
  for (uint16_t i = 0; i < s->marks_count; i++) {
    const LsDeleteMark* m = &s->marks[i];
    if (m->type == type && m->seq == seq && key &&
        strncmp(m->ss_key, key, LS_KEY_CHARS) == 0) return true;
  }
  return false;
}

static bool markLaterFor(const LsStore* s, uint8_t type, const char* key, uint32_t seq) {
  for (uint16_t i = 0; i < s->marks_count; i++) {
    const LsDeleteMark* m = &s->marks[i];
    if (m->type == type && m->seq > seq && strncmp(m->ss_key, key, LS_KEY_CHARS) == 0) return true;
  }
  return false;
}

bool lsStoreFullResyncRequired(const LsStore* s, uint32_t since) {
  return s && since < s->marks_complete_from;
}

LsStatus lsStoreSetAck(LsStore* s, uint8_t slot, const char* name, uint32_t ack_seq) {
  if (!s || slot >= LS_CONSUMER_SLOTS) return LS_ERR_BAD_ARG;
  memset(&s->consumers[slot], 0, sizeof(s->consumers[slot]));
  if (name) lsUtf8Copy(s->consumers[slot].name, sizeof(s->consumers[slot].name), name);
  s->consumers[slot].ack_seq = ack_seq;
  return LS_OK;
}

LsStatus lsStoreSetSetting(LsStore* s, uint8_t which, const char* value) {
  if (!s) return LS_ERR_BAD_ARG;
  if (which == 1) {
    lsUtf8Copy(s->setting_currency, sizeof(s->setting_currency), value ? value : "EUR");
    return LS_OK;
  }
  if (which == 2) {
    const char* v = value ? value : "false";
    s->setting_round_prices = (strcmp(v, "true") == 0 || strcmp(v, "1") == 0) ? 1 : 0;
    return LS_OK;
  }
  return LS_ERR_BAD_ARG;
}

static void fieldDefMarkKey(const LsFieldDef& fd, char out[LS_KEY_CHARS + 1u]) {
  uint8_t t = fd.target;
  const uint32_t crc = lsCrc32Parts(&t, 1u, (const uint8_t*)fd.key, strlen(fd.key));
  lsKeyMake(((uint64_t)t << 32) | (uint64_t)crc, out);
}

LsStatus lsStoreDeleteRecord(LsStore* s, uint8_t target, uint32_t id, uint32_t seq) {
  if (!s) return LS_ERR_BAD_ARG;
  int slot = -1;
  size_t rec_size = 0;
  uint8_t* base = nullptr;
  if (target == LS_TYPE_VENDOR) {
    slot = lsStoreFindVendorById(s, id); rec_size = LS_VENDOR_RECORD_BYTES; base = &s->vendors[0][0];
  } else if (target == LS_TYPE_FILAMENT) {
    slot = lsStoreFindFilamentById(s, id); rec_size = LS_FILAMENT_RECORD_BYTES; base = &s->filaments[0][0];
  } else if (target == LS_TYPE_SPOOL) {
    slot = lsStoreFindSpoolById(s, id); rec_size = LS_SPOOL_RECORD_BYTES; base = &s->spools[0][0];
  } else if (target == LS_TYPE_FIELD_DEF) {
    slot = lsStoreFindFieldDefById(s, id); rec_size = LS_FIELD_DEF_RECORD_BYTES; base = &s->field_defs[0][0];
  } else {
    return LS_ERR_BAD_ARG;
  }
  if (slot < 0) return markHas(s, target, seq) ? LS_OK : LS_ERR_NOT_FOUND;
  uint8_t* rec = base + (size_t)slot * rec_size;
  if (seq < lsRecordRevSeq(rec)) return LS_OK;
  char key[LS_KEY_CHARS + 1u];
  if (target == LS_TYPE_FIELD_DEF && lsRecordType(rec) == LS_TYPE_FIELD_DEF) {
    LsFieldDef fd;
    if (lsFieldDefDecode(rec, rec_size, fd) == LS_OK) fieldDefMarkKey(fd, key);
    else lsRecordKey(rec, key);
  } else {
    lsRecordKey(rec, key);
  }
  memset(rec, 0, rec_size);
  if (target == LS_TYPE_FIELD_DEF) memset(s->field_choices[slot], 0, LS_FIELDDEF_CHOICES_MAX);
  markAdd(s, target, key, seq);
  if (target == LS_TYPE_SPOOL) lsStoreTagRemoveOwner(s, LS_TYPE_SPOOL, id);
  if (target == LS_TYPE_FILAMENT) lsStoreTagRemoveOwner(s, LS_TYPE_FILAMENT, id);
  if (seq > s->seq) s->seq = seq;
  return LS_OK;
}

LsStatus lsStoreUnslotSpool(LsStore* s, uint32_t id) {
  if (!s) return LS_ERR_BAD_ARG;
  const int slot = lsStoreFindSpoolById(s, id);
  if (slot < 0) return LS_ERR_NOT_FOUND;
  lsStoreTagRemoveOwner(s, LS_TYPE_SPOOL, id);
  memset(s->spools[slot], 0, LS_SPOOL_RECORD_BYTES);
  return LS_OK;
}

static LsStatus addVendorRecord(LsStore* s, const LsEntryView& view) {
  if (view.payload_len != LS_VENDOR_RECORD_BYTES) return LS_ERR_CORRUPT;
  LsVendorRec r;
  LsStatus st = lsVendorDecode(view.payload, view.payload_len, r);
  if (st != LS_OK) return st;
  if (!lsKeyValid(r.ss_key)) return LS_ERR_CORRUPT;
  const int ex = lsStoreFindVendorById(s, r.id);
  if (ex >= 0) {
    const uint8_t* old = s->vendors[ex];
    char key[LS_KEY_CHARS + 1u];
    lsRecordKey(old, key);
    if (strncmp(key, r.ss_key, LS_KEY_CHARS) != 0) return LS_ERR_DUPLICATE;
    if (view.seq < lsRecordRevSeq(old)) return LS_OK;
    return lsVendorEncode(r, s->vendors[ex], LS_VENDOR_RECORD_BYTES);
  }
  if (markLaterFor(s, LS_TYPE_VENDOR, r.ss_key, view.seq)) return LS_OK;
  if (lsStoreKeyTaken(s, r.ss_key)) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->vendors[0][0], LS_VENDOR_RECORD_BYTES, LS_MAX_VENDORS);
  if (slot < 0) return LS_ERR_LIMIT;
  memcpy(s->vendors[slot], view.payload, LS_VENDOR_RECORD_BYTES);
  return LS_OK;
}

static LsStatus addFilamentRecord(LsStore* s, const LsEntryView& view) {
  if (view.payload_len != LS_FILAMENT_RECORD_BYTES) return LS_ERR_CORRUPT;
  LsFilamentRec r;
  LsStatus st = lsFilamentDecode(view.payload, view.payload_len, r);
  if (st != LS_OK) return st;
  if (!lsKeyValid(r.ss_key)) return LS_ERR_CORRUPT;
  const int ex = lsStoreFindFilamentById(s, r.id);
  if (ex >= 0) {
    const uint8_t* old = s->filaments[ex];
    char key[LS_KEY_CHARS + 1u];
    lsRecordKey(old, key);
    if (strncmp(key, r.ss_key, LS_KEY_CHARS) != 0) return LS_ERR_DUPLICATE;
    if (view.seq < lsRecordRevSeq(old)) return LS_OK;
    return lsFilamentEncode(r, s->filaments[ex], LS_FILAMENT_RECORD_BYTES);
  }
  if (markLaterFor(s, LS_TYPE_FILAMENT, r.ss_key, view.seq)) return LS_OK;
  if (lsStoreKeyTaken(s, r.ss_key)) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->filaments[0][0], LS_FILAMENT_RECORD_BYTES, LS_MAX_FILAMENTS);
  if (slot < 0) return LS_ERR_LIMIT;
  memcpy(s->filaments[slot], view.payload, LS_FILAMENT_RECORD_BYTES);
  return LS_OK;
}

static LsStatus addSpoolRecord(LsStore* s, const LsEntryView& view) {
  if (view.payload_len != LS_SPOOL_RECORD_BYTES) return LS_ERR_CORRUPT;
  LsSpoolRec r;
  LsStatus st = lsSpoolDecode(view.payload, view.payload_len, r);
  if (st != LS_OK) return st;
  if (!lsKeyValid(r.ss_key)) return LS_ERR_CORRUPT;
  const int ex = lsStoreFindSpoolById(s, r.id);
  if (ex >= 0) {
    const uint8_t* old = s->spools[ex];
    char key[LS_KEY_CHARS + 1u];
    lsRecordKey(old, key);
    if (strncmp(key, r.ss_key, LS_KEY_CHARS) != 0) return LS_ERR_DUPLICATE;
    if (view.seq < lsRecordRevSeq(old)) return LS_OK;
    st = lsSpoolEncode(r, s->spools[ex], LS_SPOOL_RECORD_BYTES);
    if (st == LS_OK) lsStoreNoteSpoolNumber(s, r.id);
    return st;
  }
  if (markLaterFor(s, LS_TYPE_SPOOL, r.ss_key, view.seq)) return LS_OK;
  if (lsStoreKeyTaken(s, r.ss_key)) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->spools[0][0], LS_SPOOL_RECORD_BYTES, LS_MAX_ACTIVE_SPOOLS);
  if (slot < 0) return LS_ERR_LIMIT;
  memcpy(s->spools[slot], view.payload, LS_SPOOL_RECORD_BYTES);
  lsStoreNoteSpoolNumber(s, r.id);
  return LS_OK;
}

static LsStatus addFieldDefRecord(LsStore* s, const LsEntryView& view) {
  if (view.payload_len < LS_FIELD_DEF_RECORD_BYTES) return LS_ERR_CORRUPT;
  LsFieldDef fd;
  LsStatus st = lsFieldDefDecode(view.payload, LS_FIELD_DEF_RECORD_BYTES, fd);
  if (st != LS_OK) return st;
  if (!fd.key[0]) return LS_ERR_CORRUPT;
  const int ex = lsStoreFindFieldDef(s, fd.target, fd.key);
  if (ex >= 0 && view.seq < lsRecordRevSeq(s->field_defs[ex])) return LS_OK;
  if (ex < 0) {
    char mark_key[LS_KEY_CHARS + 1u];
    fieldDefMarkKey(fd, mark_key);
    if (markLaterFor(s, LS_TYPE_FIELD_DEF, mark_key, view.seq)) return LS_OK;
  }
  const int slot = ex >= 0 ? ex
                 : freeSlot(&s->field_defs[0][0], LS_FIELD_DEF_RECORD_BYTES, LS_MAX_FIELD_DEFS);
  if (slot < 0) return LS_ERR_LIMIT;
  memcpy(s->field_defs[slot], view.payload, LS_FIELD_DEF_RECORD_BYTES);
  memset(s->field_choices[slot], 0, LS_FIELDDEF_CHOICES_MAX);
  if (view.payload_len >= LS_FIELD_DEF_RECORD_BYTES + LS_FIELDDEF_CHOICES_MAX) {
    memcpy(s->field_choices[slot], view.payload + LS_FIELD_DEF_RECORD_BYTES, LS_FIELDDEF_CHOICES_MAX);
  }
  return LS_OK;
}

static LsStatus addNewRecord(LsStore* s, const LsEntryView& view, uint8_t target) {
  if (target == LS_TYPE_VENDOR) return addVendorRecord(s, view);
  if (target == LS_TYPE_FILAMENT) return addFilamentRecord(s, view);
  if (target == LS_TYPE_SPOOL) return addSpoolRecord(s, view);
  if (target == LS_TYPE_FIELD_DEF) return addFieldDefRecord(s, view);
  return LS_ERR_BAD_ARG;
}

static LsStatus applyArchiveEntry(LsStore* s, const LsEntryView& view) {
  if (view.payload_len != 5 || view.payload[0] != LS_TYPE_SPOOL) return LS_ERR_CORRUPT;
  const int slot = lsStoreFindSpoolById(s, lsGetU32(view.payload + 1));
  if (slot < 0) return LS_OK;
  LsSpoolRec rec;
  if (lsStoreGetSpool(s, slot, rec) == LS_OK && rec.rev_seq > view.seq) return LS_OK;
  lsStoreTagRemoveOwner(s, LS_TYPE_SPOOL, lsGetU32(view.payload + 1));
  memset(s->spools[slot], 0, LS_SPOOL_RECORD_BYTES);
  return LS_OK;
}

struct RestoreRecs {
  LsVendorRec ven;
  LsFilamentRec fil;
  LsSpoolRec sp;
  bool haveV;
  bool haveF;
};

static LsStatus decodeRestoreEntry(const LsEntryView& view, RestoreRecs& out,
                                   uint32_t* vseq, uint32_t* fseq) {
  const uint8_t* p = view.payload;
  const size_t len = view.payload_len;
  if (len < LS_RESTORE_OFF_RECORDS) return LS_ERR_CORRUPT;
  const uint8_t flags = p[LS_RESTORE_OFF_FLAGS];
  if (flags & ~(LS_RESTORE_FLAG_VENDOR | LS_RESTORE_FLAG_FILAMENT)) return LS_ERR_CORRUPT;
  *vseq = lsGetU32(p + LS_RESTORE_OFF_VENDOR_SEQ);
  *fseq = lsGetU32(p + LS_RESTORE_OFF_FIL_SEQ);
  size_t pos = LS_RESTORE_OFF_RECORDS;
  out = {};
  out.haveV = (flags & LS_RESTORE_FLAG_VENDOR) != 0;
  out.haveF = (flags & LS_RESTORE_FLAG_FILAMENT) != 0;
  if (out.haveV) {
    if (len < pos + LS_VENDOR_RECORD_BYTES ||
        lsVendorDecode(p + pos, LS_VENDOR_RECORD_BYTES, out.ven) != LS_OK) return LS_ERR_CORRUPT;
    pos += LS_VENDOR_RECORD_BYTES;
  }
  if (out.haveF) {
    if (len < pos + LS_FILAMENT_RECORD_BYTES ||
        lsFilamentDecode(p + pos, LS_FILAMENT_RECORD_BYTES, out.fil) != LS_OK) return LS_ERR_CORRUPT;
    pos += LS_FILAMENT_RECORD_BYTES;
  }
  if (len < pos + LS_SPOOL_RECORD_BYTES ||
      lsSpoolDecode(p + pos, LS_SPOOL_RECORD_BYTES, out.sp) != LS_OK)
    return LS_ERR_CORRUPT;
  if (!lsKeyValid(out.sp.ss_key)) return LS_ERR_CORRUPT;
  if (out.haveV && !lsKeyValid(out.ven.ss_key)) return LS_ERR_CORRUPT;
  if (out.haveF && !lsKeyValid(out.fil.ss_key)) return LS_ERR_CORRUPT;
  if (out.haveV && out.haveF && strncmp(out.ven.ss_key, out.fil.ss_key, LS_KEY_CHARS) == 0)
    return LS_ERR_DUPLICATE;
  if (out.haveV && strncmp(out.ven.ss_key, out.sp.ss_key, LS_KEY_CHARS) == 0)
    return LS_ERR_DUPLICATE;
  if (out.haveF && strncmp(out.fil.ss_key, out.sp.ss_key, LS_KEY_CHARS) == 0)
    return LS_ERR_DUPLICATE;
  return LS_OK;
}

static bool recordKeyIs(const uint8_t* rec, const char* key) {
  char old[LS_KEY_CHARS + 1u];
  lsRecordKey(rec, old);
  return strncmp(old, key, LS_KEY_CHARS) == 0;
}

static LsStatus restoreExistingConflicts(const LsStore* s, const RestoreRecs& r) {
  if (r.haveV && r.ven.id) {
    const int ev = lsStoreFindVendorById(s, r.ven.id);
    if (ev >= 0 && !recordKeyIs(s->vendors[ev], r.ven.ss_key)) return LS_ERR_DUPLICATE;
  }
  if (r.haveF && r.fil.id) {
    const int ef = lsStoreFindFilamentById(s, r.fil.id);
    if (ef >= 0 && !recordKeyIs(s->filaments[ef], r.fil.ss_key)) return LS_ERR_DUPLICATE;
  }
  const int es = lsStoreFindSpoolById(s, r.sp.id);
  if (es >= 0 && !recordKeyIs(s->spools[es], r.sp.ss_key)) return LS_ERR_DUPLICATE;
  return LS_OK;
}

static LsStatus applyRestoreEntry(LsStore* s, const LsEntryView& view) {
  RestoreRecs r;
  uint32_t vseq = 0, fseq = 0;
  LsStatus st = decodeRestoreEntry(view, r, &vseq, &fseq);
  if (st != LS_OK) return st;
  st = restoreExistingConflicts(s, r);
  if (st != LS_OK) return st;
  if (markLaterFor(s, LS_TYPE_SPOOL, r.sp.ss_key, view.seq)) return LS_OK;
  const int exSpool = lsStoreFindSpoolById(s, r.sp.id);
  bool replaceSpool = true;
  int sSlot = exSpool;
  if (exSpool >= 0) {
    LsSpoolRec cur;
    if (lsStoreGetSpool(s, exSpool, cur) == LS_OK && cur.rev_seq >= view.seq) replaceSpool = false;
  }
  const bool addV = r.haveV && r.ven.id && lsStoreFindVendorById(s, r.ven.id) < 0 &&
                    !markLaterFor(s, LS_TYPE_VENDOR, r.ven.ss_key, view.seq);
  const bool addF = r.haveF && r.fil.id && lsStoreFindFilamentById(s, r.fil.id) < 0 &&
                    !markLaterFor(s, LS_TYPE_FILAMENT, r.fil.ss_key, view.seq);
  int vSlot = -1, fSlot = -1;
  if (addV) {
    if (lsStoreKeyTaken(s, r.ven.ss_key)) return LS_ERR_DUPLICATE;
    vSlot = freeSlot(&s->vendors[0][0], LS_VENDOR_RECORD_BYTES, LS_MAX_VENDORS);
    if (vSlot < 0) return LS_ERR_LIMIT;
  }
  if (addF) {
    if (lsStoreKeyTaken(s, r.fil.ss_key)) return LS_ERR_DUPLICATE;
    fSlot = freeSlot(&s->filaments[0][0], LS_FILAMENT_RECORD_BYTES, LS_MAX_FILAMENTS);
    if (fSlot < 0) return LS_ERR_LIMIT;
  }
  if (replaceSpool && sSlot < 0) {
    if (lsStoreKeyTaken(s, r.sp.ss_key)) return LS_ERR_DUPLICATE;
    sSlot = freeSlot(&s->spools[0][0], LS_SPOOL_RECORD_BYTES, LS_MAX_ACTIVE_SPOOLS);
    if (sSlot < 0) return LS_ERR_LIMIT;
  }
  uint8_t vrec[LS_VENDOR_RECORD_BYTES], frec[LS_FILAMENT_RECORD_BYTES], srec[LS_SPOOL_RECORD_BYTES];
  if (addV) { r.ven.rev_seq = vseq ? vseq : view.seq; if (lsVendorEncode(r.ven, vrec, sizeof(vrec)) != LS_OK) return LS_ERR_CORRUPT; }
  if (addF) { r.fil.rev_seq = fseq ? fseq : view.seq; if (lsFilamentEncode(r.fil, frec, sizeof(frec)) != LS_OK) return LS_ERR_CORRUPT; }
  if (replaceSpool) { r.sp.archived = 0; r.sp.rev_seq = view.seq; if (lsSpoolEncode(r.sp, srec, sizeof(srec)) != LS_OK) return LS_ERR_CORRUPT; }
  if (addV) memcpy(&s->vendors[vSlot][0], vrec, sizeof(vrec));
  if (addF) memcpy(&s->filaments[fSlot][0], frec, sizeof(frec));
  if (replaceSpool) { memcpy(&s->spools[sSlot][0], srec, sizeof(srec)); lsStoreNoteSpoolNumber(s, r.sp.id); }
  return LS_OK;
}

static LsStatus applyDeleteKeyEntry(LsStore* s, const LsEntryView& view) {
  if (view.payload_len < 9) return LS_ERR_CORRUPT;
  const uint8_t target = view.payload[0];
  if (target != LS_TYPE_SPOOL && target != LS_TYPE_FILAMENT && target != LS_TYPE_VENDOR) return LS_ERR_BAD_ARG;
  char key[LS_KEY_CHARS + 1u];
  memcpy(key, view.payload + 1, LS_KEY_CHARS);
  key[LS_KEY_CHARS] = '\0';
  if (view.payload_len >= 13 && target == LS_TYPE_SPOOL) {
    lsStoreTagRemoveOwner(s, LS_TYPE_SPOOL, lsGetU32(view.payload + 9));
  }
  if (!markHasKeySeq(s, target, key, view.seq)) markAdd(s, target, key, view.seq);
  return LS_OK;
}

static LsStatus applyNewSpoolFieldsEntry(LsStore* s, const LsEntryView& view) {
  if (view.payload_len < 15 || view.payload[LS_KEY_CHARS] != LS_TYPE_SPOOL) return LS_ERR_CORRUPT;
  char key[LS_KEY_CHARS + 1u];
  memcpy(key, view.payload, LS_KEY_CHARS);
  key[LS_KEY_CHARS] = '\0';
  if (!lsKeyValid(key)) return LS_ERR_CORRUPT;
  LsEntryView pv = view;
  pv.payload = view.payload + LS_KEY_CHARS;
  pv.payload_len = (uint16_t)(view.payload_len - LS_KEY_CHARS);
  LsSpoolRec r = {};
  r.id = lsGetU32(pv.payload + 1);
  memcpy(r.ss_key, key, LS_KEY_CHARS);
  LsStatus st = applyFieldList(pv, lsGetU16(pv.payload + 5), nullptr, nullptr, &r);
  if (st != LS_OK) return st;
  r.rev_seq = view.seq;
  const int ex = lsStoreFindSpoolById(s, r.id);
  if (ex >= 0) {
    const uint8_t* old = s->spools[ex];
    char old_key[LS_KEY_CHARS + 1u];
    lsRecordKey(old, old_key);
    if (strncmp(old_key, key, LS_KEY_CHARS) != 0) return LS_ERR_DUPLICATE;
    if (view.seq < lsRecordRevSeq(old)) return LS_OK;
    return lsSpoolEncode(r, s->spools[ex], LS_SPOOL_RECORD_BYTES);
  }
  if (markLaterFor(s, LS_TYPE_SPOOL, key, view.seq)) return LS_OK;
  if (lsStoreKeyTaken(s, key)) return LS_ERR_DUPLICATE;
  const int slot = freeSlot(&s->spools[0][0], LS_SPOOL_RECORD_BYTES, LS_MAX_ACTIVE_SPOOLS);
  if (slot < 0) return LS_ERR_LIMIT;
  st = lsSpoolEncode(r, s->spools[slot], LS_SPOOL_RECORD_BYTES);
  if (st == LS_OK) lsStoreNoteSpoolNumber(s, r.id);
  return st;
}

static LsStatus applyTagEntry(LsStore* s, const LsEntryView& view) {
  const uint8_t* p = view.payload;
  const size_t len = view.payload_len;
  if (len < 28) return LS_ERR_CORRUPT;
  const uint8_t op = p[0];
  const uint8_t ulen = p[1];
  if (ulen == 0 || ulen > LS_UID_PACK_BYTES) return LS_ERR_CORRUPT;
  const uint8_t owner_type = p[18];
  const uint32_t owner_id = lsGetU32(p + 19);
  const uint32_t added = lsGetU32(p + 23);
  const uint8_t flen = p[27];
  if (len != (size_t)28 + flen) return LS_ERR_CORRUPT;
  char uid[LS_UID_CHARS_MAX + 1u];
  lsUidUnpack(p + 2, ulen, uid, sizeof(uid));
  char fmt[LS_TAG_FORMAT_MAX + 1u];
  memset(fmt, 0, sizeof(fmt));
  const size_t fc = flen > LS_TAG_FORMAT_MAX ? LS_TAG_FORMAT_MAX : flen;
  if (fc) memcpy(fmt, p + 28, fc);
  if (op == 1) {
    LsTagRef ref = { uid, owner_type, owner_id, fmt, added };
    return lsStoreTagUpsert(s, ref);
  }
  if (op == 2) {
    uint8_t type = 0; uint32_t id = 0;
    if (lsStoreTagOwner(s, uid, &type, &id) && type == owner_type && id == owner_id)
      (void)lsStoreTagRemove(s, uid, owner_type, owner_id);
    return LS_OK;
  }
  return LS_ERR_BAD_ARG;
}

static LsStatus applySettingEntry(LsStore* s, const LsEntryView& view) {
  if (view.payload_len < 2) return LS_ERR_CORRUPT;
  const uint8_t which = view.payload[0];
  const uint8_t len = view.payload[1];
  if ((size_t)view.payload_len != (size_t)2 + len) return LS_ERR_CORRUPT;
  char val[32];
  const size_t n = len < sizeof(val) - 1 ? len : sizeof(val) - 1;
  if (n) memcpy(val, view.payload + 2, n);
  val[n] = '\0';
  return lsStoreSetSetting(s, which, val);
}

LsStatus lsStoreApplyEntry(LsStore* s, const uint8_t* entry, size_t len) {
  if (!s) return LS_ERR_BAD_ARG;
  LsEntryView view;
  size_t consumed = 0;
  LsStatus st = lsEntryDecode(entry, len, view, &consumed);
  if (st != LS_OK) return st;
  if (strncmp(view.inventory_id, s->inventory_id, LS_INV_ID_CHARS) != 0) return LS_ERR_FOREIGN;
  if (view.type == LS_ENTRY_FIELDS) {
    st = applyFieldsEntry(s, view);
  } else if (view.type == LS_ENTRY_NEW_SPOOL || view.type == LS_ENTRY_NEW_FILAMENT ||
             view.type == LS_ENTRY_NEW_VENDOR || view.type == LS_ENTRY_NEW_FIELD_DEF) {
    const uint8_t target = view.type == LS_ENTRY_NEW_SPOOL ? LS_TYPE_SPOOL
                         : view.type == LS_ENTRY_NEW_FILAMENT ? LS_TYPE_FILAMENT
                         : view.type == LS_ENTRY_NEW_VENDOR ? LS_TYPE_VENDOR : LS_TYPE_FIELD_DEF;
    st = addNewRecord(s, view, target);
  } else if (view.type == LS_ENTRY_DELETE) {
    if (view.payload_len < 5) return LS_ERR_CORRUPT;
    st = lsStoreDeleteRecord(s, view.payload[0], lsGetU32(view.payload + 1), view.seq);
  } else if (view.type == LS_ENTRY_ACK) {
    if (view.payload_len < 5) return LS_ERR_CORRUPT;
    const uint8_t slot = view.payload[0];
    if (slot >= LS_CONSUMER_SLOTS) return LS_ERR_BAD_ARG;
    s->consumers[slot].ack_seq = lsGetU32(view.payload + 1);
    st = LS_OK;
  } else if (view.type == LS_ENTRY_ARCHIVE) {
    st = applyArchiveEntry(s, view);
  } else if (view.type == LS_ENTRY_RESTORE) {
    st = applyRestoreEntry(s, view);
  } else if (view.type == LS_ENTRY_DELETE_KEY) {
    st = applyDeleteKeyEntry(s, view);
  } else if (view.type == LS_ENTRY_NEW_SPOOL_FIELDS) {
    st = applyNewSpoolFieldsEntry(s, view);
  } else if (view.type == LS_ENTRY_TAG) {
    st = applyTagEntry(s, view);
  } else if (view.type == LS_ENTRY_SETTING) {
    st = applySettingEntry(s, view);
  } else {
    st = LS_ERR_BAD_ARG;
  }
  if (st == LS_OK && view.seq > s->seq) s->seq = view.seq;
  return st;
}

// ------------------------------------------------------------
//  Archive index and archive record (N-13)
// ------------------------------------------------------------
#include "services/local_store_archive.inc"
