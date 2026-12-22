"""Host test for applying every local store entry type: NEW_VENDOR,
NEW_FILAMENT, NEW_SPOOL, NEW_FIELD_DEF, FIELDS, DELETE, ACK, ARCHIVE, RESTORE,
DELETE_KEY, NEW_SPOOL_FIELDS, TAG and SETTING. Checks replay twice gives the
same state, stale sequences never delete or roll back newer records, keys stay
immutable and valid, duplicate keys in one restore entry are rejected, and
invalid payload lengths fail without changing the store."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store.h"
#include "services/local_store_internal.h"
#include <cassert>
#include <cstdio>
#include <cstring>

static LsStore g;

static LsVendorRec vendor(uint32_t id, const char* key) {
  LsVendorRec v = {};
  v.id = id; strcpy(v.ss_key, key); strcpy(v.name, "Maker");
  v.valid = LS_VENV_EMPTY_SPOOL_WEIGHT; v.empty_spool_weight = 200.0f;
  return v;
}
static LsFilamentRec filament(uint32_t id, const char* key) {
  LsFilamentRec f = {};
  f.id = id; strcpy(f.ss_key, key); f.vendor_id = 7;
  strcpy(f.material, "PLA"); strcpy(f.name, "Black");
  f.density = 1.24f; f.diameter = 1.75f; f.weight = 1000.0f;
  return f;
}
static LsSpoolRec spool(uint32_t id, const char* key) {
  LsSpoolRec s = {};
  s.id = id; strcpy(s.ss_key, key); s.filament_id = 3;
  s.valid = LS_SPV_FILAMENT | LS_SPV_USED | LS_SPV_INITIAL;
  s.initial_weight = 1000.0f; s.used_weight = 100.0f;
  strcpy(s.location, "Shelf A");
  return s;
}
static LsFieldDef fieldDef() {
  LsFieldDef d = {};
  d.id = 5; strcpy(d.ss_key, "KEYFD005"); strcpy(d.key, "note");
  strcpy(d.name, "Note"); strcpy(d.choices, "a,b");
  d.target = LS_TYPE_SPOOL; d.field_type = LS_FT_TEXT;
  return d;
}

static size_t entry(uint8_t* out, size_t cap, uint8_t type, uint32_t seq,
                    const uint8_t* payload, uint16_t plen) {
  LsEntryView v = {};
  v.type = type; v.seq = seq; strcpy(v.inventory_id, "7K3M9QPX");
  v.payload = payload; v.payload_len = plen;
  return lsEntryEncode(v, out, cap);
}
static size_t entryRec(uint8_t* out, size_t cap, uint8_t type, uint32_t seq,
                       const uint8_t* rec, size_t rec_len) {
  return entry(out, cap, type, seq, rec, (uint16_t)rec_len);
}

struct Buf {
  uint8_t data[1024];
  size_t len;
};

static Buf newVendorEntry(const LsVendorRec& v, uint32_t seq) {
  Buf b = {};
  uint8_t rec[LS_VENDOR_RECORD_BYTES];
  assert(lsVendorEncode(v, rec, sizeof(rec)) == LS_OK);
  uint8_t e[200];
  b.len = entryRec(e, sizeof(e), LS_ENTRY_NEW_VENDOR, seq, rec, sizeof(rec));
  assert(b.len && b.len <= sizeof(b.data));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf newFilamentEntry(const LsFilamentRec& f, uint32_t seq) {
  Buf b = {};
  uint8_t rec[LS_FILAMENT_RECORD_BYTES];
  assert(lsFilamentEncode(f, rec, sizeof(rec)) == LS_OK);
  uint8_t e[300];
  b.len = entryRec(e, sizeof(e), LS_ENTRY_NEW_FILAMENT, seq, rec, sizeof(rec));
  assert(b.len && b.len <= sizeof(b.data));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf newSpoolEntry(const LsSpoolRec& s, uint32_t seq) {
  Buf b = {};
  uint8_t rec[LS_SPOOL_RECORD_BYTES];
  assert(lsSpoolEncode(s, rec, sizeof(rec)) == LS_OK);
  uint8_t e[200];
  b.len = entryRec(e, sizeof(e), LS_ENTRY_NEW_SPOOL, seq, rec, sizeof(rec));
  assert(b.len && b.len <= sizeof(b.data));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf newFieldDefEntry(const LsFieldDef& d, uint32_t seq) {
  Buf b = {};
  uint8_t rec[LS_FIELD_DEF_RECORD_BYTES];
  assert(lsFieldDefEncode(d, rec, sizeof(rec)) == LS_OK);
  uint8_t e[200];
  b.len = entryRec(e, sizeof(e), LS_ENTRY_NEW_FIELD_DEF, seq, rec, sizeof(rec));
  assert(b.len && b.len <= sizeof(b.data));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf patchSpoolEntry(const LsSpoolRec& before, const LsSpoolRec& after, uint32_t seq) {
  Buf b = {};
  uint8_t pay[256]; size_t plen = 0;
  assert(lsPatchEncodeSpool(before, after, pay, sizeof(pay), &plen));
  uint8_t e[300];
  b.len = entry(e, sizeof(e), LS_ENTRY_FIELDS, seq, pay, (uint16_t)plen);
  assert(b.len && b.len <= sizeof(b.data));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf deleteEntry(uint8_t target, uint32_t id, uint32_t seq) {
  Buf b = {};
  uint8_t pay[5];
  assert(lsPayloadDelete(target, id, pay) == 5);
  uint8_t e[64];
  b.len = entry(e, sizeof(e), LS_ENTRY_DELETE, seq, pay, 5);
  memcpy(b.data, e, b.len);
  return b;
}
static Buf deleteKeyEntry(uint8_t target, const char* key, uint32_t owner, uint32_t seq) {
  Buf b = {};
  uint8_t pay[13] = {};
  pay[0] = target;
  memcpy(pay + 1, key, LS_KEY_CHARS);
  lsPutU32(pay + 9, owner);
  uint8_t e[64];
  b.len = entry(e, sizeof(e), LS_ENTRY_DELETE_KEY, seq, pay, sizeof(pay));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf newSpoolFieldsEntry(const LsSpoolRec& s, const char* key, uint32_t seq) {
  Buf b = {};
  LsSpoolRec zero = {};
  uint8_t pay[3 + 8 + 256];
  memcpy(pay, key, LS_KEY_CHARS);
  size_t plen = 0;
  assert(lsPatchEncodeSpool(zero, s, pay + LS_KEY_CHARS, sizeof(pay) - LS_KEY_CHARS, &plen));
  uint16_t total = (uint16_t)(LS_KEY_CHARS + plen);
  uint8_t e[320];
  b.len = entry(e, sizeof(e), LS_ENTRY_NEW_SPOOL_FIELDS, seq, pay, total);
  assert(b.len && b.len <= sizeof(b.data));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf restoreEntry(const LsVendorRec& v, const LsFilamentRec& f,
                        const LsSpoolRec& s, uint32_t seq) {
  Buf b = {};
  uint8_t pay[768];
  pay[0] = LS_RESTORE_FLAG_VENDOR | LS_RESTORE_FLAG_FILAMENT;
  lsPutU32(pay + 1, seq - 2);
  lsPutU32(pay + 5, seq - 1);
  size_t pos = LS_RESTORE_OFF_RECORDS;
  assert(lsVendorEncode(v, pay + pos, LS_VENDOR_RECORD_BYTES) == LS_OK);
  pos += LS_VENDOR_RECORD_BYTES;
  assert(lsFilamentEncode(f, pay + pos, LS_FILAMENT_RECORD_BYTES) == LS_OK);
  pos += LS_FILAMENT_RECORD_BYTES;
  assert(lsSpoolEncode(s, pay + pos, LS_SPOOL_RECORD_BYTES) == LS_OK);
  pos += LS_SPOOL_RECORD_BYTES;
  uint8_t e[640];
  b.len = entry(e, sizeof(e), LS_ENTRY_RESTORE, seq, pay, (uint16_t)pos);
  assert(b.len && b.len <= sizeof(b.data));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf archiveEntry(uint32_t id, uint32_t seq) {
  Buf b = {};
  uint8_t pay[5] = {};
  pay[0] = LS_TYPE_SPOOL;
  lsPutU32(pay + 1, id);
  uint8_t e[64];
  b.len = entry(e, sizeof(e), LS_ENTRY_ARCHIVE, seq, pay, sizeof(pay));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf tagEntry(uint8_t op, const char* uid, uint8_t owner_type, uint32_t owner_id,
                    const char* fmt, uint32_t added, uint32_t seq) {
  Buf b = {};
  uint8_t pay[96] = {};
  uint8_t packed[LS_UID_PACK_BYTES];
  const uint8_t ulen = lsUidPack(uid, packed);
  assert(ulen > 0);
  const size_t flen = fmt ? strlen(fmt) : 0;
  pay[0] = op; pay[1] = ulen;
  memcpy(pay + 2, packed, sizeof(packed));
  pay[18] = owner_type;
  lsPutU32(pay + 19, owner_id);
  lsPutU32(pay + 23, added);
  pay[27] = (uint8_t)flen;
  if (flen) memcpy(pay + 28, fmt, flen);
  uint8_t e[160];
  b.len = entry(e, sizeof(e), LS_ENTRY_TAG, seq, pay, (uint16_t)(28 + flen));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf settingEntry(uint8_t which, const char* val, uint32_t seq) {
  Buf b = {};
  uint8_t pay[40] = {};
  const size_t n = strlen(val);
  pay[0] = which; pay[1] = (uint8_t)n;
  memcpy(pay + 2, val, n);
  uint8_t e[80];
  b.len = entry(e, sizeof(e), LS_ENTRY_SETTING, seq, pay, (uint16_t)(n + 2));
  memcpy(b.data, e, b.len);
  return b;
}
static Buf ackEntry(uint8_t slot, uint32_t ack, uint32_t seq) {
  Buf b = {};
  uint8_t pay[5];
  assert(lsPayloadAck(slot, ack, pay) == 5);
  uint8_t e[64];
  b.len = entry(e, sizeof(e), LS_ENTRY_ACK, seq, pay, 5);
  memcpy(b.data, e, b.len);
  return b;
}

static LsStatus apply(const Buf& b) {
  return lsStoreApplyEntry(&g, b.data, b.len);
}
static void applyOk(const Buf& b) {
  assert(apply(b) == LS_OK);
}
static void expectCorrupt(uint8_t* e, size_t len) {
  assert(lsStoreApplyEntry(&g, e, len) == LS_ERR_CORRUPT);
}

int main() {
  lsStoreInit(&g, "7K3M9QPX", 0);

  // ---- NEW_VENDOR / NEW_FILAMENT / NEW_SPOOL / NEW_FIELD_DEF ----
  LsVendorRec v = vendor(7, "KEYV0007"); v.rev_seq = 1;
  LsFilamentRec f = filament(3, "KEYF0003"); f.rev_seq = 2;
  LsSpoolRec s = spool(12, "KEY00012"); s.rev_seq = 3;
  LsFieldDef fd = fieldDef(); fd.rev_seq = 4;
  Buf eV = newVendorEntry(v, 1);
  Buf eF = newFilamentEntry(f, 2);
  Buf eS = newSpoolEntry(s, 3);
  Buf eD = newFieldDefEntry(fd, 4);
  applyOk(eV); applyOk(eV);
  applyOk(eF); applyOk(eF);
  applyOk(eS); applyOk(eS);
  applyOk(eD); applyOk(eD);
  assert(lsStoreFindVendorById(&g, 7) >= 0);
  assert(lsStoreFindFilamentById(&g, 3) >= 0);
  assert(lsStoreFindSpoolById(&g, 12) >= 0);
  assert(lsStoreFindFieldDef(&g, LS_TYPE_SPOOL, "note") >= 0);
  assert(g.seq == 4);
  // A stale whole record for the same key never rolls a newer record back.
  LsSpoolRec sNewer = s;
  sNewer.used_weight = 250.0f; sNewer.updated_at = 200; sNewer.rev_seq = 10;
  Buf ePatch = patchSpoolEntry(s, sNewer, 10);
  applyOk(ePatch);
  LsSpoolRec cur;
  assert(lsStoreFindSpoolRec(&g, 12, cur) == LS_OK && cur.used_weight == 250.0f);
  LsSpoolRec sOld = s;
  sOld.used_weight = 900.0f; sOld.rev_seq = 5;
  Buf eOldSpool = newSpoolEntry(sOld, 5);
  applyOk(eOldSpool);
  assert(lsStoreFindSpoolRec(&g, 12, cur) == LS_OK && cur.used_weight == 250.0f);
  // Same id with a different immutable key is refused, even if newer.
  LsSpoolRec sBadKey = s;
  sBadKey.ss_key[0] = 'Z'; sBadKey.rev_seq = 20;
  Buf eBadKey = newSpoolEntry(sBadKey, 20);
  assert(apply(eBadKey) == LS_ERR_DUPLICATE);

  // ---- FIELDS stale sequence is ignored ----
  LsSpoolRec patched = sNewer;
  patched.used_weight = 300.0f; patched.updated_at = 50;
  Buf eStaleFields = patchSpoolEntry(sNewer, patched, 7);
  assert(apply(eStaleFields) == LS_OK);
  assert(lsStoreFindSpoolRec(&g, 12, cur) == LS_OK && cur.used_weight == 250.0f);

  // ---- DELETE stale sequence is ignored; DELETE with current seq works ----
  Buf eStaleDel = deleteEntry(LS_TYPE_SPOOL, 12, 9);
  applyOk(eStaleDel);
  assert(lsStoreFindSpoolById(&g, 12) >= 0);
  Buf eDel = deleteEntry(LS_TYPE_SPOOL, 12, 11);
  applyOk(eDel); applyOk(eDel);
  assert(lsStoreFindSpoolById(&g, 12) < 0 && g.seq == 11);

  // ---- NEW_SPOOL_FIELDS: create, replay, stale, immutable key ----
  LsSpoolRec s2 = spool(13, "KEY00013");
  s2.rev_seq = 15; s2.updated_at = 300;
  Buf eNsf = newSpoolFieldsEntry(s2, "KEY00013", 15);
  applyOk(eNsf); applyOk(eNsf);
  assert(lsStoreFindSpoolById(&g, 13) >= 0);
  LsSpoolRec cur2;
  assert(lsStoreFindSpoolRec(&g, 13, cur2) == LS_OK && cur2.used_weight == 100.0f);
  LsSpoolRec s2New = s2;
  s2New.used_weight = 444.0f; s2New.updated_at = 400;
  Buf eNsfPatch = patchSpoolEntry(s2, s2New, 20);
  applyOk(eNsfPatch);
  assert(lsStoreFindSpoolRec(&g, 13, cur2) == LS_OK && cur2.used_weight == 444.0f);
  LsSpoolRec s2Old = s2; s2Old.used_weight = 777.0f;
  Buf eNsfOld = newSpoolFieldsEntry(s2Old, "KEY00013", 18);
  applyOk(eNsfOld);
  assert(lsStoreFindSpoolRec(&g, 13, cur2) == LS_OK && cur2.used_weight == 444.0f);
  LsSpoolRec s2Other = s2; s2Other.rev_seq = 21;
  Buf eNsfKey = newSpoolFieldsEntry(s2Other, "KTHERKYZ", 21);
  assert(apply(eNsfKey) == LS_ERR_DUPLICATE);

  // ---- TAG upsert, replay, wrong-owner remove, remove ----
  Buf eTag = tagEntry(1, "04:A1:B2:C3:D4:E5:F6", LS_TYPE_SPOOL, 13, "ntag", 77, 22);
  applyOk(eTag); applyOk(eTag);
  assert(lsStoreFindSpoolByTag(&g, "04A1B2C3D4E5F6") == lsStoreFindSpoolById(&g, 13));
  LsTagRec tr;
  assert(lsStoreTagGetForOwner(&g, LS_TYPE_SPOOL, 13, 0, tr));
  assert(strcmp(tr.format, "ntag") == 0 && tr.added == 77);
  // Tags and their free-text format survive a state image round trip.
  {
    static uint8_t state[LS_STATE_BYTES];
    static LsStore restored;
    assert(lsStateEncode(&g, state, sizeof(state)) == LS_STATE_BYTES);
    assert(lsStateDecode(&restored, state, sizeof(state)) == LS_OK);
    assert(lsStoreFindSpoolByTag(&restored, "04A1B2C3D4E5F6") ==
           lsStoreFindSpoolById(&restored, 13));
    LsTagRec rt;
    assert(lsStoreTagGetForOwner(&restored, LS_TYPE_SPOOL, 13, 0, rt));
    assert(strcmp(rt.format, "ntag") == 0 && rt.added == 77);
  }
  Buf eTagWrong = tagEntry(2, "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 99, "ntag", 0, 23);
  applyOk(eTagWrong);
  assert(lsStoreFindSpoolByTag(&g, "04A1B2C3D4E5F6") >= 0);
  Buf eTagDel = tagEntry(2, "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 13, "", 0, 24);
  applyOk(eTagDel); applyOk(eTagDel);
  assert(lsStoreFindSpoolByTag(&g, "04A1B2C3D4E5F6") < 0);
  assert(lsStoreTagCount(&g) == 0);

  // ---- SETTING and ACK ----
  Buf eCur = settingEntry(1, "USD", 25);
  Buf eRound = settingEntry(2, "true", 26);
  applyOk(eCur); applyOk(eCur);
  applyOk(eRound); applyOk(eRound);
  assert(strcmp(g.setting_currency, "USD") == 0 && g.setting_round_prices == 1);
  Buf eAck = ackEntry(1, 25, 27);
  applyOk(eAck); applyOk(eAck);
  assert(g.consumers[1].ack_seq == 25);
  assert(lsStoreSetSetting(&g, 9, "x") == LS_ERR_BAD_ARG);

  // ---- ARCHIVE, RESTORE (also replay), DELETE_KEY ----
  LsVendorRec v2 = vendor(8, "KEYV0008"); v2.rev_seq = 30;
  LsFilamentRec f2 = filament(4, "KEYF0004"); f2.vendor_id = 8; f2.rev_seq = 31;
  LsSpoolRec s3 = spool(14, "KEY00014"); s3.filament_id = 4; s3.rev_seq = 32;
  Buf eRest = restoreEntry(v2, f2, s3, 32);
  applyOk(eRest); applyOk(eRest);
  assert(lsStoreFindVendorById(&g, 8) >= 0);
  assert(lsStoreFindFilamentById(&g, 4) >= 0);
  assert(lsStoreFindSpoolById(&g, 14) >= 0);
  Buf eArch = archiveEntry(14, 33);
  applyOk(eArch); applyOk(eArch);
  assert(lsStoreFindSpoolById(&g, 14) < 0);
  Buf eRestAgain = restoreEntry(v2, f2, s3, 34);
  applyOk(eRestAgain); applyOk(eRestAgain);
  assert(lsStoreFindSpoolById(&g, 14) >= 0);
  LsSpoolRec r14;
  assert(lsStoreFindSpoolRec(&g, 14, r14) == LS_OK && r14.rev_seq == 34 && r14.archived == 0);

  // Restore validation: duplicate keys in one entry and invalid keys fail
  // without inserting anything; existing id with another key is refused.
  LsVendorRec dupV = vendor(30, "SAMEKEY1"); dupV.rev_seq = 40;
  LsFilamentRec dupF = filament(31, "SAMEKEY1"); dupF.vendor_id = 0; dupF.rev_seq = 41;
  LsSpoolRec dupS = spool(32, "KEY00032"); dupS.filament_id = 31; dupS.rev_seq = 42;
  Buf eDupRest = restoreEntry(dupV, dupF, dupS, 42);
  assert(apply(eDupRest) == LS_ERR_DUPLICATE);
  assert(lsStoreFindVendorById(&g, 30) < 0 && lsStoreFindFilamentById(&g, 31) < 0 &&
         lsStoreFindSpoolById(&g, 32) < 0);
  LsVendorRec badV = vendor(33, "bad!key1");
  Buf eBadRest = restoreEntry(badV, f2, s3, 43);
  assert(apply(eBadRest) == LS_ERR_CORRUPT);
  LsVendorRec clashV = vendor(8, "KEYV9999");
  Buf eClash = restoreEntry(clashV, f2, s3, 44);
  assert(apply(eClash) == LS_ERR_DUPLICATE);
  LsSpoolRec oldRest = s3; oldRest.used_weight = 999.0f; oldRest.rev_seq = 20;
  Buf eOldRest = restoreEntry(v2, f2, oldRest, 20);
  applyOk(eOldRest);
  assert(lsStoreFindSpoolRec(&g, 14, r14) == LS_OK && r14.used_weight == 100.0f);

  // Tag stored on active spool 14 is freed by DELETE_KEY for key/owner id.
  Buf eTag14 = tagEntry(1, "0A0B0C0D0E0F10", LS_TYPE_SPOOL, 14, "bambu", 5, 35);
  applyOk(eTag14);
  assert(lsStoreFindSpoolByTag(&g, "0A0B0C0D0E0F10") >= 0);
  Buf eDelKey = deleteKeyEntry(LS_TYPE_SPOOL, "KEY00014", 14, 36);
  applyOk(eDelKey); applyOk(eDelKey);
  assert(lsStoreFindSpoolByTag(&g, "0A0B0C0D0E0F10") < 0);
  assert(g.marks_count >= 1);

  // ---- Invalid payload lengths never change the store ----
  uint8_t state_before[LS_STATE_BYTES];
  assert(lsStateEncode(&g, state_before, sizeof(state_before)) == LS_STATE_BYTES);
  {
    uint8_t pay[512] = {};
    uint8_t e[600];
    size_t n;
    n = entry(e, sizeof(e), LS_ENTRY_DELETE, 50, pay, 4); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_ACK, 50, pay, 4); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_ARCHIVE, 50, pay, 4); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_RESTORE, 50, pay, 8); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_DELETE_KEY, 50, pay, 8); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_NEW_SPOOL_FIELDS, 50, pay, 14); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_TAG, 50, pay, 27); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_SETTING, 50, pay, 1); expectCorrupt(e, n);
    pay[0] = LS_TYPE_VENDOR; pay[1] = 1; pay[2] = 'x';
    n = entry(e, sizeof(e), LS_ENTRY_SETTING, 50, pay, 4); expectCorrupt(e, n);
    n = entry(e, sizeof(e), LS_ENTRY_NEW_VENDOR, 50, pay, 10); expectCorrupt(e, n);
    (void)n;
  }
  {
    uint8_t state_after[LS_STATE_BYTES];
    assert(lsStateEncode(&g, state_after, sizeof(state_after)) == LS_STATE_BYTES);
    assert(memcmp(state_before, state_after, LS_STATE_BYTES) == 0);
  }

  // ---- Stale restore after a later delete never resurrects a record ----
  {
    lsStoreInit(&g, "7K3M9QPX", 0);
    LsVendorRec vv = vendor(50, "KEYV0050"); vv.rev_seq = 9;
    LsFilamentRec ff = filament(51, "KEYF0051"); ff.vendor_id = 50; ff.rev_seq = 9;
    LsSpoolRec ss = spool(52, "KEY00052"); ss.filament_id = 51; ss.rev_seq = 9;
    Buf re = restoreEntry(vv, ff, ss, 10);
    applyOk(re);
    assert(lsStoreFindSpoolById(&g, 52) >= 0);
    Buf dv = deleteEntry(LS_TYPE_VENDOR, 50, 20);
    Buf df = deleteEntry(LS_TYPE_FILAMENT, 51, 21);
    Buf ds = deleteEntry(LS_TYPE_SPOOL, 52, 22);
    applyOk(dv); applyOk(df); applyOk(ds);
    assert(lsStoreFindSpoolById(&g, 52) < 0);
    assert(lsStoreFindVendorById(&g, 50) < 0 && lsStoreFindFilamentById(&g, 51) < 0);
    applyOk(re);  // replay stale restore at seq 10
    assert(lsStoreFindSpoolById(&g, 52) < 0);
    assert(lsStoreFindVendorById(&g, 50) < 0 && lsStoreFindFilamentById(&g, 51) < 0);
  }

  // ---- Field definition delete marks use a stable derived key: a stale
  //      NEW_FIELD_DEF never resurrects it, a newer one may recreate it ----
  {
    lsStoreInit(&g, "7K3M9QPX", 0);
    LsFieldDef fd1 = fieldDef(); fd1.rev_seq = 1;
    Buf e1 = newFieldDefEntry(fd1, 1);
    applyOk(e1);
    assert(lsStoreFindFieldDef(&g, LS_TYPE_SPOOL, "note") >= 0);
    Buf del = deleteEntry(LS_TYPE_FIELD_DEF, fd1.id, 5);
    applyOk(del);
    assert(lsStoreFindFieldDef(&g, LS_TYPE_SPOOL, "note") < 0);
    applyOk(e1);
    assert(lsStoreFindFieldDef(&g, LS_TYPE_SPOOL, "note") < 0);
    LsFieldDef fd2 = fieldDef(); fd2.rev_seq = 6;
    Buf e2 = newFieldDefEntry(fd2, 6);
    applyOk(e2);
    assert(lsStoreFindFieldDef(&g, LS_TYPE_SPOOL, "note") >= 0);
  }
  return 0;
}
'''

# Oops: remove the invalid placeholder line before running.
source = source.replace('    n = entry(e, sizeof(e), LS_ENTRY_UNKNOWN_TYPE_NOT_USED, 50, pay, 0);\n', '')

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source)
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp),
                    str(root / "src/services/local_store_format.cpp"),
                    str(root / "src/services/local_store_entries.cpp"),
                    str(root / "src/services/local_store.cpp"),
                    str(root / "src/services/local_store_state.cpp"),
                    str(root / "src/services/material_family.cpp"),
                    "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("local store apply: ok")
