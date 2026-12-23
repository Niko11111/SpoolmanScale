"""Compile the local store archive logic: an archived spool keeps filament and
vendor embedded, the archive index answers a former tag lookup without
touching the archive record, archiving frees the common tag and keeps the UID
in the archive index, the archive full answer is LS-18, visible numbers find
the current number and lsSpoolHasOldId checks former numbers, and archive
comments hold three maximum-size (4 KB UTF-8) comments."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''#include "services/local_store.h"
#include <cassert>
#include <cstdio>
#include <cstring>

static LsStore g_store;
static LsArchiveIndex g_arch;
static uint8_t g_recbuf[LS_ARCHIVE_RECORD_BYTES];

static LsSpoolRec spool(uint32_t id, const char* key) {
  LsSpoolRec s = {};
  s.id = id;
  strcpy(s.ss_key, key);
  s.rev_seq = 50;
  s.updated_at = 12345;
  s.valid = LS_SPV_FILAMENT | LS_SPV_USED | LS_SPV_INITIAL;
  s.filament_id = 3;
  s.used_weight = 388.0f;
  s.initial_weight = 1000.0f;
  strcpy(s.location, "Shelf A");
  return s;
}

int main() {
  LsSpoolRec s12 = spool(12, "KEY00012");
  s12.tag_count = 2;
  strcpy(s12.tags[0].uid, "04:A1:B2:C3:D4:E5:F6");
  s12.tags[0].format = LS_TAGFMT_NTAG;
  strcpy(s12.tags[1].uid, "A1B2C3D4E5F60718293A4B5C6D7E8F90");
  s12.tags[1].format = LS_TAGFMT_BAMBU;
  s12.old_id_count = 2; s12.old_ids[0] = 4; s12.old_ids[1] = 5;
  strcpy(s12.lot_nr, "LOT-1");
  s12.price = 24.5f; s12.valid |= LS_SPV_PRICE;
  LsFilamentRec f3 = {};
  f3.id = 3; strcpy(f3.ss_key, "KEYF0003"); f3.vendor_id = 7;
  strcpy(f3.material, "PLA"); strcpy(f3.name, "Matte Black");
  f3.density = 1.24f; f3.diameter = 1.75f;
  strcpy(f3.article_number, "A-1"); strcpy(f3.external_id, "ext-1");
  LsVendorRec v7 = {};
  v7.id = 7; strcpy(v7.ss_key, "KEYV0007"); strcpy(v7.name, "Bambu Lab");
  v7.valid = LS_VENV_EMPTY_SPOOL_WEIGHT; v7.empty_spool_weight = 196.0f;
  strcpy(v7.external_id, "vendor-ext");

  // ---- Archive record embeds hot records, cold records and comments ----
  LsArchiveInput in = { &s12, &f3, &v7, { "spool comment", "fil comment", "vendor comment" } };
  assert(lsArchiveRecordEncodeFull(in, g_recbuf, sizeof(g_recbuf)) == LS_ARCHIVE_RECORD_BYTES);
  LsSpoolRec ds = {}; LsFilamentRec df = {}; LsVendorRec dv = {};
  char cs[64] = "", cf[64] = "", cv[64] = "";
  LsArchiveDecoded dec = { &ds, &df, &dv, { { cs, cf, cv }, { sizeof(cs), sizeof(cf), sizeof(cv) } } };
  assert(lsArchiveRecordDecodeInto(g_recbuf, sizeof(g_recbuf), dec) == LS_OK);
  assert(ds.id == 12 && strcmp(ds.ss_key, "KEY00012") == 0 && ds.rev_seq == 50);
  assert(strcmp(ds.lot_nr, "LOT-1") == 0 && ds.price == 24.5f);
  assert(ds.old_id_count == 2 && ds.old_ids[1] == 5);
  assert(strcmp(df.article_number, "A-1") == 0 && strcmp(df.external_id, "ext-1") == 0);
  assert(dv.id == 7 && strcmp(dv.name, "Bambu Lab") == 0 && dv.empty_spool_weight == 196.0f);
  assert(strcmp(dv.external_id, "vendor-ext") == 0);
  assert(strcmp(cs, "spool comment") == 0 && strcmp(cf, "fil comment") == 0 &&
         strcmp(cv, "vendor comment") == 0);
  // Three maximum comments fit: one 1024-char ASCII and two 4096-byte UTF-8.
  {
    static char ascii[1025];
    static char utf8[4097];
    memset(ascii, 'A', 1024); ascii[1024] = '\0';
    for (int i = 0; i < 1024; i++) {
      utf8[i * 4] = (char)0xF0; utf8[i * 4 + 1] = (char)0x9F;
      utf8[i * 4 + 2] = (char)0x98; utf8[i * 4 + 3] = (char)0x80;
    }
    utf8[4096] = '\0';
    assert(lsCommentValid(ascii) && lsCommentValid(utf8));
    LsArchiveInput full = { &s12, &f3, &v7, { ascii, utf8, utf8 } };
    static uint8_t fullrec[LS_ARCHIVE_RECORD_BYTES];
    assert(lsArchiveRecordEncodeFull(full, fullrec, sizeof(fullrec)) == LS_ARCHIVE_RECORD_BYTES);
    static char outa[4097], outb[4097], outc[4097];
    LsArchiveDecoded fulldec = { &ds, &df, &dv,
      { { outa, outb, outc }, { sizeof(outa), sizeof(outb), sizeof(outc) } } };
    assert(lsArchiveRecordDecodeInto(fullrec, sizeof(fullrec), fulldec) == LS_OK);
    assert(strcmp(outa, ascii) == 0 && strcmp(outb, utf8) == 0 && strcmp(outc, utf8) == 0);
    // Overlong comments are rejected instead of silently cut.
    static char too_many[1026];
    memset(too_many, 'B', 1025); too_many[1025] = '\0';
    LsArchiveInput bad = { &s12, &f3, &v7, { too_many, nullptr, nullptr } };
    assert(!lsCommentValid(too_many));
    assert(lsArchiveRecordEncodeFull(bad, fullrec, sizeof(fullrec)) == 0);
  }
  for (size_t bit = 0; bit < LS_ARCHIVE_RECORD_BYTES * 8; bit += 97) {
    uint8_t bad[LS_ARCHIVE_RECORD_BYTES];
    memcpy(bad, g_recbuf, sizeof(bad));
    bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    assert(lsArchiveRecordDecode(bad, sizeof(bad), ds, df, dv) != LS_OK);
  }
  LsArchiveIndexEntry e;
  assert(lsArchiveRecordReadIndex(g_recbuf, sizeof(g_recbuf), e) == LS_OK);
  assert(e.spool_id == 12 && e.rev_seq == 50);
  char ek[LS_KEY_CHARS + 1];
  lsArchiveIndexEntryKey(&e, ek);
  assert(strncmp(ek, "KEY00012", LS_KEY_CHARS) == 0);
  assert(lsArchiveIndexEntryValid(&e));

  // ---- Common tag table: active lookup, archived via former tag pool ----
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  lsArchiveInit(&g_arch);
  assert(lsStoreAddSpool(&g_store, s12) == LS_OK);
  int slot = lsStoreFindSpoolByTag(&g_store, "04a1b2c3d4e5f6");
  assert(slot >= 0);
  assert(lsStoreTagCount(&g_store) == 2);
  assert(lsStoreTagCountForOwner(&g_store, LS_TYPE_SPOOL, 12) == 2);
  LsTagRef dup = { "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 13, "ntag", 0 };
  assert(lsStoreTagAdd(&g_store, dup) == LS_ERR_DUPLICATE);
  assert(lsStoreTagOwner(&g_store, "04A1B2C3D4E5F6", nullptr, nullptr));
  // Archive: index first, then free the active slot and its common tags.
  assert(lsArchiveIndexAdd(&g_arch, s12) == LS_OK);
  assert(lsStoreUnslotSpool(&g_store, 12) == LS_OK);
  assert(lsStoreFindSpoolByTag(&g_store, "04:A1:B2:C3:D4:E5:F6") < 0);
  assert(lsStoreTagCount(&g_store) == 0);
  int ai = lsArchiveFindByTag(&g_store, &g_arch, "04:A1:B2:C3:D4:E5:F6");
  assert(ai == 0);
  assert(g_arch.entries[ai].spool_id == 12);
  assert(lsArchiveFindByTag(&g_store, &g_arch, "04A1B2C3D4E5F6") == 0);
  assert(lsArchiveFindByTag(&g_arch, "a1b2c3d4e5f60718293a4b5c6d7e8f90") == 0);
  assert(lsArchiveFindByTag(&g_store, &g_arch, "DEADBEEF") < 0);
  assert(lsArchiveFindByNumber(&g_arch, 12) == 0);
  assert(lsArchiveFindByNumber(&g_arch, 13) < 0);
  assert(lsArchiveTagCountForSlot(&g_arch, 0) == 2);
  LsTagRec atag;
  assert(lsArchiveTagGetForSlot(&g_arch, 0, 0, atag) && atag.uid_len == 7);
  // The freed UID goes to an active spool; active lookup wins, the former tag
  // still resolves to the archived spool in the archive index.
  assert(lsStoreAddSpool(&g_store, spool(13, "KEY00013")) == LS_OK);
  LsTagRef take = { "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 13, "bambu", 77 };
  assert(lsStoreTagAdd(&g_store, take) == LS_OK);
  assert(lsStoreFindSpoolByTag(&g_store, "04A1B2C3D4E5F6") == lsStoreFindSpoolById(&g_store, 13));
  assert(lsArchiveFindByTag(&g_arch, "04A1B2C3D4E5F6") == 0);
  LsTagRec tag;
  assert(lsStoreTagGetForOwner(&g_store, LS_TYPE_SPOOL, 13, 0, tag));
  char utag[LS_UID_CHARS_MAX + 1];
  lsUidUnpack(tag.uid, tag.uid_len, utag, sizeof(utag));
  assert(strcmp(utag, "04A1B2C3D4E5F6") == 0 && strcmp(tag.format, "bambu") == 0 && tag.added == 77);
  // Unlink removes the tag; then another spool can take it.
  assert(lsStoreTagRemove(&g_store, "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 13));
  assert(lsStoreTagAdd(&g_store, take) == LS_OK);
  // Restore: remove from index, add back active.
  assert(lsArchiveIndexRemove(&g_arch, 12));
  assert(g_arch.count == 0 && lsArchiveFindByTag(&g_store, &g_arch, "04:A1:B2:C3:D4:E5:F6") < 0);
  assert(g_arch.tag_count == 0);
  assert(lsStoreAddSpool(&g_store, s12) == LS_OK);

  // ---- More than two tags per spool: archive frees all and keeps them ----
  {
    LsStore st;
    LsArchiveIndex ar;
    lsStoreInit(&st, "7K3M9QPX", 0);
    lsArchiveInit(&ar);
    LsSpoolRec s20 = spool(20, "KEY00020");
    assert(lsStoreAddSpool(&st, s20) == LS_OK);
    const char* uids[3] = { "04A1B2C3D4E5F6", "A1B2C3D4E5F60718293A4B5C6D7E8F90", "0A0B0C0D0E0F10" };
    for (int i = 0; i < 3; i++) {
      LsTagRef tr = { uids[i], LS_TYPE_SPOOL, 20, "ntag", (uint32_t)(i + 1) };
      assert(lsStoreTagAdd(&st, tr) == LS_OK);
    }
    assert(lsStoreTagCountForOwner(&st, LS_TYPE_SPOOL, 20) == 3);
    assert(lsStoreArchiveSpool(&st, &ar, 20) == LS_OK);
    assert(lsStoreTagCount(&st) == 0);
    assert(lsStoreFindSpoolById(&st, 20) < 0);
    for (int i = 0; i < 3; i++)
      assert(lsArchiveFindByTag(&st, &ar, uids[i]) == 0);
    // Even after another spool takes a former UID, both lookups stay distinct.
    LsSpoolRec s21 = spool(21, "KEY00021");
    assert(lsStoreAddSpool(&st, s21) == LS_OK);
    LsTagRef tr = { uids[0], LS_TYPE_SPOOL, 21, "ntag", 9 };
    assert(lsStoreTagAdd(&st, tr) == LS_OK);
    assert(lsStoreFindSpoolByTag(&st, uids[0]) == lsStoreFindSpoolById(&st, 21));
    assert(lsArchiveFindByTag(&st, &ar, uids[0]) == 0);
  }


  // ---- Same UID archived on two spools: both former associations survive ----
  {
    LsStore st;
    LsArchiveIndex ar;
    lsStoreInit(&st, "7K3M9QPX", 0);
    lsArchiveInit(&ar);
    const char* uid = "04A1B2C3D4E5F6";
    assert(lsStoreAddSpool(&st, spool(1, "KEY00001")) == LS_OK);
    LsTagRef tr1 = { uid, LS_TYPE_SPOOL, 1, "ntag", 1 };
    assert(lsStoreTagAdd(&st, tr1) == LS_OK);
    assert(lsStoreArchiveSpool(&st, &ar, 1) == LS_OK);
    assert(lsStoreAddSpool(&st, spool(2, "KEY00002")) == LS_OK);
    LsTagRef tr2 = { uid, LS_TYPE_SPOOL, 2, "ntag", 2 };
    assert(lsStoreTagAdd(&st, tr2) == LS_OK);
    assert(lsStoreArchiveSpool(&st, &ar, 2) == LS_OK);
    assert(ar.count == 2 && ar.tag_count == 2);
    assert(lsArchiveTagCountForSlot(&ar, 0) == 1);
    assert(lsArchiveTagCountForSlot(&ar, 1) == 1);
    assert(lsArchiveFindByTag(&ar, uid) == 1);
    assert(lsArchiveIndexRemove(&ar, 2));
    assert(lsArchiveFindByTag(&ar, uid) == 0);
    assert(lsArchiveTagCountForSlot(&ar, 0) == 1);
    assert(lsArchiveTagCountForSlot(&ar, 1) == 0);
    assert(lsArchiveIndexRemove(&ar, 1));
    assert(ar.tag_count == 0);
  }

  // ---- Former tag pool boundary: 666 x 3 tags fill 1998 entries, the
  //      667th spool with 3 tags fails with LS_ERR_ARCHIVE_TAG_FULL and
  //      rolls back its archive entry and tags, keeping the spool active ----
  {
    LsStore st;
    LsArchiveIndex ar;
    lsStoreInit(&st, "7K3M9QPX", 0);
    lsArchiveInit(&ar);
    for (uint32_t i = 1; i <= 666; i++) {
      char key[9], uid[32];
      lsKeyMake(20000 + i, key);
      assert(lsStoreAddSpool(&st, spool(i, key)) == LS_OK);
      for (int j = 0; j < 3; j++) {
        snprintf(uid, sizeof(uid), "0A%014X%02X", (unsigned)i, (unsigned)j);
        LsTagRef tr = { uid, LS_TYPE_SPOOL, i, "ntag", i };
        assert(lsStoreTagAdd(&st, tr) == LS_OK);
      }
      assert(lsStoreArchiveSpool(&st, &ar, i) == LS_OK);
    }
    assert(ar.count == 666 && ar.tag_count == 1998);
    char key[9], uid[32];
    lsKeyMake(30000, key);
    assert(lsStoreAddSpool(&st, spool(667, key)) == LS_OK);
    for (int j = 0; j < 3; j++) {
      snprintf(uid, sizeof(uid), "0B%014X%02X", 667u, (unsigned)j);
      LsTagRef tr = { uid, LS_TYPE_SPOOL, 667, "ntag", 667 };
      assert(lsStoreTagAdd(&st, tr) == LS_OK);
    }
    assert(lsStoreArchiveSpool(&st, &ar, 667) == LS_ERR_ARCHIVE_TAG_FULL);
    assert(ar.count == 666 && ar.tag_count == 1998);
    assert(lsStoreFindSpoolById(&st, 667) >= 0);
    assert(lsStoreTagCountForOwner(&st, LS_TYPE_SPOOL, 667) == 3);
  }

  // ---- Visible number: current number first ----
  {
    LsStore st;
    lsStoreInit(&st, "7K3M9QPX", 0);
    LsSpoolRec a = spool(5, "KEYA0005");
    LsSpoolRec b = spool(7, "KEYB0007");
    assert(lsStoreAddSpool(&st, a) == LS_OK);
    assert(lsStoreAddSpool(&st, b) == LS_OK);
    assert(lsStoreFindSpoolByNumber(&st, 5) == lsStoreFindSpoolById(&st, 5));
    assert(lsStoreFindSpoolByNumber(&st, 7) == lsStoreFindSpoolById(&st, 7));
    assert(lsStoreFindSpoolByNumber(&st, 99) < 0);
    assert(lsSpoolHasOldId(s12, 4) && lsSpoolHasOldId(s12, 5));
    assert(!lsSpoolHasOldId(s12, 99) && !lsSpoolHasOldId(s12, 0));
  }

  // ---- Archive full on the 2001st entry: LS-18 ----
  {
    lsArchiveInit(&g_arch);
    for (uint32_t i = 1; i <= 2000; i++) {
      LsSpoolRec s = spool(i, "KEY00000");
      lsKeyMake(9000 + i, s.ss_key);
      assert(lsArchiveIndexAdd(&g_arch, s) == LS_OK);
    }
    LsSpoolRec s = spool(2001, "KEY00000");
    lsKeyMake(99999, s.ss_key);
    assert(lsArchiveIndexAdd(&g_arch, s) == LS_ERR_ARCHIVE_FULL);
    assert(g_arch.count == 2000);
  }
  return 0;
}
'''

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
print("local store archive: ok")
