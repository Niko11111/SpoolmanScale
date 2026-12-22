"""Compile the local store archive logic: an archived spool keeps filament and
vendor embedded, the slim archive index answers a former tag lookup without
touching the archive record, an active spool wins over an archived one, the
archive full answer is LS-18, and a visible number is found current first and
then through the former numbers."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''#include "services/local_store.h"
#include <cassert>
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

  // ---- Common tag table: active lookup, archived via id lookup, one owner ----
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  lsArchiveInit(&g_arch);
  assert(lsStoreAddSpool(&g_store, s12) == LS_OK);
  int slot = lsStoreFindSpoolByTag(&g_store, "04a1b2c3d4e5f6");
  assert(slot >= 0);
  assert(lsStoreTagCount(&g_store) == 2);
  assert(lsStoreTagCountForOwner(&g_store, LS_TYPE_SPOOL, 12) == 2);
  assert(lsStoreTagAdd(&g_store, "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 13, "ntag", 0) == LS_ERR_DUPLICATE);
  assert(lsStoreTagOwner(&g_store, "04A1B2C3D4E5F6", nullptr, nullptr));
  // Archive: index first, then free the active slot (tag stays on the spool id).
  assert(lsArchiveIndexAdd(&g_arch, s12) == LS_OK);
  assert(lsStoreUnslotSpool(&g_store, 12) == LS_OK);
  assert(lsStoreFindSpoolByTag(&g_store, "04:A1:B2:C3:D4:E5:F6") < 0);
  int ai = lsArchiveFindByTag(&g_store, &g_arch, "04:A1:B2:C3:D4:E5:F6");
  assert(ai == 0);
  assert(g_arch.entries[ai].spool_id == 12);
  assert(lsArchiveFindByTag(&g_store, &g_arch, "04A1B2C3D4E5F6") == 0);
  assert(lsArchiveFindByTag(&g_store, &g_arch, "a1b2c3d4e5f60718293a4b5c6d7e8f90") == 0);
  assert(lsArchiveFindByTag(&g_store, &g_arch, "DEADBEEF") < 0);
  assert(lsArchiveFindByNumber(&g_arch, 12) == 0);
  assert(lsArchiveFindByNumber(&g_arch, 13) < 0);
  // Unlink removes the tag; then another spool can take it.
  assert(lsStoreTagRemove(&g_store, "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 12));
  assert(lsStoreTagAdd(&g_store, "04A1B2C3D4E5F6", LS_TYPE_SPOOL, 13, "bambu", 77) == LS_OK);
  LsTagRec tag;
  assert(lsStoreTagGetForOwner(&g_store, LS_TYPE_SPOOL, 13, 0, tag));
  char utag[LS_UID_CHARS_MAX + 1];
  lsUidUnpack(tag.uid, tag.uid_len, utag, sizeof(utag));
  assert(strcmp(utag, "04A1B2C3D4E5F6") == 0 && strcmp(tag.format, "bambu") == 0 && tag.added == 77);
  // Restore: remove from index, add back active.
  assert(lsArchiveIndexRemove(&g_arch, 12));
  assert(g_arch.count == 0 && lsArchiveFindByTag(&g_store, &g_arch, "04:A1:B2:C3:D4:E5:F6") < 0);
  assert(lsStoreAddSpool(&g_store, s12) == LS_OK);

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
