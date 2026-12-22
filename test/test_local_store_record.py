"""Compile the local store record codecs and check every field of vendor,
filament, spool and field definition, the reserve, the format version and that
every single flipped bit of a record is detected through the CRC32
(services/local_store_format.cpp)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store.h"
#include <cassert>
#include <cstring>

static LsVendorRec makeVendor() {
  LsVendorRec v = {};
  v.id = 7;
  strcpy(v.ss_key, "H4N2RZ8B");
  v.rev_seq = 12;
  v.updated_at = 1734000000u;
  v.valid = LS_VENV_EMPTY_SPOOL_WEIGHT;
  strcpy(v.name, "Bambu Lab");
  v.empty_spool_weight = 196.0f;
  strcpy(v.external_id, "vendor-ext");
  lsExtraSet(&v.extra, "note", "hello");
  return v;
}

static LsFilamentRec makeFilament() {
  LsFilamentRec f = {};
  f.id = 3;
  strcpy(f.ss_key, "Q9T1VW5C");
  f.rev_seq = 21;
  f.updated_at = 1734000001u;
  f.valid = LS_FILV_PRICE | LS_FILV_WEIGHT | LS_FILV_SPOOL_WEIGHT |
            LS_FILV_EXTRUDER_TEMP | LS_FILV_BED_TEMP;
  f.vendor_id = 7;
  strcpy(f.material, "PLA");
  strcpy(f.name, "Matte Black");
  strcpy(f.article_number, "A-123");
  strcpy(f.external_id, "ext-42");
  strcpy(f.color_hex, "1A1A1AFF");
  strcpy(f.multi_color_hexes, "112233,445566");
  strcpy(f.multi_color_direction, "longitudinal");
  f.price = 24.99f;
  f.density = 1.24f;
  f.diameter = 1.75f;
  f.weight = 1000.0f;
  f.spool_weight = 196.0f;
  f.extruder_temp = 210;
  f.bed_temp = 60;
  lsExtraSet(&f.extra, "drying", "55 C, 8 h");
  return f;
}

static LsSpoolRec makeSpool() {
  LsSpoolRec s = {};
  s.id = 12;
  strcpy(s.ss_key, "7K3M9QPX");
  s.rev_seq = 50;
  s.updated_at = 1734000123u;
  s.valid = LS_SPV_FILAMENT | LS_SPV_USED | LS_SPV_INITIAL | LS_SPV_SPOOL_WEIGHT |
            LS_SPV_REGISTERED | LS_SPV_FIRST_USED | LS_SPV_LAST_USED;
  s.filament_id = 3;
  s.used_weight = 612.0f;
  s.initial_weight = 1000.0f;
  s.spool_weight = 196.0f;
  s.registered = 1733900000u;
  s.first_used = 1733900100u;
  s.last_used = 1734000000u;
  s.archived = 0;
  s.tag_count = 2;
  strcpy(s.tags[0].uid, "04:A1:B2:C3:D4:E5:F6");
  s.tags[0].format = LS_TAGFMT_NTAG;
  strcpy(s.tags[1].uid, "A1B2C3D4E5F60718293A4B5C6D7E8F90");
  s.tags[1].format = LS_TAGFMT_BAMBU;
  s.old_id_count = 3;
  s.old_ids[0] = 5; s.old_ids[1] = 6; s.old_ids[2] = 7;
  strcpy(s.location, "Shelf A");
  strcpy(s.lot_nr, "LOT-2026");
  lsExtraSet(&s.extra, "ss_tag", "04A1B2C3D4E5F6");
  return s;
}

static LsFieldDef makeFieldDef() {
  LsFieldDef d = {};
  d.id = 2;
  d.rev_seq = 9;
  d.updated_at = 1734000002u;
  d.target = LS_TYPE_SPOOL;
  d.field_type = LS_FT_TEXT;
  strcpy(d.key, "last_dried");
  strcpy(d.name, "Last dried");
  strcpy(d.default_value, "\"\"");
  return d;
}

static bool zeros(const uint8_t* p, size_t from, size_t to) {
  for (size_t i = from; i < to; i++) if (p[i] != 0) return false;
  return true;
}

int main() {
  // CRC32 test vector: "123456789" -> 0xCBF43926.
  assert(lsCrc32("123456789", 9) == 0xCBF43926u);

  // ---- Vendor round trip, field by field ----
  {
    LsVendorRec v = makeVendor();
    uint8_t buf[LS_VENDOR_RECORD_BYTES];
    assert(lsVendorEncode(v, buf, sizeof(buf)) == LS_OK);
    assert(buf[0] == LS_FORMAT_VERSION);
    assert(buf[1] == LS_TYPE_VENDOR);
    assert(!lsRecordEmpty(buf));
    assert(lsRecordId(buf) == v.id);
    char k[9]; lsRecordKey(buf, k); assert(strcmp(k, v.ss_key) == 0);
    assert(lsRecordRevSeq(buf) == v.rev_seq);
    assert(lsRecordUpdatedAt(buf) == v.updated_at);
    LsVendorRec d;
    assert(lsVendorDecode(buf, sizeof(buf), d) == LS_OK);
    assert(d.id == 7 && strcmp(d.ss_key, "H4N2RZ8B") == 0);
    assert(d.rev_seq == 12 && d.updated_at == 1734000000u);
    assert(d.valid == LS_VENV_EMPTY_SPOOL_WEIGHT);
    assert(strcmp(d.name, "Bambu Lab") == 0);
    assert(d.empty_spool_weight == 196.0f);
    assert(d.external_id[0] == 0 && d.extra.len == 0);  // cold fields not in hot
    uint8_t buf2[LS_VENDOR_RECORD_BYTES];
    assert(lsVendorEncode(d, buf2, sizeof(buf2)) == LS_OK);
    assert(memcmp(buf, buf2, sizeof(buf)) == 0);
    assert(zeros(buf, 100, sizeof(buf)));
    // Cold fields round trip through their own compact record.
    uint8_t cbuf[LS_VENDOR_COLD_BYTES];
    assert(lsVendorColdEncode(v, cbuf, sizeof(cbuf)) == LS_OK);
    LsVendorRec cd;
    assert(lsVendorColdDecode(cbuf, sizeof(cbuf), cd) == LS_OK);
    char val[64];
    assert(strcmp(cd.external_id, "vendor-ext") == 0);
    assert(lsExtraGet(&cd.extra, "note", val, sizeof(val)) && strcmp(val, "hello") == 0);
    // A newer format version is refused as LS-12 before any CRC check.
    buf[0] = LS_FORMAT_VERSION + 1;
    assert(lsVendorDecode(buf, sizeof(buf), d) == LS_ERR_FORMAT_NEWER);
    buf[0] = LS_FORMAT_VERSION;
    // Every single flipped bit is detected.
    for (size_t bit = 0; bit < sizeof(buf) * 8; bit++) {
      uint8_t bad[LS_VENDOR_RECORD_BYTES];
      memcpy(bad, buf, sizeof(buf));
      bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
      assert(lsVendorDecode(bad, sizeof(bad), d) != LS_OK);
    }
  }

  // ---- Filament round trip, field by field ----
  {
    LsFilamentRec f = makeFilament();
    uint8_t buf[LS_FILAMENT_RECORD_BYTES];
    assert(lsFilamentEncode(f, buf, sizeof(buf)) == LS_OK);
    assert(buf[0] == LS_FORMAT_VERSION && buf[1] == LS_TYPE_FILAMENT);
    LsFilamentRec d;
    assert(lsFilamentDecode(buf, sizeof(buf), d) == LS_OK);
    assert(d.id == 3 && strcmp(d.ss_key, "Q9T1VW5C") == 0);
    assert(d.rev_seq == 21 && d.updated_at == 1734000001u);
    assert(d.valid == f.valid);
    assert(d.vendor_id == 7);
    assert(strcmp(d.material, "PLA") == 0);
    assert(strcmp(d.name, "Matte Black") == 0);
    assert(strcmp(d.color_hex, "1A1A1AFF") == 0);
    assert(strcmp(d.multi_color_direction, "longitudinal") == 0);
    assert(d.density == 1.24f && d.diameter == 1.75f);
    assert(d.weight == 1000.0f && d.spool_weight == 196.0f);
    assert(d.extruder_temp == 210 && d.bed_temp == 60);
    assert(d.article_number[0] == 0 && d.external_id[0] == 0 &&
           d.multi_color_hexes[0] == 0 && d.extra.len == 0);
    uint8_t buf2[LS_FILAMENT_RECORD_BYTES];
    assert(lsFilamentEncode(d, buf2, sizeof(buf2)) == LS_OK);
    assert(memcmp(buf, buf2, sizeof(buf)) == 0);
    assert(zeros(buf, 210, sizeof(buf)));
    uint8_t cbuf[LS_FILAMENT_COLD_BYTES];
    assert(lsFilamentColdEncode(f, cbuf, sizeof(cbuf)) == LS_OK);
    LsFilamentRec cf;
    assert(lsFilamentColdDecode(cbuf, sizeof(cbuf), cf) == LS_OK);
    assert(strcmp(cf.article_number, "A-123") == 0);
    assert(strcmp(cf.external_id, "ext-42") == 0);
    assert(strcmp(cf.multi_color_hexes, "112233,445566") == 0);
    assert(cf.price == 24.99f);
    char val[64];
    assert(lsExtraGet(&cf.extra, "drying", val, sizeof(val)) && strcmp(val, "55 C, 8 h") == 0);
    for (size_t bit = 0; bit < sizeof(buf) * 8; bit++) {
      uint8_t bad[LS_FILAMENT_RECORD_BYTES];
      memcpy(bad, buf, sizeof(buf));
      bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
      assert(lsFilamentDecode(bad, sizeof(bad), d) != LS_OK);
    }
  }

  // ---- Spool round trip, field by field ----
  {
    LsSpoolRec s = makeSpool();
    uint8_t buf[LS_SPOOL_RECORD_BYTES];
    assert(lsSpoolEncode(s, buf, sizeof(buf)) == LS_OK);
    assert(buf[0] == LS_FORMAT_VERSION && buf[1] == LS_TYPE_SPOOL);
    LsSpoolRec d;
    assert(lsSpoolDecode(buf, sizeof(buf), d) == LS_OK);
    assert(d.id == 12 && strcmp(d.ss_key, "7K3M9QPX") == 0);
    assert(d.rev_seq == 50 && d.updated_at == 1734000123u);
    assert(d.valid == s.valid);
    assert(d.filament_id == 3);
    assert(d.used_weight == 612.0f && d.initial_weight == 1000.0f && d.spool_weight == 196.0f);
    assert(d.registered == 1733900000u && d.first_used == 1733900100u && d.last_used == 1734000000u);
    assert(d.archived == 0);
    assert(d.tag_count == 0);
    assert(strcmp(d.location, "Shelf A") == 0);
    assert(d.old_id_count == 0 && d.lot_nr[0] == 0 && d.extra.len == 0);
    uint8_t buf2[LS_SPOOL_RECORD_BYTES];
    assert(lsSpoolEncode(d, buf2, sizeof(buf2)) == LS_OK);
    assert(memcmp(buf, buf2, sizeof(buf)) == 0);
    LsSpoolRec sfull = s;
    sfull.price = 19.5f; sfull.valid |= LS_SPV_PRICE;
    uint8_t cbuf[LS_SPOOL_COLD_BYTES];
    assert(lsSpoolColdEncode(sfull, cbuf, sizeof(cbuf)) == LS_OK);
    LsSpoolRec cs;
    assert(lsSpoolColdDecode(cbuf, sizeof(cbuf), cs) == LS_OK);
    assert(cs.old_id_count == 3 && cs.old_ids[0] == 5 && cs.old_ids[1] == 6 && cs.old_ids[2] == 7);
    assert(strcmp(cs.lot_nr, "LOT-2026") == 0 && cs.price == 19.5f);
    char val[64];
    assert(lsExtraGet(&cs.extra, "ss_tag", val, sizeof(val)) && strcmp(val, "04A1B2C3D4E5F6") == 0);
    for (size_t bit = 0; bit < sizeof(buf) * 8; bit++) {
      uint8_t bad[LS_SPOOL_RECORD_BYTES];
      memcpy(bad, buf, sizeof(buf));
      bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
      assert(lsSpoolDecode(bad, sizeof(bad), d) != LS_OK);
    }
    // Archived flag and reserved-free empty fields survive.
    s.archived = 1; s.tag_count = 0; s.old_id_count = 0;
    assert(lsSpoolEncode(s, buf, sizeof(buf)) == LS_OK);
    assert(lsSpoolDecode(buf, sizeof(buf), d) == LS_OK && d.archived == 1 && d.tag_count == 0);
  }

  // ---- Field definition round trip ----
  {
    LsFieldDef f = makeFieldDef();
    uint8_t buf[LS_FIELD_DEF_RECORD_BYTES];
    assert(lsFieldDefEncode(f, buf, sizeof(buf)) == LS_OK);
    assert(buf[0] == LS_FORMAT_VERSION && buf[1] == LS_TYPE_FIELD_DEF);
    LsFieldDef d;
    assert(lsFieldDefDecode(buf, sizeof(buf), d) == LS_OK);
    assert(d.id == 2 && d.rev_seq == 9 && d.updated_at == 1734000002u);
    assert(d.target == LS_TYPE_SPOOL && d.field_type == LS_FT_TEXT);
    assert(strcmp(d.key, "last_dried") == 0 && strcmp(d.name, "Last dried") == 0);
    assert(strcmp(d.default_value, "\"\"") == 0);
    uint8_t buf2[LS_FIELD_DEF_RECORD_BYTES];
    assert(lsFieldDefEncode(d, buf2, sizeof(buf2)) == LS_OK);
    assert(memcmp(buf, buf2, sizeof(buf)) == 0);
    for (size_t bit = 0; bit < sizeof(buf) * 8; bit++) {
      uint8_t bad[LS_FIELD_DEF_RECORD_BYTES];
      memcpy(bad, buf, sizeof(buf));
      bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
      assert(lsFieldDefDecode(bad, sizeof(bad), d) != LS_OK);
    }
  }

  // A slot of zeros is empty, and a record of zeros is not valid.
  {
    uint8_t zero[LS_SPOOL_RECORD_BYTES] = {};
    LsSpoolRec d;
    assert(lsRecordEmpty(zero));
    assert(lsSpoolDecode(zero, sizeof(zero), d) != LS_OK);
  }

  // Missing density and diameter take the material default and 1.75 mm;
  // values already there are kept.
  {
    LsFilamentRec f = {};
    strcpy(f.material, "PLA");
    lsFilamentApplyDefaults(&f);
    assert(f.density == 1.24f && f.diameter == 1.75f);
    strcpy(f.material, "PETG");
    f.density = 0.0f; f.diameter = 0.0f;
    lsFilamentApplyDefaults(&f);
    assert(f.density == 1.27f && f.diameter == 1.75f);
    strcpy(f.material, "UNOBTAINIUM");
    f.density = 2.5f; f.diameter = 2.85f;
    lsFilamentApplyDefaults(&f);
    assert(f.density == 2.5f && f.diameter == 2.85f);
    f.density = 0.0f; f.diameter = 0.0f;
    lsFilamentApplyDefaults(&f);
    assert(f.density == 0.0f && f.diameter == 1.75f);
  }

  // Extra fields: set replaces, get returns, remove deletes.
  {
    LsExtra e = {};
    lsExtraClear(&e);
    assert(lsExtraSet(&e, "last_dried", "2026-12-01"));
    assert(lsExtraSet(&e, "tag", "04A1B2C3D4E5F6"));
    char out[64];
    assert(lsExtraGet(&e, "last_dried", out, sizeof(out)));
    assert(strcmp(out, "2026-12-01") == 0);
    assert(lsExtraSet(&e, "last_dried", "2026-12-02"));
    assert(lsExtraGet(&e, "last_dried", out, sizeof(out)));
    assert(strcmp(out, "2026-12-02") == 0);
    assert(lsExtraRemove(&e, "tag"));
    assert(!lsExtraGet(&e, "tag", out, sizeof(out)));
    assert(lsExtraGet(&e, "last_dried", out, sizeof(out)));
    assert(!lsExtraGet(&e, "missing", out, sizeof(out)));
    // Too long a key or value is refused, not truncated.
    char longkey[60]; memset(longkey, 'k', sizeof(longkey) - 1); longkey[sizeof(longkey) - 1] = '\0';
    assert(!lsExtraSet(&e, longkey, "x"));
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
print("local store record: ok")
