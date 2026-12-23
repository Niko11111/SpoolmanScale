"""Compile the local store ss_key logic: Crockford Base32 without I, L, O
and U, eight characters, unique across vendors, filaments and spools, and
immutable once a record exists."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store.h"
#include <cassert>
#include <cstring>

static LsStore g_store;
static LsSpoolRec spool(uint32_t id, const char* key) {
  LsSpoolRec s = {};
  s.id = id;
  strcpy(s.ss_key, key);
  s.valid = LS_SPV_USED;
  s.used_weight = 500.0f;
  return s;
}

int main() {
  // ---- Alphabet and shape ----
  assert(lsKeyValid("00000000"));
  assert(lsKeyValid("ABCDEFGH"));
  assert(lsKeyValid("ZZZZZZZZ"));
  assert(!lsKeyValid("abcdefgh"));    // lowercase is not the stored form
  assert(!lsKeyValid("IIIIIIII"));    // I is not in Crockford Base32
  assert(!lsKeyValid("LLLLLLLL"));    // L not either
  assert(!lsKeyValid("OOOOOOOO"));    // O not either
  assert(!lsKeyValid("UUUUUUUU"));    // U not either
  assert(!lsKeyValid("0123456"));     // too short
  assert(!lsKeyValid("012345678"));   // too long
  assert(!lsKeyValid(""));
  assert(!lsKeyValid(nullptr));

  char k[LS_KEY_CHARS + 1];
  lsKeyMake(0, k);
  assert(strcmp(k, "00000000") == 0);
  lsKeyMake(1, k);
  assert(strcmp(k, "00000001") == 0);
  lsKeyMake(0xFFFFFFFFFFull, k);
  assert(strcmp(k, "ZZZZZZZZ") == 0);
  assert(lsKeyValid(k));

  // 200 keys from consecutive values are all valid and all different.
  for (uint64_t i = 0; i < 200; i++) {
    char a[9], b[9];
    lsKeyMake(i * 7919u + 13u, a);
    lsKeyMake((i + 1u) * 7919u + 13u, b);
    assert(lsKeyValid(a));
    assert(strcmp(a, b) != 0);
    for (size_t j = 0; j < LS_KEY_CHARS; j++) {
      assert(strchr("ILOU", a[j]) == nullptr);
    }
  }

  // ---- Validated when a record is added ----
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  assert(lsStoreAddSpool(&g_store, spool(1, "badkey")) == LS_ERR_BAD_ARG);
  assert(lsStoreAddSpool(&g_store, spool(2, "H4N2RZ8B")) == LS_OK);

  // ---- Unique across all three record types ----
  LsVendorRec v = {};
  v.id = 1;
  strcpy(v.ss_key, "H4N2RZ8B");
  strcpy(v.name, "Vendor");
  assert(lsStoreAddVendor(&g_store, v) == LS_ERR_DUPLICATE);
  LsFilamentRec f = {};
  f.id = 1;
  strcpy(f.ss_key, "H4N2RZ8B");
  strcpy(f.material, "PLA");
  strcpy(f.name, "Filament");
  f.density = 1.24f; f.diameter = 1.75f;
  assert(lsStoreAddFilament(&g_store, f) == LS_ERR_DUPLICATE);
  assert(lsStoreAddSpool(&g_store, spool(3, "H4N2RZ8B")) == LS_ERR_DUPLICATE);
  assert(lsStoreKeyTaken(&g_store, "H4N2RZ8B"));
  assert(!lsStoreKeyTaken(&g_store, "Q9T1VW5C"));

  strcpy(f.ss_key, "Q9T1VW5C");
  assert(lsStoreAddFilament(&g_store, f) == LS_OK);
  assert(lsStoreAddSpool(&g_store, spool(4, "Q9T1VW5C")) == LS_ERR_DUPLICATE);
  strcpy(v.ss_key, "7K3M9QPX");
  assert(lsStoreAddVendor(&g_store, v) == LS_OK);
  assert(lsStoreAddSpool(&g_store, spool(5, "7K3M9QPX")) == LS_ERR_DUPLICATE);

  // ---- Immutable: a patch changing fields leaves ss_key alone ----
  LsSpoolRec before;
  assert(lsStoreFindSpoolRec(&g_store, 2, before) == LS_OK);
  LsSpoolRec after = before;
  after.used_weight = 123.0f;
  strcpy(after.location, "Box B");
  after.updated_at = 555;
  uint8_t pay[256]; size_t plen = 0;
  assert(lsPatchEncodeSpool(before, after, pay, sizeof(pay), &plen));
  uint8_t ent[sizeof(pay) + LS_ENTRY_OVERHEAD];
  LsEntryView ev = {};
  ev.type = LS_ENTRY_FIELDS; ev.seq = 10;
  strcpy(ev.inventory_id, "7K3M9QPX");
  ev.payload = pay; ev.payload_len = (uint16_t)plen;
  size_t en = lsEntryEncode(ev, ent, sizeof(ent));
  assert(en > 0);
  assert(lsStoreApplyEntry(&g_store, ent, en) == LS_OK);
  LsSpoolRec now;
  assert(lsStoreFindSpoolRec(&g_store, 2, now) == LS_OK);
  assert(strcmp(now.ss_key, "H4N2RZ8B") == 0);
  assert(now.used_weight == 123.0f && strcmp(now.location, "Box B") == 0);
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
print("local store keys: ok")
