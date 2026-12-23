"""Compile the local store limits: 400 active spools (LS-09), 2000 archived
spools (LS-18), 100 vendors, 400 filaments, comments up to 1024 characters
and 4096 UTF-8 bytes with a 200 character preview, and that a visible spool
number is never given out twice."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store.h"
#include <cassert>
#include <cstdio>
#include <cstring>

static LsStore g_store;
static LsArchiveIndex g_archive;
static uint8_t g_state[LS_STATE_BYTES];

static LsSpoolRec spool(uint32_t id, const char* key) {
  LsSpoolRec s = {};
  s.id = id;
  strcpy(s.ss_key, key);
  s.valid = LS_SPV_FILAMENT | LS_SPV_USED;
  s.filament_id = 1;
  s.used_weight = 100.0f;
  return s;
}

int main() {
  // ---- 400 active spools ----
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  for (uint32_t i = 1; i <= 400; i++) {
    char key[9];
    lsKeyMake(1000 + i, key);
    assert(lsStoreAddSpool(&g_store, spool(i, key)) == LS_OK);
  }
  {
    char key[9];
    lsKeyMake(1401, key);
    assert(lsStoreAddSpool(&g_store, spool(401, key)) == LS_ERR_LIMIT);  // LS-09
  }
  // Deleting one frees exactly one slot again.
  assert(lsStoreDeleteRecord(&g_store, LS_TYPE_SPOOL, 400, 1) == LS_OK);
  {
    char key[9];
    lsKeyMake(1402, key);
    assert(lsStoreAddSpool(&g_store, spool(402, key)) == LS_OK);
    lsKeyMake(1403, key);
    assert(lsStoreAddSpool(&g_store, spool(403, key)) == LS_ERR_LIMIT);
  }

  // ---- 100 vendors ----
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  for (uint32_t i = 1; i <= 100; i++) {
    LsVendorRec v = {};
    v.id = i;
    lsKeyMake(2000 + i, v.ss_key);
    snprintf(v.name, sizeof(v.name), "Vendor %u", i);
    assert(lsStoreAddVendor(&g_store, v) == LS_OK);
  }
  {
    LsVendorRec v = {};
    v.id = 101;
    lsKeyMake(2101, v.ss_key);
    snprintf(v.name, sizeof(v.name), "Vendor 101");
    assert(lsStoreAddVendor(&g_store, v) == LS_ERR_LIMIT);
  }

  // ---- 400 filaments ----
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  for (uint32_t i = 1; i <= 400; i++) {
    LsFilamentRec f = {};
    f.id = i;
    lsKeyMake(3000 + i, f.ss_key);
    f.vendor_id = 1;
    strcpy(f.material, "PLA");
    snprintf(f.name, sizeof(f.name), "Filament %u", i);
    f.density = 1.24f;
    f.diameter = 1.75f;
    assert(lsStoreAddFilament(&g_store, f) == LS_OK);
  }
  {
    LsFilamentRec f = {};
    f.id = 401;
    lsKeyMake(3401, f.ss_key);
    f.vendor_id = 1;
    strcpy(f.material, "PLA");
    strcpy(f.name, "Filament 401");
    f.density = 1.24f; f.diameter = 1.75f;
    assert(lsStoreAddFilament(&g_store, f) == LS_ERR_LIMIT);
  }

  // ---- Archive full: 2000 archived spools, the 2001st is LS-18 ----
  lsArchiveInit(&g_archive);
  for (uint32_t i = 1; i <= 2000; i++) {
    LsSpoolRec s = spool(i, "KEY00000");
    lsKeyMake(5000 + i, s.ss_key);
    s.rev_seq = i;
    assert(lsArchiveIndexAdd(&g_archive, s) == LS_OK);
  }
  {
    LsSpoolRec s = spool(2001, "KEY00000");
    lsKeyMake(9999, s.ss_key);
    assert(lsArchiveIndexAdd(&g_archive, s) == LS_ERR_ARCHIVE_FULL);  // LS-18
  }
  assert(g_archive.count == 2000);

  // ---- Comment: 1024 characters, up to 4096 UTF-8 bytes ----
  {
    char big[LS_MAX_COMMENT_BYTES + 8];
    memset(big, 'a', 1024);
    big[1024] = '\0';
    assert(lsCommentValid(big));
    big[1024] = 'a'; big[1025] = '\0';
    assert(!lsCommentValid(big));  // 1025 characters
    // 1024 four byte characters = 4096 bytes: valid.
    size_t p = 0;
    for (int i = 0; i < 1024; i++) {
      big[p++] = (char)0xF0; big[p++] = (char)0x9F; big[p++] = (char)0x98; big[p++] = (char)0x80;
    }
    big[p] = '\0';
    assert(p == 4096 && lsCommentValid(big));
    big[p++] = 'a'; big[p] = '\0';
    assert(!lsCommentValid(big));  // 1025 characters and 4097 bytes
    // 1024 two byte characters = 2048 bytes.
    p = 0;
    for (int i = 0; i < 1024; i++) { big[p++] = (char)0xC3; big[p++] = (char)0xA9; }
    big[p] = '\0';
    assert(lsCommentValid(big));
    assert(lsUtf8Chars(big) == 1024 && strlen(big) == 2048);
    assert(lsCommentValid(nullptr));
  }

  // ---- Preview: the first 200 characters, never half a character ----
  {
    char text[600];
    size_t p = 0;
    for (int i = 0; i < 250; i++) { text[p++] = (char)0xC3; text[p++] = (char)0xA9; }
    text[p] = '\0';
    char out[600];
    size_t n = lsCommentPreview(text, out, sizeof(out));
    assert(n == 400 && strlen(out) == 400);
    assert(lsUtf8Chars(out) == 200);
    // Too small for the next character: stops on a boundary.
    char tiny[4];
    assert(lsCommentPreview("éé", tiny, 3) == 2 && strcmp(tiny, "é") == 0);
    assert(lsCommentPreview("éé", tiny, 2) == 0 && tiny[0] == '\0');
  }

  // ---- Visible spool number is never handed out twice ----
  {
    lsStoreInit(&g_store, "7K3M9QPX", 0);
    assert(lsStoreNextSpoolNumber(&g_store) == 1);
    char key[9];
    lsKeyMake(7001, key);
    assert(lsStoreAddSpool(&g_store, spool(5, key)) == LS_OK);
    assert(g_store.spool_number_max == 5);
    assert(lsStoreDeleteRecord(&g_store, LS_TYPE_SPOOL, 5, 1) == LS_OK);
    assert(lsStoreNextSpoolNumber(&g_store) == 6);  // 5 is not handed out again
    assert(lsStateEncode(&g_store, g_state, sizeof(g_state)) == LS_STATE_BYTES);
    LsStore restarted;
    assert(lsStateDecode(&restarted, g_state, sizeof(g_state)) == LS_OK);
    assert(restarted.spool_number_max == 6);
    assert(lsStoreNextSpoolNumber(&restarted) == 7);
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
print("local store limits: ok")
