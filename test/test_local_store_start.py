"""Host test for the pure start decision (services/local_store_start.cpp):
no inventory files creates a new inventory, existing files never do, LS-03 for
an unreadable head, LS-12 for a newer format, LS-06 for two invalid stands,
LS-08 with the flash buffer untouched for a foreign journal, and the LS-07
question for another inventory's valid stand."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store_start.h"
#include "services/local_store_internal.h"
#include <cassert>
#include <cstring>

static LsStandHead parseRaw(const char* id, uint32_t seq, uint8_t ver) {
  uint8_t h[LS_ST_DATA] = {};
  lsPutU32(h + LS_ST_OFF_MAGIC, LS_STATE_MAGIC);
  h[LS_ST_OFF_VERSION] = ver;
  if (id) memcpy(h + LS_ST_OFF_INV, id, LS_INV_ID_CHARS);
  lsPutU32(h + LS_ST_OFF_SEQ, seq);
  return lsStandHeadParse(h, sizeof(h));
}

static LsStartInput input(bool card, bool files, LsStandHead a, LsStandHead b,
                          const char* expected, bool foreign) {
  LsStartInput in = {};
  in.card_present = card;
  in.inventory_files = files;
  in.a = a;
  in.b = b;
  in.expected_inventory_id = expected;
  in.foreign_journal = foreign;
  return in;
}

int main() {
  const LsStandHead absent = { LS_STAND_ABSENT, "", 0 };
  const uint8_t good[LS_ST_DATA] = {};
  uint8_t raw[LS_ST_DATA] = {};
  lsPutU32(raw + LS_ST_OFF_MAGIC, LS_STATE_MAGIC);
  raw[LS_ST_OFF_VERSION] = LS_FORMAT_VERSION;
  memcpy(raw + LS_ST_OFF_INV, "7K3M9QPX", LS_INV_ID_CHARS);
  lsPutU32(raw + LS_ST_OFF_SEQ, 12);
  const LsStandHead own = lsStandHeadParse(raw, sizeof(raw));
  assert(own.state == LS_STAND_CURRENT);
  assert(strcmp(own.inventory_id, "7K3M9QPX") == 0 && own.seq == 12);

  // Unreadable and invalid heads.
  assert(lsStandHeadParse(nullptr, 0).state == LS_STAND_UNREADABLE);
  assert(lsStandHeadParse(raw, LS_ST_DATA - 1).state == LS_STAND_UNREADABLE);
  assert(lsStandHeadParse(good, sizeof(good)).state == LS_STAND_INVALID);
  raw[LS_ST_OFF_VERSION] = LS_FORMAT_VERSION + 1;
  assert(lsStandHeadParse(raw, sizeof(raw)).state == LS_STAND_NEWER);
  raw[LS_ST_OFF_VERSION] = LS_FORMAT_VERSION - 1;
  assert(lsStandHeadParse(raw, sizeof(raw)).state == LS_STAND_OLDER);
  raw[LS_ST_OFF_VERSION] = LS_FORMAT_VERSION;
  memcpy(raw + LS_ST_OFF_INV, "bad!!!id", LS_INV_ID_CHARS);
  assert(lsStandHeadParse(raw, sizeof(raw)).state == LS_STAND_INVALID);

  // No card -> LS-02/01.
  assert(lsStartDecide(input(false, false, absent, absent, "7K3M9QPX", false)) == LS_START_NO_CARD);

  // No inventory files at all: the only case that may create a new inventory.
  assert(lsStartDecide(input(true, false, absent, absent, "", false)) == LS_START_CREATE_NEW);

  // Foreign journal entries own the flash buffer: never create or load.
  assert(lsStartDecide(input(true, false, absent, absent, "", true)) == LS_START_ERROR_FOREIGN_JOURNAL);
  assert(lsStartDecide(input(true, true, own, absent, "7K3M9QPX", true)) == LS_START_ERROR_FOREIGN_JOURNAL);

  // Inventory files exist but both stands are absent or invalid: LS-06, no setup.
  LsStandHead bad = parseRaw("7K3M9QPX", 1, LS_FORMAT_VERSION);
  LsStartInput filesOnly = input(true, true, absent, absent, "7K3M9QPX", false);
  assert(lsStartDecide(filesOnly) == LS_START_ERROR_NO_STAND);
  bad.state = LS_STAND_INVALID;
  assert(lsStartDecide(input(true, false, bad, bad, "7K3M9QPX", false)) == LS_START_ERROR_NO_STAND);

  // An unreadable head is LS-03, never a fresh setup.
  LsStandHead unreadable = absent;
  unreadable.state = LS_STAND_UNREADABLE;
  assert(lsStartDecide(input(true, true, unreadable, absent, "7K3M9QPX", false)) == LS_START_ERROR_CARD_BAD);

  // A newer format is LS-12, card must not be written.
  LsStandHead newer = absent;
  newer.state = LS_STAND_NEWER;
  assert(lsStartDecide(input(true, true, newer, absent, "7K3M9QPX", false)) == LS_START_ERROR_FORMAT_NEWER);
  // A valid current stand wins over the other slot's newer format (mixed version).
  assert(lsStartDecide(input(true, true, own, newer, "7K3M9QPX", false)) == LS_START_LOAD_OWN);

  // Older format is kept, not replaced by setup.
  LsStandHead older = absent;
  older.state = LS_STAND_OLDER;
  assert(lsStartDecide(input(true, true, older, absent, "7K3M9QPX", false)) == LS_START_ERROR_FORMAT_OLD);

  // Own valid stand: load the higher seq.
  LsStandHead own2 = parseRaw("7K3M9QPX", 20, LS_FORMAT_VERSION);
  assert(lsStartDecide(input(true, true, own, own2, "7K3M9QPX", false)) == LS_START_LOAD_OWN);

  // A valid stand of another inventory asks to adopt it (LS-07), never creates.
  assert(lsStartDecide(input(true, true, own, absent, "OTHERCID", false)) == LS_START_ASK_ADOPT);
  assert(lsStartDecide(input(true, true, own, absent, "", false)) == LS_START_ASK_ADOPT);
  assert(lsStartDecide(input(true, true, own, absent, nullptr, false)) == LS_START_ASK_ADOPT);
  return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source)
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp),
                    str(root / "src/services/local_store_start.cpp"),
                    str(root / "src/services/local_store_format.cpp"),
                    str(root / "src/services/local_store_entries.cpp"),
                    str(root / "src/services/local_store.cpp"),
                    str(root / "src/services/local_store_state.cpp"),
                    str(root / "src/services/material_family.cpp"),
                    "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("local store start: ok")
