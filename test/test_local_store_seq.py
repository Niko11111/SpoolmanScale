"""Compile the local store sequence and revision logic: seq rises over the
whole lifetime and never falls back, across a state encode/decode (restart)
and after an import starts higher; every change sets rev_seq and updated_at
of its record to the entry's seq; a stale entry is ignored."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store.h"
#include <cassert>
#include <cstring>

static LsStore g_store;
static uint8_t g_state[LS_STATE_BYTES];

static size_t entryFields(uint8_t* out, size_t cap, uint32_t seq,
                          const LsSpoolRec& before, const LsSpoolRec& after) {
  uint8_t pay[256];
  size_t plen = 0;
  assert(lsPatchEncodeSpool(before, after, pay, sizeof(pay), &plen));
  LsEntryView ev = {};
  ev.type = LS_ENTRY_FIELDS;
  ev.seq = seq;
  strcpy(ev.inventory_id, "7K3M9QPX");
  ev.payload = pay;
  ev.payload_len = (uint16_t)plen;
  return lsEntryEncode(ev, out, cap);
}

int main() {
  // ---- seq rises and survives a restart ----
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  assert(lsStoreNextSeq(&g_store) == 1);
  assert(lsStoreNextSeq(&g_store) == 2);
  assert(lsStoreNextSeq(&g_store) == 3);
  assert(lsStateEncode(&g_store, g_state, sizeof(g_state)) == LS_STATE_BYTES);
  {
    LsStore restarted;
    assert(lsStateDecode(&restarted, g_state, sizeof(g_state)) == LS_OK);
    assert(restarted.seq == 3);
    assert(lsStoreNextSeq(&restarted) == 4);
  }
  // An import starts above the highest number and never goes back.
  {
    LsStore imported;
    lsStoreInit(&imported, "7K3M9QPX", 1000);
    assert(lsStoreNextSeq(&imported) == 1001);
    uint8_t ent[64], p[5];
    lsPayloadAck(0, 7, p);
    LsEntryView v = {};
    v.type = LS_ENTRY_ACK;
    v.seq = 500;
    strcpy(v.inventory_id, "7K3M9QPX");
    v.payload = p;
    v.payload_len = 5;
    size_t en = lsEntryEncode(v, ent, sizeof(ent));
    assert(en > 0);
    assert(lsStoreApplyEntry(&imported, ent, en) == LS_OK);
    assert(imported.seq == 1001);  // an older entry never lowers seq
  }

  // ---- rev_seq and updated_at follow the entry seq ----
  LsSpoolRec s = {};
  s.id = 5;
  strcpy(s.ss_key, "KEY00005");
  s.rev_seq = 10;
  s.updated_at = 1000;
  s.valid = LS_SPV_FILAMENT | LS_SPV_USED;
  s.filament_id = 1;
  s.used_weight = 1000.0f;
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  assert(lsStoreAddSpool(&g_store, s) == LS_OK);
  assert(g_store.seq == 0);

  LsSpoolRec before, after;
  assert(lsStoreFindSpoolRec(&g_store, 5, before) == LS_OK);
  after = before;
  after.used_weight = 812.0f;
  after.updated_at = 2000;
  uint8_t ent[256];
  size_t en = entryFields(ent, sizeof(ent), 11, before, after);
  assert(en > 0);
  assert(lsStoreApplyEntry(&g_store, ent, en) == LS_OK);
  assert(g_store.seq == 11);
  LsSpoolRec now;
  assert(lsStoreFindSpoolRec(&g_store, 5, now) == LS_OK);
  assert(now.rev_seq == 11 && now.updated_at == 2000 && now.used_weight == 812.0f);

  // A newer change moves rev_seq further.
  LsSpoolRec b2 = now, a2 = now;
  a2.used_weight = 700.0f;
  a2.updated_at = 3000;
  en = entryFields(ent, sizeof(ent), 15, b2, a2);
  assert(lsStoreApplyEntry(&g_store, ent, en) == LS_OK);
  assert(lsStoreFindSpoolRec(&g_store, 5, now) == LS_OK);
  assert(now.rev_seq == 15 && now.updated_at == 3000 && now.used_weight == 700.0f);
  assert(g_store.seq == 15);

  // A stale entry (older seq than rev_seq) is ignored and never lowers seq.
  LsSpoolRec b3 = now, a3 = now;
  a3.used_weight = 1.0f;
  a3.updated_at = 1;
  en = entryFields(ent, sizeof(ent), 12, b3, a3);
  assert(en > 0);
  assert(lsStoreApplyEntry(&g_store, ent, en) == LS_OK);
  assert(lsStoreFindSpoolRec(&g_store, 5, now) == LS_OK);
  assert(now.rev_seq == 15 && now.used_weight == 700.0f && now.updated_at == 3000);
  assert(g_store.seq == 15);

  // An entry with a higher seq moves the store seq, even without a record change.
  {
    uint8_t p[5];
    lsPayloadAck(1, 20, p);
    LsEntryView ev = {};
    ev.type = LS_ENTRY_ACK; ev.seq = 20;
    strcpy(ev.inventory_id, "7K3M9QPX");
    ev.payload = p; ev.payload_len = 5;
    size_t n = lsEntryEncode(ev, ent, sizeof(ent));
    assert(lsStoreApplyEntry(&g_store, ent, n) == LS_OK);
    assert(g_store.seq == 20);
    assert(g_store.consumers[1].ack_seq == 20);
    assert(lsStoreNextSeq(&g_store) == 21);
  }

  // rev_seq and seq survive a state round trip.
  assert(lsStateEncode(&g_store, g_state, sizeof(g_state)) == LS_STATE_BYTES);
  {
    LsStore restarted;
    assert(lsStateDecode(&restarted, g_state, sizeof(g_state)) == LS_OK);
    assert(restarted.seq == 21);
    LsSpoolRec r;
    assert(lsStoreFindSpoolRec(&restarted, 5, r) == LS_OK);
    assert(r.rev_seq == 15 && r.used_weight == 700.0f);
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
print("local store seq: ok")
