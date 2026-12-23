"""Compile the local store deletion mark ring and the consumer ack slots:
LS_DELETE_MARKS (512) marks are kept as a ring, the state remembers from which
seq they are complete, full_resync_required is true exactly when since lies
below that, and the two consumer slots carry a name and an ack_seq across a
restart."""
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

static LsSpoolRec spool(uint32_t id, const char* key) {
  LsSpoolRec s = {};
  s.id = id;
  strcpy(s.ss_key, key);
  s.valid = LS_SPV_USED;
  s.used_weight = 500.0f;
  return s;
}

int main() {
  lsStoreInit(&g_store, "7K3M9QPX", 0);
  assert(g_store.marks_count == 0 && g_store.marks_complete_from == 0);
  assert(!lsStoreFullResyncRequired(&g_store, 0));

  // First delete leaves one mark with type, key and seq of the record.
  char key1[9];
  lsKeyMake(1, key1);
  assert(lsStoreAddSpool(&g_store, spool(1, key1)) == LS_OK);
  assert(lsStoreDeleteRecord(&g_store, LS_TYPE_SPOOL, 1, 1) == LS_OK);
  assert(g_store.marks_count == 1);
  assert(g_store.seq == 1);  // a direct delete moves seq as well
  assert(g_store.marks[0].type == LS_TYPE_SPOOL && g_store.marks[0].seq == 1);
  assert(strncmp(g_store.marks[0].ss_key, key1, LS_KEY_CHARS) == 0);
  // Replaying the same delete does not add a second mark.
  assert(lsStoreDeleteRecord(&g_store, LS_TYPE_SPOOL, 1, 1) == LS_OK);
  assert(g_store.marks_count == 1);
  // Deleting an unknown record with a new seq is NOT_FOUND, not a mark.
  assert(lsStoreDeleteRecord(&g_store, LS_TYPE_SPOOL, 999, 2) == LS_ERR_NOT_FOUND);
  assert(g_store.marks_count == 1);

  // Fill the ring to LS_DELETE_MARKS marks: complete from 0, nothing missing yet.
  for (uint32_t i = 2; i <= LS_DELETE_MARKS; i++) {
    char k[9];
    lsKeyMake(i, k);
    assert(lsStoreAddSpool(&g_store, spool(i, k)) == LS_OK);
    assert(lsStoreDeleteRecord(&g_store, LS_TYPE_SPOOL, i, i) == LS_OK);
  }
  assert(g_store.marks_count == LS_DELETE_MARKS);
  assert(g_store.marks_complete_from == 0);
  assert(!lsStoreFullResyncRequired(&g_store, 0));
  assert(!lsStoreFullResyncRequired(&g_store, 1));
  assert(!lsStoreFullResyncRequired(&g_store, LS_DELETE_MARKS));

  // The next mark evicts the oldest (seq 1): complete from seq 1.
  {
    char k[9];
    lsKeyMake(LS_DELETE_MARKS + 1, k);
    assert(lsStoreAddSpool(&g_store, spool(LS_DELETE_MARKS + 1, k)) == LS_OK);
    assert(lsStoreDeleteRecord(&g_store, LS_TYPE_SPOOL, LS_DELETE_MARKS + 1,
                               LS_DELETE_MARKS + 1) == LS_OK);
  }
  assert(g_store.marks_count == LS_DELETE_MARKS);
  assert(g_store.marks_complete_from == 1);
  assert(lsStoreFullResyncRequired(&g_store, 0));    // since < 1
  assert(!lsStoreFullResyncRequired(&g_store, 1));   // since == floor is complete
  assert(!lsStoreFullResyncRequired(&g_store, 500));
  assert(!lsStoreFullResyncRequired(&g_store, LS_DELETE_MARKS + 1));

  // State round trip keeps the ring, the floor and its next eviction order.
  assert(lsStateEncode(&g_store, g_state, sizeof(g_state)) == LS_STATE_BYTES);
  LsStore restarted;
  assert(lsStateDecode(&restarted, g_state, sizeof(g_state)) == LS_OK);
  assert(restarted.marks_count == LS_DELETE_MARKS);
  assert(restarted.marks_complete_from == 1);
  assert(lsStoreFullResyncRequired(&restarted, 0));
  assert(!lsStoreFullResyncRequired(&restarted, 1));
  {
    char k[9];
    lsKeyMake(LS_DELETE_MARKS + 2, k);
    assert(lsStoreAddSpool(&restarted, spool(LS_DELETE_MARKS + 2, k)) == LS_OK);
    assert(lsStoreDeleteRecord(&restarted, LS_TYPE_SPOOL, LS_DELETE_MARKS + 2,
                               LS_DELETE_MARKS + 2) == LS_OK);
  }
  assert(restarted.marks_complete_from == 2);  // seq 2 left the ring next
  assert(lsStoreFullResyncRequired(&restarted, 1));
  assert(!lsStoreFullResyncRequired(&restarted, 2));

  // ---- Two general consumer slots: ack_seq and a name, no fixed name ----
  {
    LsStore s2;
    lsStoreInit(&s2, "7K3M9QPX", 0);
    assert(s2.consumers[0].ack_seq == 0 && s2.consumers[0].name[0] == '\0');
    assert(s2.consumers[1].ack_seq == 0 && s2.consumers[1].name[0] == '\0');
    assert(lsStoreSetAck(&s2, 0, "app", 42) == LS_OK);
    assert(lsStoreSetAck(&s2, 1, "desk", 77) == LS_OK);
    assert(lsStoreSetAck(&s2, LS_CONSUMER_SLOTS, "x", 1) == LS_ERR_BAD_ARG);
    // Ack is only set by an ack, never by itself when records change.
    assert(lsStoreNextSeq(&s2) == 1);
    assert(s2.consumers[0].ack_seq == 42 && s2.consumers[1].ack_seq == 77);
    assert(lsStateEncode(&s2, g_state, sizeof(g_state)) == LS_STATE_BYTES);
    LsStore r2;
    assert(lsStateDecode(&r2, g_state, sizeof(g_state)) == LS_OK);
    assert(r2.consumers[0].ack_seq == 42 && strcmp(r2.consumers[0].name, "app") == 0);
    assert(r2.consumers[1].ack_seq == 77 && strcmp(r2.consumers[1].name, "desk") == 0);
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
print("local store marks: ok")
