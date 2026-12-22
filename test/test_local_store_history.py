"""Compile the local store history codec and file: 32 byte events with seq,
time, ss_key, source, kind and field id, CRC and format version, appended
sector by sector into a fixed size file and never overwriting a full file."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store.h"
#include <cassert>
#include <cstring>

static uint8_t g_mem[2 * LS_HISTORY_SECTOR_BYTES];

int main() {
  assert(LS_HISTORY_EVENT_BYTES == 32);
  assert(LS_HISTORY_EVENTS_PER_SECTOR == 128);

  // ---- Event round trip: a weighing and a change ----
  LsHistoryEvent w = {};
  w.seq = 42;
  w.time = 1734000000u;
  strcpy(w.ss_key, "H4N2RZ8B");
  w.source = LS_SOURCE_TAG;
  w.kind = LS_HIST_WEIGH;
  w.field_id = 0;
  w.before = 812.0f;
  w.after = 780.5f;
  uint8_t buf[LS_HISTORY_EVENT_BYTES];
  assert(lsHistoryEncode(w, buf) == LS_HISTORY_EVENT_BYTES);
  LsHistoryEvent d = {};
  assert(lsHistoryDecode(buf, sizeof(buf), d) == LS_OK);
  assert(d.seq == 42 && d.time == 1734000000u && strcmp(d.ss_key, "H4N2RZ8B") == 0);
  assert(d.source == LS_SOURCE_TAG && d.kind == LS_HIST_WEIGH && d.field_id == 0);
  assert(d.before == 812.0f && d.after == 780.5f);

  LsHistoryEvent c = {};
  c.seq = 43;
  c.time = 1734000001u;
  strcpy(c.ss_key, "7K3M9QPX");
  c.source = LS_SOURCE_WEB;
  c.kind = LS_HIST_CHANGE;
  c.field_id = 33;
  uint8_t cbuf[LS_HISTORY_EVENT_BYTES];
  lsHistoryEncode(c, cbuf);
  LsHistoryEvent dc;
  assert(lsHistoryDecode(cbuf, sizeof(cbuf), dc) == LS_OK);
  assert(dc.source == LS_SOURCE_WEB && dc.kind == LS_HIST_CHANGE && dc.field_id == 33);

  // Every flipped bit is detected; a newer format version is refused.
  for (size_t bit = 0; bit < LS_HISTORY_EVENT_BYTES * 8; bit++) {
    uint8_t bad[LS_HISTORY_EVENT_BYTES];
    memcpy(bad, buf, sizeof(buf));
    bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    assert(lsHistoryDecode(bad, sizeof(bad), d) != LS_OK);
  }
  {
    uint8_t newer[LS_HISTORY_EVENT_BYTES];
    memcpy(newer, buf, sizeof(buf));
    newer[19] = LS_FORMAT_VERSION + 1;
    assert(lsHistoryDecode(newer, sizeof(newer), d) == LS_ERR_FORMAT_NEWER);
  }

  // ---- Append into two sectors (256 events), never overwrite ----
  LsHistoryFile f;
  lsHistoryInit(&f, g_mem, sizeof(g_mem));
  assert(lsHistoryCount(&f) == 0);
  for (uint32_t i = 0; i < 256; i++) {
    LsHistoryEvent e = w;
    e.seq = 100 + i;
    e.after = 800.0f + (float)i;
    e.source = (i % 2) ? LS_SOURCE_MANUAL : LS_SOURCE_TAG;
    assert(lsHistoryAppend(&f, e));
  }
  assert(lsHistoryCount(&f) == 256);
  assert(f.used == sizeof(g_mem));
  // One more does not fit and leaves every byte untouched.
  uint8_t snap[sizeof(g_mem)];
  memcpy(snap, g_mem, sizeof(snap));
  LsHistoryEvent extra = w;
  extra.seq = 999;
  assert(!lsHistoryAppend(&f, extra));
  assert(memcmp(snap, g_mem, sizeof(snap)) == 0);
  assert(lsHistoryCount(&f) == 256);

  // Read back every event, including across the sector boundary.
  for (uint32_t i = 0; i < 256; i++) {
    LsHistoryEvent e;
    assert(lsHistoryRead(&f, i, e));
    assert(e.seq == 100 + i && e.after == 800.0f + (float)i);
    assert(e.source == ((i % 2) ? LS_SOURCE_MANUAL : LS_SOURCE_TAG));
    assert(strcmp(e.ss_key, "H4N2RZ8B") == 0);
  }
  assert(!lsHistoryRead(&f, 256, extra));
  // Bounds are checked before any multiplication: huge indices never wrap.
  {
    static uint8_t one[LS_HISTORY_EVENT_BYTES * 2];
    LsHistoryFile f1;
    lsHistoryInit(&f1, one, sizeof(one));
    assert(lsHistoryAppend(&f1, w));
    LsHistoryEvent got;
    assert(lsHistoryRead(&f1, 0, got));
    assert(!lsHistoryRead(&f1, 1, got));
    assert(!lsHistoryRead(&f1, 0x08000000u, got));
    assert(!lsHistoryRead(&f1, 0xFFFFFFFFu, got));
  }
  // Event 127 ends the first sector, 128 starts the second.
  {
    LsHistoryEvent e127, e128;
    assert(lsHistoryRead(&f, 127, e127) && e127.seq == 227);
    assert(lsHistoryRead(&f, 128, e128) && e128.seq == 228);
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
print("local store history: ok")
