"""Compile the production checkpoint of the running climate day and run it
against a simulated NOR flash sector: the checkpoint comes back exactly, the
newest one counts, a torn one falls back to the one before, the sector is
erased only when full and nothing is written twice, a failed erase or read
decides nothing, and after a power cut the day goes on, is closed, or is
ignored by its date (services/climate_checkpoint.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/climate_checkpoint.h"
#include <cassert>

struct Sim {
  uint8_t mem[CLIMATE_RING_SECTOR_BYTES];
  int erases;
  bool tear_write;     // the next write stops halfway and fails
  bool fail_erase;     // the next erase fails without touching anything
  int fail_reads;      // the next n reads fail
};

static bool simRead(void *c, uint32_t off, uint8_t *buf, uint32_t len) {
  Sim *s = (Sim *)c;
  assert(off + len <= sizeof(s->mem));
  if (s->fail_reads > 0) { s->fail_reads--; return false; }
  memcpy(buf, s->mem + off, len);
  return true;
}

static bool simWrite(void *c, uint32_t off, const uint8_t *buf, uint32_t len) {
  Sim *s = (Sim *)c;
  assert(off + len <= sizeof(s->mem));
  for (uint32_t i = 0; i < len; i++) assert(s->mem[off + i] == 0xFF);   // never twice
  const uint32_t n = s->tear_write ? len / 2 : len;
  for (uint32_t i = 0; i < n; i++) s->mem[off + i] &= buf[i];
  if (s->tear_write) { s->tear_write = false; return false; }
  return true;
}

static bool simErase(void *c, uint32_t off, uint32_t len) {
  Sim *s = (Sim *)c;
  assert(off == 0 && len == CLIMATE_RING_SECTOR_BYTES);
  if (s->fail_erase) { s->fail_erase = false; return false; }
  memset(s->mem, 0xFF, sizeof(s->mem));
  s->erases++;
  return true;
}

static Sim sim;

static ClimateCheckpoint boot() {
  ClimateCheckpoint c;
  climateCheckpointInit(&c, ClimateRingFlash{ &sim, simRead, simWrite, simErase });
  return c;
}

static ClimateDayAcc acc(uint16_t day, uint16_t minutes) {
  ClimateDayAcc a;
  climateDayStart(&a, day);
  for (uint16_t i = 0; i < minutes; i++) climateDayAdd(&a, 20.0f + (i % 7) * 0.1f, 50.0f + (i % 11));
  return a;
}

static bool same(const ClimateDayAcc &a, const ClimateDayAcc &b) {
  return a.day == b.day && a.minutes == b.minutes && a.sum_t == b.sum_t && a.sum_rh == b.sum_rh &&
         a.t_min == b.t_min && a.t_max == b.t_max && a.rh_max == b.rh_max;
}

int main() {
  const uint16_t D = 20788;
  memset(&sim, 0, sizeof(sim));
  memset(sim.mem, 0xFF, sizeof(sim.mem));

  // When a checkpoint is due: the first reading of a day, every hour, and a
  // quarter of an hour into every session, so short sessions keep their
  // minutes too.
  assert(!climateCheckpointDue(0, 1) && climateCheckpointDue(1, 1) && !climateCheckpointDue(2, 2));
  assert(climateCheckpointDue(60, 99) && !climateCheckpointDue(61, 99) && climateCheckpointDue(1440, 99));
  assert(climateCheckpointDue(47, CLIMATE_CP_SESSION_MIN) && !climateCheckpointDue(47, CLIMATE_CP_SESSION_MIN + 1));
  {
    // Five sessions of 45 minutes a day: each one keeps at least 15 minutes.
    ClimateDayAcc day = acc(D, 0);
    uint16_t saved = 0;
    for (int session = 0; session < 5; session++) {
      day.minutes = saved;   // resumed from the checkpoint after the power cut
      for (uint16_t s = 1; s <= 45; s++) {
        day.minutes++;
        if (climateCheckpointDue(day.minutes, s)) saved = day.minutes;
      }
    }
    assert(saved >= 5 * CLIMATE_CP_SESSION_MIN);
  }

  // Nothing saved: nothing to restore.
  ClimateCheckpoint c = boot();
  assert(climateCheckpointScan(&c) && !c.has_last);
  assert(climateCheckpointRestore(c, D) == CLIMATE_RESTORE_NONE);

  // Saved and read back exactly; the newest counts.
  const ClimateDayAcc a1 = acc(D, 60), a2 = acc(D, 120);
  assert(climateCheckpointSave(&c, a1) && climateCheckpointSave(&c, a2));
  c = boot();
  assert(climateCheckpointScan(&c) && same(c.last, a2));
  assert(climateCheckpointRestore(c, D) == CLIMATE_RESTORE_RESUME);
  assert(climateCheckpointRestore(c, D + 1) == CLIMATE_RESTORE_CLOSE);
  assert(climateCheckpointRestore(c, D - 1) == CLIMATE_RESTORE_NONE);   // the clock ran ahead before

  // A torn checkpoint: the one before counts, the next goes behind it.
  sim.tear_write = true;
  assert(!climateCheckpointSave(&c, acc(D, 180)));
  {
    ClimateCheckpoint check = boot();
    assert(climateCheckpointScan(&check) && same(check.last, a2));
  }
  const ClimateDayAcc a4 = acc(D, 240);
  assert(climateCheckpointSave(&c, a4));   // same session, behind the torn slot
  c = boot();
  assert(climateCheckpointScan(&c) && same(c.last, a4));

  // Weeks of hourly checkpoints: erased only when full, every one readable.
  memset(&sim, 0, sizeof(sim));
  memset(sim.mem, 0xFF, sizeof(sim.mem));
  c = boot();
  const int SAVES = 3 * CLIMATE_CP_SLOTS + 5;
  for (int i = 0; i < SAVES; i++) {
    const ClimateDayAcc a = acc((uint16_t)(D + i / 25), (uint16_t)(1 + i % 25));
    assert(climateCheckpointSave(&c, a));
    if (i % 13 == 0) c = boot();
    ClimateCheckpoint check = boot();
    assert(climateCheckpointScan(&check) && same(check.last, a));
  }
  assert(sim.erases == SAVES / CLIMATE_CP_SLOTS);

  // A failed erase on a full sector: nothing written, the newest stays, the
  // next save erases and goes on.
  memset(&sim, 0, sizeof(sim));
  memset(sim.mem, 0xFF, sizeof(sim.mem));
  c = boot();
  for (int i = 0; i < CLIMATE_CP_SLOTS; i++) assert(climateCheckpointSave(&c, acc(D, (uint16_t)(i + 1))));
  sim.fail_erase = true;
  assert(!climateCheckpointSave(&c, acc(D, 500)));
  c = boot();
  assert(climateCheckpointScan(&c) && c.last.minutes == CLIMATE_CP_SLOTS);
  assert(climateCheckpointSave(&c, acc(D, 501)));
  c = boot();
  assert(climateCheckpointScan(&c) && c.last.minutes == 501 && sim.erases == 1);

  // A full sector erased, then the write fails: no checkpoint is left, in
  // memory as on the flash.
  memset(&sim, 0, sizeof(sim));
  memset(sim.mem, 0xFF, sizeof(sim.mem));
  c = boot();
  for (int i = 0; i < CLIMATE_CP_SLOTS; i++) assert(climateCheckpointSave(&c, acc(D, (uint16_t)(i + 1))));
  sim.tear_write = true;
  assert(!climateCheckpointSave(&c, acc(D, 700)));
  assert(!c.has_last);
  {
    ClimateCheckpoint check = boot();
    assert(climateCheckpointScan(&check) && !check.has_last);
  }

  // A read error in the middle of the scan: nothing half-read is kept.
  memset(&sim, 0, sizeof(sim));
  memset(sim.mem, 0xFF, sizeof(sim.mem));
  c = boot();
  for (int i = 0; i < 40; i++) assert(climateCheckpointSave(&c, acc(D, (uint16_t)(i + 1))));
  c = boot();
  sim.fail_reads = 0;
  {
    // The third chunk fails: the scan reports it and is done again later.
    struct Count { static bool read(void *ctx, uint32_t off, uint8_t *buf, uint32_t len) {
      static int n = 0;
      if (++n == 3) return false;
      return simRead(ctx, off, buf, len);
    } };
    ClimateCheckpoint mid;
    climateCheckpointInit(&mid, ClimateRingFlash{ &sim, Count::read, simWrite, simErase });
    assert(!climateCheckpointScan(&mid) && !mid.scanned);
    assert(climateCheckpointScan(&mid) && mid.last.minutes == 40 && mid.next == 40);
  }

  // A read error: no decision on it, the next call scans again.
  c = boot();
  sim.fail_reads = 1;
  assert(!climateCheckpointSave(&c, acc(D, 502)));
  assert(climateCheckpointSave(&c, acc(D, 502)));
  c = boot();
  assert(climateCheckpointScan(&c) && c.last.minutes == 502);

  // An area holding old bytes but no checkpoint is erased before the first
  // one, so nothing foreign stays mixed in.
  memset(&sim, 0, sizeof(sim));
  for (uint32_t i = 0; i < 110 * CLIMATE_CP_SLOT_BYTES; i++) sim.mem[i] = (uint8_t)(i * 37 + 5);
  memset(sim.mem + 110 * CLIMATE_CP_SLOT_BYTES, 0xFF, sizeof(sim.mem) - 110 * CLIMATE_CP_SLOT_BYTES);
  c = boot();
  assert(climateCheckpointScan(&c) && !c.has_last && c.next == 110);
  assert(climateCheckpointSave(&c, a1) && sim.erases == 1 && c.next == 1);
  c = boot();
  assert(climateCheckpointScan(&c) && same(c.last, a1) && c.next == 1);

  // Bytes that are no checkpoint are refused.
  uint8_t b[CLIMATE_CP_SLOT_BYTES];
  ClimateDayAcc x;
  climateCheckpointEncode(a1, b);
  assert(climateCheckpointDecode(b, &x) && same(x, a1));
  b[10] ^= 0x20;
  assert(!climateCheckpointDecode(b, &x));
  b[10] ^= 0x20;
  b[CLIMATE_CP_LAYOUT_AT] = CLIMATE_CP_LAYOUT + 1;
  assert(!climateCheckpointDecode(b, &x));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "test.cpp"
    binary = Path(tmp) / "test"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("ok climate checkpoint")
