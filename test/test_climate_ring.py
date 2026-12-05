"""Compile the production day ring and run it against a simulated flash that
behaves like NOR flash: erase sets a whole 4 kB sector to 0xFF, a write can
only clear bits. Covers the first day, a full lap and more, power lost while
writing a day and while opening a sector, an area full of old data, a read
error at boot, a clock that was wrong in both directions, and that nothing is
ever written twice or erased outside the opening of a sector
(services/climate_ring.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/climate_ring.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>

// The simulated flash.
struct Sim {
  uint8_t mem[CLIMATE_RING_BYTES];
  int erases[CLIMATE_RING_SECTORS];
  int fail_reads;        // the next n reads fail
  int cut_write_after;   // the write after n more writes stops halfway, then every write fails
  int cut_erase_after;   // the erase after n more erases stops halfway, then every erase fails
  bool glitch_write;     // the next write stops halfway and fails, the flash carries on
  bool glitch_erase;     // the next erase fails without touching anything
  bool erase_keeps_head; // a cut erase clears the end of the sector, the header survives
  int fail_read_nth;     // the n-th read from now fails, 0 for none
  int flip_header;       // this sector's next header read comes back with a flipped bit, -1 for none
  bool dead;             // power is gone
};

static bool simRead(void *c, uint32_t off, uint8_t *buf, uint32_t len) {
  Sim *s = (Sim *)c;
  assert(off + len <= CLIMATE_RING_BYTES);
  if (s->fail_reads > 0) { s->fail_reads--; return false; }
  if (s->fail_read_nth > 0 && --s->fail_read_nth == 0) return false;
  memcpy(buf, s->mem + off, len);
  if (s->flip_header >= 0 && off == (uint32_t)s->flip_header * CLIMATE_RING_SECTOR_BYTES) {
    buf[6] ^= 1;
    s->flip_header = -1;
  }
  return true;
}

static bool simWrite(void *c, uint32_t off, const uint8_t *buf, uint32_t len) {
  Sim *s = (Sim *)c;
  assert(off + len <= CLIMATE_RING_BYTES);
  if (s->dead) return false;
  // Writing twice over the same bytes is the bug this ring must never have.
  for (uint32_t i = 0; i < len; i++) assert(s->mem[off + i] == 0xFF);
  uint32_t n = len;
  if (s->glitch_write) {
    s->glitch_write = false;
    for (uint32_t i = 0; i < len / 2; i++) s->mem[off + i] &= buf[i];
    return false;
  }
  if (s->cut_write_after == 0) { n = len / 2; s->dead = true; }
  if (s->cut_write_after >= 0) s->cut_write_after--;
  for (uint32_t i = 0; i < n; i++) s->mem[off + i] &= buf[i];
  return !s->dead;
}

static bool simErase(void *c, uint32_t off, uint32_t len) {
  Sim *s = (Sim *)c;
  assert(off % CLIMATE_RING_SECTOR_BYTES == 0 && len == CLIMATE_RING_SECTOR_BYTES);
  if (s->dead) return false;
  if (s->glitch_erase) { s->glitch_erase = false; return false; }
  uint32_t n = len;
  if (s->cut_erase_after == 0) { n = len / 3; s->dead = true; }
  if (s->cut_erase_after >= 0) s->cut_erase_after--;
  if (s->dead && s->erase_keeps_head) memset(s->mem + off + len - n, 0xFF, n);
  else memset(s->mem + off, 0xFF, n);
  s->erases[off / CLIMATE_RING_SECTOR_BYTES]++;
  return !s->dead;
}

static Sim sim;
static ClimateDayRec out[CLIMATE_RING_CAPACITY];

static void fresh(uint8_t fill) {
  memset(&sim, 0, sizeof(sim));
  memset(sim.mem, fill, sizeof(sim.mem));
  sim.cut_write_after = -1;
  sim.cut_erase_after = -1;
  sim.flip_header = -1;
}

// A boot: a new ring over the same flash.
static ClimateRing boot() {
  sim.dead = false;
  sim.cut_write_after = -1;
  sim.cut_erase_after = -1;
  ClimateRing r;
  climateRingInit(&r, ClimateRingFlash{ &sim, simRead, simWrite, simErase });
  return r;
}

static ClimateDayRec day(uint16_t d) {
  ClimateDayRec x{};
  x.day = d;
  x.minutes = 1440;
  x.t_mean_c = 2050;
  x.t_min_c = 1900;
  x.t_max_c = 2200;
  x.rh_mean = (uint16_t)(4000 + d % 2000);
  x.rh_max = 6000;
  return x;
}

// Reads the ring and expects every chunk read.
static uint16_t readAll(ClimateRing &r) {
  bool complete = false;
  const uint16_t n = climateRingRead(&r, out, &complete);
  assert(complete);
  return n;
}

static int totalErases() {
  int n = 0;
  for (int e : sim.erases) n += e;
  return n;
}

// The days read back are exactly first..last.
static void expectRun(ClimateRing &r, uint16_t first, uint16_t last) {
  const uint16_t n = readAll(r);
  if (n != last - first + 1) { printf("read %u days, want %u\n", n, last - first + 1); abort(); }
  for (uint16_t i = 0; i < n; i++) {
    const ClimateDayRec want = day((uint16_t)(first + i));
    assert(memcmp(&out[i], &want, sizeof(want)) == 0);
  }
}

int main() {
  const uint16_t D = 20788;   // 2026-12-01

  // An empty area: nothing to read, the first day opens sector 0.
  fresh(0xFF);
  ClimateRing r = boot();
  assert(readAll(r) == 0);
  assert(climateRingAppend(&r, day(D)));
  assert(sim.erases[0] == 1 && totalErases() == 1);
  expectRun(r, D, D);
  r = boot();
  expectRun(r, D, D);

  // A full lap and a half: every sector erased only when it is opened, the
  // ring keeps between 765 and 1020 days, oldest first, also across boots.
  fresh(0xFF);
  r = boot();
  const int DAYS = CLIMATE_RING_CAPACITY + CLIMATE_RING_CAPACITY / 2;
  for (int i = 0; i < DAYS; i++) {
    assert(climateRingAppend(&r, day((uint16_t)(D + i))));
    if (i % 97 == 0) r = boot();
  }
  const int opened = (DAYS + CLIMATE_RING_DAYS_PER_SECTOR - 1) / CLIMATE_RING_DAYS_PER_SECTOR;
  assert(totalErases() == opened);
  const int kept_sectors = CLIMATE_RING_SECTORS;
  const int in_head = DAYS - (opened - 1) * CLIMATE_RING_DAYS_PER_SECTOR;
  const int kept = (kept_sectors - 1) * CLIMATE_RING_DAYS_PER_SECTOR + in_head;
  expectRun(r, (uint16_t)(D + DAYS - kept), (uint16_t)(D + DAYS - 1));
  r = boot();
  expectRun(r, (uint16_t)(D + DAYS - kept), (uint16_t)(D + DAYS - 1));

  // An area full of old data from something else: never read as days, and
  // each sector erased once when the ring gets to it, never mid-sector.
  fresh(0x5A);
  for (uint32_t i = 0; i < CLIMATE_RING_BYTES; i++) sim.mem[i] = (uint8_t)(i * 37 + (i >> 7));
  r = boot();
  assert(readAll(r) == 0);
  for (int i = 0; i < 300; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  assert(sim.erases[0] == 1 && sim.erases[1] == 1 && totalErases() == 2);
  r = boot();
  expectRun(r, D, D + 299);

  // Power lost while writing a day: that slot is skipped for good, the days
  // before it stay, the next day goes behind it.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < 10; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  sim.cut_write_after = 0;
  assert(!climateRingAppend(&r, day(D + 10)));
  r = boot();
  expectRun(r, D, D + 9);
  assert(climateRingAppend(&r, day(D + 11)));
  r = boot();
  assert(readAll(r) == 11 && out[10].day == D + 11);
  assert(totalErases() == 1);

  // A write that fails without a power loss: the next day, in the same
  // session, goes behind the broken slot instead of over it.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < 3; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  sim.glitch_write = true;
  assert(!climateRingAppend(&r, day(D + 3)));
  assert(climateRingAppend(&r, day(D + 4)));
  r = boot();
  assert(readAll(r) == 4 && out[3].day == D + 4);

  // Power lost while opening a sector, in the erase and in the header: the
  // sector is not part of the ring, the days before it stay, the next day
  // opens it again.
  for (int cut = 0; cut < 2; cut++) {
    fresh(0xFF);
    r = boot();
    for (int i = 0; i < CLIMATE_RING_DAYS_PER_SECTOR; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
    if (cut == 0) sim.cut_erase_after = 0;
    else          sim.cut_write_after = 0;
    assert(!climateRingAppend(&r, day(D + 255)));
    r = boot();
    expectRun(r, D, D + 254);
    assert(climateRingAppend(&r, day(D + 256)));
    r = boot();
    const uint16_t n = readAll(r);
    assert(n == 256 && out[254].day == D + 254 && out[255].day == D + 256);
  }

  // Power lost while erasing the oldest sector after a lap: its old header may
  // survive, but it stays the oldest, and the next day erases it again.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < CLIMATE_RING_CAPACITY; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  sim.cut_erase_after = 0;
  assert(!climateRingAppend(&r, day((uint16_t)(D + CLIMATE_RING_CAPACITY))));
  r = boot();
  assert(climateRingAppend(&r, day((uint16_t)(D + CLIMATE_RING_CAPACITY + 1))));
  r = boot();
  {
    const uint16_t n = readAll(r);
    assert(n == 3 * CLIMATE_RING_DAYS_PER_SECTOR + 1);
    assert(out[0].day == D + CLIMATE_RING_DAYS_PER_SECTOR);
    assert(out[n - 1].day == D + CLIMATE_RING_CAPACITY + 1);
  }

  // A read error at boot: nothing is written blind, the next call scans again.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < 5; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  r = boot();
  sim.fail_reads = 1;
  assert(!climateRingAppend(&r, day(D + 5)));
  assert(climateRingAppend(&r, day(D + 5)));
  r = boot();
  expectRun(r, D, D + 5);
  assert(totalErases() == 1);

  // A clock that was ahead: a day far in the future does not block the ring.
  // Read by date it sits at the end; the days written after it are all there.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < 5; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  assert(climateRingAppend(&r, day(D + 4000)));
  for (int i = 5; i < 10; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  r = boot();
  {
    const uint16_t n = readAll(r);
    assert(n == 11);
    for (int i = 0; i < 10; i++) assert(out[i].day == D + i);
    assert(out[10].day == D + 4000);
  }

  // A clock that went back across midnight: a date written twice keeps the
  // record with more minutes, the later one when they are even.
  fresh(0xFF);
  r = boot();
  assert(climateRingAppend(&r, day(D)));
  assert(climateRingAppend(&r, day(D + 1)));
  ClimateDayRec shorter = day(D);
  shorter.minutes = 300;
  assert(climateRingAppend(&r, shorter));
  ClimateDayRec even = day(D + 1);
  even.rh_mean = 7777;
  assert(climateRingAppend(&r, even));
  r = boot();
  assert(readAll(r) == 2);
  assert(out[0].day == D && out[0].minutes == 1440);
  assert(out[1].day == D + 1 && out[1].rh_mean == 7777);


  // Five laps: still exactly the newest days, sectors erased in turn.
  fresh(0xFF);
  r = boot();
  const int LAPS = 5 * CLIMATE_RING_CAPACITY + 17;
  for (int i = 0; i < LAPS; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  r = boot();
  {
    const uint16_t n = readAll(r);
    assert(out[n - 1].day == D + LAPS - 1 && out[0].day == D + LAPS - n);
    for (uint16_t i = 1; i < n; i++) assert(out[i].day == out[i - 1].day + 1);
    for (int e : sim.erases) assert(e >= 5 && e <= 6);
  }

  // Power lost while erasing the oldest sector after a lap, with its header
  // still standing: it reads as the oldest, its surviving days stay readable,
  // and the next day erases it again.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < CLIMATE_RING_CAPACITY; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  sim.erase_keeps_head = true;
  sim.cut_erase_after = 0;
  assert(!climateRingAppend(&r, day((uint16_t)(D + CLIMATE_RING_CAPACITY))));
  r = boot();
  {
    const uint16_t n = readAll(r);
    assert(out[n - 1].day == D + CLIMATE_RING_CAPACITY - 1);
    for (uint16_t i = 1; i < n; i++) assert(out[i].day > out[i - 1].day);
  }
  assert(climateRingAppend(&r, day((uint16_t)(D + CLIMATE_RING_CAPACITY + 1))));
  r = boot();
  {
    const uint16_t n = readAll(r);
    assert(n == 3 * CLIMATE_RING_DAYS_PER_SECTOR + 1);
    assert(out[0].day == D + CLIMATE_RING_DAYS_PER_SECTOR);
  }

  // An erase that fails without a power loss: in the same session the ring
  // still reads every day, the next day erases and goes on.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < CLIMATE_RING_CAPACITY; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  sim.glitch_erase = true;
  assert(!climateRingAppend(&r, day((uint16_t)(D + CLIMATE_RING_CAPACITY))));
  expectRun(r, D, (uint16_t)(D + CLIMATE_RING_CAPACITY - 1));
  assert(climateRingAppend(&r, day((uint16_t)(D + CLIMATE_RING_CAPACITY + 1))));
  assert(readAll(r) == 3 * CLIMATE_RING_DAYS_PER_SECTOR + 1);

  // A header write that fails in the same session: the sector is opened again
  // by the next day, nothing written twice.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < CLIMATE_RING_DAYS_PER_SECTOR; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  sim.glitch_write = true;
  assert(!climateRingAppend(&r, day(D + 255)));
  assert(climateRingAppend(&r, day(D + 256)));
  r = boot();
  assert(readAll(r) == 256 && out[255].day == D + 256);

  // A read error while finding the head or while reading days: nothing is
  // decided on it, and a short read says so.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < 300; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  r = boot();
  // Headers: sectors 0 and 1 once, the empty 2 and 3 twice each; then the
  // head sector's slots, the second chunk of them fails.
  sim.fail_read_nth = 2 + 2 * 2 + 2;
  assert(!climateRingAppend(&r, day(D + 300)));
  assert(climateRingAppend(&r, day(D + 300)));
  r = boot();
  expectRun(r, D, D + 300);
  sim.fail_read_nth = 3;
  {
    bool complete = true;
    const uint16_t n = climateRingRead(&r, out, &complete);
    assert(!complete && n < 301);
  }
  expectRun(r, D, D + 300);

  // The head header read wrong once at boot: read again rather than taking
  // the head for empty and erasing it with the next day.
  fresh(0xFF);
  r = boot();
  for (int i = 0; i < 400; i++) assert(climateRingAppend(&r, day((uint16_t)(D + i))));
  r = boot();
  sim.flip_header = 1;   // the head: 255 days in sector 0, 145 in sector 1
  assert(climateRingAppend(&r, day(D + 400)));
  r = boot();
  expectRun(r, D, D + 400);

  // Days of the first layout (no headers, a day from slot 0): not read, and
  // erased with the sector the ring opens first.
  fresh(0xFF);
  for (int i = 0; i < 3; i++) climateDayEncode(day((uint16_t)(D + i)), sim.mem + i * CLIMATE_DAY_REC_BYTES);
  r = boot();
  assert(readAll(r) == 0);
  assert(climateRingAppend(&r, day(D + 5)));
  r = boot();
  expectRun(r, D + 5, D + 5);

  // The header refuses what is not one.
  uint8_t h[CLIMATE_DAY_REC_BYTES];
  uint32_t seq = 0;
  climateRingHeaderEncode(0x01020304, h);
  assert(climateRingHeaderDecode(h, &seq) && seq == 0x01020304);
  h[6] ^= 1;
  assert(!climateRingHeaderDecode(h, &seq));
  h[6] ^= 1;
  h[CLIMATE_RING_LAYOUT_AT] = 1;
  assert(!climateRingHeaderDecode(h, &seq));
  memset(h, 0xFF, sizeof(h));
  assert(!climateRingHeaderDecode(h, &seq));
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
print("ok climate ring")
