"""Compile the fuel gauge rules and check plausibility, flow, hold, runtime and its text."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/fuel_rules.h"
#include <cassert>
#include <cmath>
#include <cstring>

static BqWords pack() {
  BqWords w = {};
  w.deci_kelvin = 2981;      // 25.0 C
  w.millivolts = 3950;
  w.rsoc_pct = 63;
  w.health_pct = 98;
  return w;
}

static void plausibility() {
  assert(bqWordsPlausible(pack()));
  BqWords w = pack();
  w.millivolts = 0xFFFF; assert(!bqWordsPlausible(w));     // a read that never arrived
  w = pack(); w.millivolts = 1500; assert(!bqWordsPlausible(w));
  w = pack(); w.rsoc_pct = 101; assert(!bqWordsPlausible(w));
  w = pack(); w.health_pct = 0xFFFF; assert(!bqWordsPlausible(w));
  w = pack(); w.deci_kelvin = 0; assert(!bqWordsPlausible(w));
  w = pack(); w.deci_kelvin = 3800; assert(!bqWordsPlausible(w));
  // Still starting up: its words are not settled yet.
  w = pack(); w.status = BQ_STATUS_INIT; assert(!bqWordsPlausible(w));
  w = pack(); w.status = BQ_STATUS_FC | BQ_STATUS_DSG; assert(bqWordsPlausible(w));
}

static void units() {
  assert(fabsf(bqCelsius(2981) - 25.0f) < 0.01f);
  assert(fabsf(bqCelsius(2681) + 5.0f) < 0.01f);
  assert(bqMinutes(BQ_MINUTES_NONE) == -1);
  assert(bqMinutes(250) == 250);
}

static void flow() {
  assert(bqFlowWanted(-300, 0, FUEL_FLOW_RESTING) == FUEL_FLOW_DISCHARGING);
  assert(bqFlowWanted(500, 0, FUEL_FLOW_RESTING) == FUEL_FLOW_CHARGING);
  assert(bqFlowWanted(0, BQ_STATUS_FC, FUEL_FLOW_CHARGING) == FUEL_FLOW_FULL);
  // The full flag stays a while after the plug is pulled: the load wins.
  assert(bqFlowWanted(-300, BQ_STATUS_FC, FUEL_FLOW_FULL) == FUEL_FLOW_DISCHARGING);
  // A trickle below the entry line is no charging yet ...
  assert(bqFlowWanted(15, 0, FUEL_FLOW_RESTING) == FUEL_FLOW_RESTING);
  assert(bqFlowWanted(-15, 0, FUEL_FLOW_RESTING) == FUEL_FLOW_RESTING);
  // ... but keeps a direction already shown, down to the leave line.
  assert(bqFlowWanted(15, 0, FUEL_FLOW_CHARGING) == FUEL_FLOW_CHARGING);
  assert(bqFlowWanted(-15, 0, FUEL_FLOW_DISCHARGING) == FUEL_FLOW_DISCHARGING);
  assert(bqFlowWanted(5, 0, FUEL_FLOW_CHARGING) == FUEL_FLOW_RESTING);
  assert(bqFlowWanted(-5, 0, FUEL_FLOW_DISCHARGING) == FUEL_FLOW_RESTING);
  // Exactly on the lines: entry at 20 mA, leaving at 10 mA.
  assert(bqFlowWanted(20, 0, FUEL_FLOW_RESTING) == FUEL_FLOW_CHARGING);
  assert(bqFlowWanted(-20, 0, FUEL_FLOW_RESTING) == FUEL_FLOW_DISCHARGING);
  assert(bqFlowWanted(19, 0, FUEL_FLOW_RESTING) == FUEL_FLOW_RESTING);
  assert(bqFlowWanted(10, 0, FUEL_FLOW_CHARGING) == FUEL_FLOW_CHARGING);
  assert(bqFlowWanted(-10, 0, FUEL_FLOW_DISCHARGING) == FUEL_FLOW_DISCHARGING);
  assert(bqFlowWanted(9, 0, FUEL_FLOW_CHARGING) == FUEL_FLOW_RESTING);
  // Topped up with the charger still trickling: full, not charging.
  assert(bqFlowWanted(40, BQ_STATUS_FC, FUEL_FLOW_CHARGING) == FUEL_FLOW_FULL);
  assert(strcmp(fuelFlowName(FUEL_FLOW_DISCHARGING), "discharging") == 0);
  assert(strcmp(fuelFlowName(FUEL_FLOW_FULL), "full") == 0);
}

static void hold() {
  FuelFlowHold h = { FUEL_FLOW_DISCHARGING, FUEL_FLOW_DISCHARGING, 0 };
  // Charging shows on the first sample.
  assert(fuelFlowStep(&h, FUEL_FLOW_CHARGING) == FUEL_FLOW_CHARGING);
  // Leaving it takes three polls in a row.
  assert(fuelFlowStep(&h, FUEL_FLOW_RESTING) == FUEL_FLOW_CHARGING);
  assert(fuelFlowStep(&h, FUEL_FLOW_RESTING) == FUEL_FLOW_CHARGING);
  assert(fuelFlowStep(&h, FUEL_FLOW_RESTING) == FUEL_FLOW_RESTING);
  // One odd sample in between starts the count again.
  assert(fuelFlowStep(&h, FUEL_FLOW_FULL) == FUEL_FLOW_RESTING);
  assert(fuelFlowStep(&h, FUEL_FLOW_DISCHARGING) == FUEL_FLOW_RESTING);
  assert(fuelFlowStep(&h, FUEL_FLOW_FULL) == FUEL_FLOW_RESTING);
  assert(fuelFlowStep(&h, FUEL_FLOW_FULL) == FUEL_FLOW_RESTING);
  assert(fuelFlowStep(&h, FUEL_FLOW_FULL) == FUEL_FLOW_FULL);
}

static void runtime() {
  // 60 % at -12 %/h lasts 5 h, whatever the cell holds.
  assert(fuelMinutesFromRate(60, -12, 1.5f) == 300);
  assert(fuelMinutesFromRate(60, -1, 1.5f) == -1);    // noise around rest
  assert(fuelMinutesFromRate(60, 8, 1.5f) == -1);     // charging
  assert(fuelMinutesFromRate(0, -12, 1.5f) == -1);
  assert(fuelMinutesFromRate(60, NAN, 1.5f) == -1);
  assert(fuelMinutesFromRate(60, 0, 0) == -1);         // no division by zero
}

static void minutesText() {
  char b[24];
  fuelMinutesText(b, sizeof(b), 431);
  assert(strcmp(b, "7 h 11 min") == 0);
  fuelMinutesText(b, sizeof(b), 60);
  assert(strcmp(b, "1 h 0 min") == 0);
  fuelMinutesText(b, sizeof(b), 45);
  assert(strcmp(b, "45 min") == 0);
}

int main() {
  plausibility();
  units();
  flow();
  hold();
  runtime();
  minutesText();
  return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source)
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"), str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("fuel rules: ok")
