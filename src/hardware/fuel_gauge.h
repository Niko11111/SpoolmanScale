#pragma once

#include <stdint.h>

// One battery fuel gauge on I2C_EXT, whichever chip it is: a MAX17048 at
// 0x36 (this file's own driver, fuel_gauge.cpp) or a TI BQ27Z746 at 0x55
// (fuel_bq27z746.cpp, for instance on the PN Labs Battery Pal). The header,
// the settings and the status page ask only this interface.

// What the cell is doing. The MAX17048 has no flag for "done": full is the
// ceiling with the rate fallen away. The BQ27Z746 measures the current and
// sets a fully-charged flag itself.
enum FuelGaugeFlow : uint8_t {
  FUEL_FLOW_RESTING = 0,
  FUEL_FLOW_CHARGING,
  FUEL_FLOW_DISCHARGING,
  FUEL_FLOW_FULL
};

enum FuelGaugeChip : uint8_t {
  FUEL_CHIP_NONE = 0,
  FUEL_CHIP_MAX17048,
  FUEL_CHIP_BQ27Z746
};

// Everything the gauge knows, for the status page and support. What the chip
// does not measure is NAN for a float and -1 for an int: the MAX17048 has no
// current, temperature or capacity, only a rate in %/h.
struct FuelGaugeDetail {
  FuelGaugeChip chip;
  FuelGaugeFlow flow;
  int percent;            // as the header shows it
  float chip_percent;     // the chip's own reading
  float volts;
  float current_ma;       // positive while charging
  float avg_current_ma;
  float rate_pct_h;       // MAX17048, smoothed
  float temp_c;
  int to_empty_min;       // -1 without an estimate
  int to_full_min;
  int remaining_mah;
  int full_mah;           // what the BQ27Z746 has learned the cell holds
  int design_mah;         // what the module maker set
  int cycles;
  int health_pct;
};

bool fuelGaugePresent();
// Whether a gauge has ever answered on this scale (NVS "fuel_seen"). The
// settings for the battery are only offered then.
bool fuelGaugeSeen();
int fuelGaugePercent();
FuelGaugeFlow fuelGaugeFlow();
FuelGaugeChip fuelGaugeChip();
// "MAX17048", "BQ27Z746", or "" without a gauge.
const char *fuelGaugeChipName(FuelGaugeChip chip);
// False without a gauge.
bool fuelGaugeDetail(FuelGaugeDetail *out);

// One read of the gauge on I2C_EXT. Call from the loop task, which owns that
// bus. A scale that has never had a gauge is asked only with force, at boot
// and on a bus rescan, so the poll does not sit on the NFC reader's bus for
// nothing; one that has had one is asked every half minute while it is
// missing. force also ignores that wait. Returns true when the header's
// picture of the cell changed.
bool fuelGaugePoll(bool force = false);
