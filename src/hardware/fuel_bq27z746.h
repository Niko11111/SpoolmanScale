#pragma once

#include "hardware/fuel_gauge.h"

// The TI BQ27Z746 behind hardware/fuel_gauge.h, for instance on the PN Labs
// Battery Pal. Only fuel_gauge.cpp calls this: it decides when to look for a
// gauge and which chip is in use. The driver only reads. The chip's data
// flash holds the cell protection limits, and writing it is left to the
// module maker's own tools.

bool bqGaugePresent();
// One read on I2C_EXT, from the loop task. Without a gauge it probes 0x55
// first and believes a first answer only when two reads in a row agree and
// look like a one-cell pack. Once present, three failed or implausible reads
// in a row and it is gone. Something at 0x55 that reads as no gauge is only
// asked again when force is set (boot, bus rescan). Returns true when what
// the header shows changed.
bool bqGaugePoll(bool force);
int bqGaugePercent();
FuelGaugeFlow bqGaugeFlow();
void bqGaugeDetail(FuelGaugeDetail *out);
