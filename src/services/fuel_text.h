#pragma once

// The battery's values as labelled lines, shared by the status page's card
// (web/web_battery.cpp) and the popup behind the header battery
// (ui/battery_popup.cpp), so both say the same thing in the same words.
// Each fills a caption (a string id) and its value; the value is plain
// UTF-8, the web escapes it.

#include <stddef.h>

#include "hardware/fuel_gauge.h"

#define FUEL_LINE_VALUE_LEN 40

struct FuelLine {
  int key;                          // string id of the caption
  char value[FUEL_LINE_VALUE_LEN];
};

// "charging", "discharging", "full" or "resting", as a string id.
int fuelFlowWord(FuelGaugeFlow flow);

// The time that applies: to empty while discharging, to full while charging.
// False, with "-" as the value, while there is no estimate (resting, or a
// discharge too new to measure).
bool fuelLineTime(const FuelGaugeDetail &d, FuelLine *out);

void fuelLineVoltage(const FuelGaugeDetail &d, FuelLine *out);

// MAX17048: the charge rate in %/h, its only measure of flow.
void fuelLineRate(const FuelGaugeDetail &d, FuelLine *out);

// BQ27Z746: what only a gauge with a sense resistor knows. The current is
// the gauge's average.
void fuelLineCurrent(const FuelGaugeDetail &d, FuelLine *out);
void fuelLineTemp(const FuelGaugeDetail &d, FuelLine *out);
void fuelLineHealth(const FuelGaugeDetail &d, FuelLine *out);
// False before the gauge has a full capacity to measure against.
bool fuelLineRemaining(const FuelGaugeDetail &d, FuelLine *out);
