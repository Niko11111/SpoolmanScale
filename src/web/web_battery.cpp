#include "web/web_battery.h"

#include <math.h>
#include <stdio.h>

#include "hardware/fuel_gauge.h"
#include "services/fuel_rules.h"
#include "services/fuel_text.h"
#include "web/web_shell.h"
// Last on purpose: T() is a macro, see web_climate.cpp.
#include "lang.h"

static String row(int key, const String &value) {
  String s = F("<div class='row'><span class='k'>");
  s += T(key);
  s += F("</span><span class='v'>");
  s += value;
  s += F("</span></div>");
  return s;
}

static String row(const FuelLine &line) {
  return row(line.key, htmlEsc(line.value));
}

// What only the BQ27Z746 measures: current, temperature and capacity. The
// rated capacity and the averaged current stay in status.json: the health
// row already says how far the cell has fallen below its rating, and the card
// sits in half a row.
static String countingRows(const FuelGaugeDetail &d) {
  String h;
  FuelLine l;
  fuelLineCurrent(d, &l);
  h += row(l);
  fuelLineTemp(d, &l);
  h += row(l);
  if (fuelLineRemaining(d, &l)) h += row(l);
  fuelLineHealth(d, &l);
  h += row(l);
  return h;
}

String webBatteryCard() {
  FuelGaugeDetail d;
  if (!fuelGaugeDetail(&d)) return String();
  const bool counts = d.chip == FUEL_CHIP_BQ27Z746;
  FuelLine l;

  // Half a row, beside the access card: see the status page.
  String h = F("<div class='card'><h2>");
  h += T(STR_W_C_BATTERY);
  h += F("</h2><div class='rows'>");
  h += row(STR_W_R_BAT_CHIP, fuelGaugeChipName(d.chip));
  h += row(STR_W_R_BAT_CHARGE, String(d.percent) + F(" % &middot; ") + T(fuelFlowWord(d.flow)));
  // Right under the charge: how long it lasts is what most owners look for.
  if (fuelLineTime(d, &l)) h += row(l);
  fuelLineVoltage(d, &l);
  h += row(l);
  if (counts) {
    h += countingRows(d);
  } else {
    fuelLineRate(d, &l);
    h += row(l);
  }
  h += F("</div><p class='note'>");
  h += T(counts ? STR_W_BAT_LEARN_NOTE : STR_W_BAT_RATE_NOTE);
  h += F("</p></div>");
  return h;
}

// A value the chip does not have is null rather than 0 or -1, so a support
// paste cannot be misread.
static void addNumber(String &j, const char *key, double value, bool known, const char *format) {
  j += ",\"";
  j += key;
  j += "\":";
  if (!known) {
    j += F("null");
    return;
  }
  char b[24];
  snprintf(b, sizeof(b), format, value);
  j += b;
}

String webBatteryJson() {
  FuelGaugeDetail d;
  if (!fuelGaugeDetail(&d)) return F("null");
  String j = F("{\"chip\":\"");
  j += fuelGaugeChipName(d.chip);
  j += F("\",\"flow\":\"");
  j += fuelFlowName(d.flow);
  j += '"';
  addNumber(j, "pct", d.percent, true, "%.0f");
  addNumber(j, "chipPct", d.chip_percent, !isnan(d.chip_percent), "%.2f");
  addNumber(j, "v", d.volts, true, "%.3f");
  addNumber(j, "mA", d.current_ma, !isnan(d.current_ma), "%.0f");
  addNumber(j, "avgMa", d.avg_current_ma, !isnan(d.avg_current_ma), "%.0f");
  addNumber(j, "ratePctH", d.rate_pct_h, !isnan(d.rate_pct_h), "%.2f");
  addNumber(j, "tC", d.temp_c, !isnan(d.temp_c), "%.1f");
  addNumber(j, "toEmptyMin", d.to_empty_min, d.to_empty_min >= 0, "%.0f");
  addNumber(j, "toFullMin", d.to_full_min, d.to_full_min >= 0, "%.0f");
  addNumber(j, "remMah", d.remaining_mah, d.remaining_mah >= 0, "%.0f");
  addNumber(j, "fullMah", d.full_mah, d.full_mah >= 0, "%.0f");
  addNumber(j, "designMah", d.design_mah, d.design_mah >= 0, "%.0f");
  addNumber(j, "cycles", d.cycles, d.cycles >= 0, "%.0f");
  addNumber(j, "healthPct", d.health_pct, d.health_pct >= 0, "%.0f");
  j += '}';
  return j;
}
