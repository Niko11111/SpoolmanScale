#pragma once

// The unit the room temperature is shown in: Celsius, or Fahrenheit for
// whoever reads a room in it. Readings, history and log stay in Celsius; this
// only turns a value into what the screen and the web page show. Print and
// drying temperatures are not touched (climate_rules.h says why).

bool climateFahrenheit();
// Saved in NVS at once; takes effect on the next draw.
void climateSetFahrenheit(bool on);

// A temperature, and a span of degrees, in the chosen unit.
float climateShowTemp(float temp_c);
float climateShowSpan(float span_c);
// "°C" or "°F", UTF-8.
const char *climateUnit();
