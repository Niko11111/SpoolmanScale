#pragma once

#include <Arduino.h>
#include <WebServer.h>

// The room climate card on the drying page: the smoothed values, the last
// 24 hours and every kept day, drawn by /climate.js. Empty when no climate
// sensor is fitted.
String webClimateCard();

// One row for the status page's hardware card: the values and, where the
// drying page is open, a link to it. Empty without a sensor.
String webClimateStatusRow();

// /api/climate (the smoothed values and the 24 hour history),
// /api/climate/days (every kept day) and /climate.js.
void webClimateRoutes(WebServer &srv);
