#pragma once

#include <Arduino.h>
#include <WebServer.h>

// The room climate card on the status page: the smoothed values and two
// 24 hour curves. Empty when no climate sensor is fitted.
String webClimateCard();

// /api/climate: the smoothed values and the history, one value per ten
// minute slot, oldest first, null for a slot without a reading.
void webClimateRoutes(WebServer &srv);
