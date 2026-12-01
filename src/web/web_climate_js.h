#pragma once

#include <WebServer.h>

// /climate.js: draws the room climate card on the drying page - the 24 hour
// curves from /api/climate and the kept days from /api/climate/days. One
// literal in flash, cached by the browser for as long as the firmware stays
// the same; the page hands it its translated texts as CLS.
void webClimateScriptRoute(WebServer &srv);
