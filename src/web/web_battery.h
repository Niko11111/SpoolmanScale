#pragma once

#include <Arduino.h>

// The battery on the status page: a card with everything the fuel gauge
// knows, and the same as JSON for /status.json. Both are empty (the card) or
// null (the JSON) when no gauge answers.
String webBatteryCard();
String webBatteryJson();
