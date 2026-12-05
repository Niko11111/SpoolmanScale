#pragma once

#include <Arduino.h>

#include "services/backend.h"

// A backend's mark in front of its name on the backend page, 16 x 18 px
// (.pmark in web_static.cpp). Nothing is added for a backend without one.
void addModeMark(String &h, BackendMode mode);   // the tabs of the local backends
void addProfileMark(String &h, uint8_t id);      // an online service's card
