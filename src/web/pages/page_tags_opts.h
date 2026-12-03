#pragma once

#include <Arduino.h>
#include <WebServer.h>

// The tag options card of the settings page (page_tags_opts.cpp): its
// markup, its script, and the routes GET and POST /api/tagopts. page_config.cpp
// calls all three.
void tagOptsCard(String& h);
void tagOptsScript(String& h);
void tagOptsRoutes(WebServer& srv);

// The formats the scale writes after a link, as <option>s in the device's
// order, with the one given selected. The tag page's write selector starts
// from the same list and the scale's current format.
void tagFormatOptions(String& h, uint8_t selected);
