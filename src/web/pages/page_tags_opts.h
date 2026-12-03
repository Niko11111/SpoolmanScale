#pragma once

#include <Arduino.h>
#include <WebServer.h>

// The tag write options of the settings page (page_tags_opts.cpp): the
// controls that fold out under the row Tags schreiben (page_config_scale.cpp),
// their script, and the routes GET and POST /api/tagopts.
void tagOptsBody(String& h);
void tagOptsScript(String& h);
void tagOptsRoutes(WebServer& srv);

// The formats the scale writes after a link, as <option>s in the device's
// order, with the one given selected. The tag page's write selector starts
// from the same list and the scale's current format.
void tagFormatOptions(String& h, uint8_t selected);
