#pragma once

#include <Arduino.h>
#include <WebServer.h>

// The options card of the tag page (page_tags_opts.cpp): its markup, its
// script, and the routes GET and POST /api/tagopts. page_tags.cpp calls all
// three, in the places they had there.
void tagOptsCard(String& h);
void tagOptsScript(String& h);
void tagOptsRoutes(WebServer& srv);
