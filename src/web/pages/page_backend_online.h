#pragma once

#include <Arduino.h>
#include <WebServer.h>

// The online services on the backend page (services/backend_profiles.h): their
// row of buttons, the line under the rows, a card per service, their script and
// their routes. A button opens its own card and switches nothing.
String backendOnlineTabs();
String backendOnlineNote();
String backendOnlineCards();
String backendOnlineScript();
void   backendOnlineRoutes(WebServer &srv);
