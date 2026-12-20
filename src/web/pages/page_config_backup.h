#pragma once

#include <Arduino.h>
#include <WebServer.h>

void configBackupCard(String &h);
void configBackupScript(String &h);
void configBackupRoutes(WebServer &srv);
