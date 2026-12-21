#pragma once

// After the browser changed a setting (web_settings_refresh_pending): the
// settings screen open on the scale right now - Spools & scale, Last used,
// the active backend's More options or the time zone picker - is rebuilt in
// place, so it shows the new
// value. Spools & scale is rebuilt hidden too, since a way back shows it again
// as it is; the others are built fresh whenever they open and are left alone
// while closed. From the loop only, never from a web handler.
void refreshOpenSettingsScreen();
