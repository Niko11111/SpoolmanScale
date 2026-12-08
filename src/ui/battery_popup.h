#pragma once

// The popup behind the header battery: the exact charge, what the cell is
// doing, how long it lasts and what else the fuel gauge knows - three lines
// for a MAX17048, five for a BQ27Z746. Opened from the loop
// (show_battery_pending), closed by its X. Built when opened and released when
// closed, so a scale without a gauge never carries it.

void showBatteryPopup();

// Safe from a callback: the delete is asynchronous.
void closeBatteryPopup();

bool isBatteryPopupOpen();

// Every loop pass: keeps the numbers current while it is open, and closes it
// when the gauge is gone or a tag is read.
void batteryPopupTick();
