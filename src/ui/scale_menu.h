#pragma once

void buildScaleSubScreen();

// Remembers where the list was scrolled to, for the rebuild that follows a
// toggle. Call it immediately before deleting the screen.
void scaleSubScrollRemember();

// Drops the remembered list without keeping its offset. For the paths that
// delete the screen and do not rebuild it - navigating away, not toggling.
void scaleSubScrollForget();
