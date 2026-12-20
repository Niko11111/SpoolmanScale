#pragma once

// The NFC scan of the loop task. The NFC bus belongs to this task: both run
// from appLoop() only, in their places there.

// The way back for a reader that failed at boot or locked up. Before
// diagnosticsTick(), as it always ran.
void tagReaderRecoverTick();

// One pass of the scan: the read-rate measurement, the poll and what the tag
// it found (or the lack of one) leads to. Called on every pass, after the
// scale and before the link button bar.
void tagScanTick();

// A removed tag's "dealt with" markers (so it reads as news when put back).
// Normally dropped the moment the removal is declared; with the hold time at
// 0 s they wait out the ~250 ms debounce instead, so the same tag read again
// in that window leaves the screen untouched. appLoop() calls this when it
// finally clears the display; does nothing unless markers are being held.
void tagScanForgetRemoved();
