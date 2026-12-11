#pragma once

// Rows of the spool list before it says "x of y spools shown". Rows past the
// internal reserve are built in PSRAM since 0.9.3, so the default no longer
// has to fit the internal heap; 50 scrolled smoothly with 32 rows in PSRAM.
#define SPOOL_LIST_LIMIT_DEFAULT 50

extern int spool_list_limit;
extern int location_list_limit;
