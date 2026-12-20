#include "ui/theme.h"

#include <string.h>

#include "services/prefs_store.h"
#include "ui/main_screen.h"

// NVS key of the chosen palette. A uchar: UiThemeId.
#define THEME_PREF_KEY  "ui_theme"
#define WEB_OS_PREF_KEY "ui_web_os"     // bool

// Every colour starts out dark, so anything that runs before uiThemeBegin()
// still draws in the palette the scale has always had.
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) uint32_t UI_COL_##name = dark;
#include "ui/theme_palette.h"
#undef UI_COLOUR

// Per channel. A dark palette lightens a tile by 16 and 24, a light one
// darkens it as much.
#define SHADE_PRESSED_STEP  16
#define SHADE_BORDER_STEP   24
int UI_SHADE_PRESSED = SHADE_PRESSED_STEP;
int UI_SHADE_BORDER  = SHADE_BORDER_STEP;

static UiThemeId s_active = UI_THEME_DARK;

static const char* const PALETTE_NAMES[] = {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) #name,
#include "ui/theme_palette.h"
#undef UI_COLOUR
};

#define PALETTE_SIZE (sizeof(PALETTE_NAMES) / sizeof(PALETTE_NAMES[0]))

// Where each colour lands, in table order: one loop fills them all instead of
// one assignment per colour and palette.
static uint32_t* const PALETTE_VARS[PALETTE_SIZE] = {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) &UI_COL_##name,
#include "ui/theme_palette.h"
#undef UI_COLOUR
};

static const uint32_t PALETTES[UI_THEME_COUNT][PALETTE_SIZE] = {
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) dark,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) light,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) sm_dark,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) sm_light,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) fm_dark,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) fm_light,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) bb_dark,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) bb_light,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) sy_dark,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
  {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) sy_light,
#include "ui/theme_palette.h"
#undef UI_COLOUR
  },
};

static const uint32_t SLIM_PALETTE[PALETTE_SIZE] = {
#define UI_COLOUR(name, dark, light, sm_dark, sm_light, fm_dark, fm_light, bb_dark, bb_light, sy_dark, sy_light, slim) slim,
#include "ui/theme_palette.h"
#undef UI_COLOUR
};

static bool     s_slim_active = false;
static uint32_t s_theme_gen   = 1;

struct ThemeInfo {
  const char *key;   // what the web interface speaks
  bool dark;         // which way a tile's shade goes
};

static const ThemeInfo THEMES[UI_THEME_COUNT] = {
  { "dark",           true  },
  { "light",          false },
  { "spoolman_dark",  true  },
  { "spoolman_light", false },
  { "filaman_dark",   true  },
  { "filaman_light",  false },
  { "bambuddy_dark",  true  },
  { "bambuddy_light", false },
  { "spooly_dark",    true  },
  { "spooly_light",   false },
};

uint32_t uiShade(uint32_t colour, int step) {
  uint32_t out = 0;
  for (int shift = 0; shift <= 16; shift += 8) {
    int c = (int)((colour >> shift) & 0xFF) + step;
    if (c < 0) c = 0;
    if (c > 0xFF) c = 0xFF;
    out |= (uint32_t)c << shift;
  }
  return out;
}

static void applyPalette(UiThemeId id) {
  for (size_t i = 0; i < PALETTE_SIZE; i++) *PALETTE_VARS[i] = PALETTES[id][i];
  const int dir = THEMES[id].dark ? 1 : -1;
  UI_SHADE_PRESSED = dir * SHADE_PRESSED_STEP;
  UI_SHADE_BORDER  = dir * SHADE_BORDER_STEP;
  s_active = id;
}

void uiThemeApplySlimMode(bool slim) {
  if (slim) {
    for (size_t i = 0; i < PALETTE_SIZE; i++) *PALETTE_VARS[i] = SLIM_PALETTE[i];
    UI_SHADE_PRESSED = SHADE_PRESSED_STEP;
    UI_SHADE_BORDER  = SHADE_BORDER_STEP;
    s_slim_active = true;
  } else {
    const UiThemeCustom own = uiThemeCustomStored();
    applyPalette(uiThemeResolve(uiThemeStored(), own.follow));
    uiThemeApplyCustom(own);
    s_slim_active = false;
  }
  s_theme_gen++;

  // LVGL builds its default theme when the display driver registers, from
  // lv_conf.h. Re-initialised here with the palette's two colours; the mode
  // stays LV_THEME_DEFAULT_DARK for every palette, because every surface this
  // code draws sets its own colour and only the leftovers come from LVGL.
  lv_disp_t *disp = lv_disp_get_default();
  if (!disp) return;
  lv_theme_t *th = lv_theme_default_init(disp, lv_color_hex(UI_COL_LV_PRIMARY),
                                         lv_color_hex(UI_COL_LV_SECONDARY),
                                         LV_THEME_DEFAULT_DARK, LV_FONT_DEFAULT);
  lv_disp_set_theme(disp, th);
}

void uiThemeBegin() {
  // After backendLoadSettings() and loadPrefs(): Slim mode forces the
  // Neutral Graphite (pure black ground) palette across the whole UI;
  // Detail mode uses the stored/backend original palette.
  uiThemeApplySlimMode(mainScreenSlim());
}

UiThemeId uiThemeActive() { return s_active; }

bool uiThemeIsDark() { return s_slim_active ? true : THEMES[s_active].dark; }

bool uiThemeSlimActive() { return s_slim_active; }

uint32_t uiChevronColor(uint32_t detail_col) { return s_slim_active ? 0xb0b8c8u : detail_col; }

uint32_t uiThemeGeneration() { return s_theme_gen; }

UiThemeId uiThemeStored() {
  uint8_t stored = prefsGetUChar(THEME_PREF_KEY, UI_THEME_DARK);
  return stored < UI_THEME_COUNT ? (UiThemeId)stored : UI_THEME_DARK;
}

bool uiThemeStore(UiThemeId id) {
  if (id >= UI_THEME_COUNT) return false;
  return prefsPutUChar(THEME_PREF_KEY, (uint8_t)id);
}

const char* uiThemeKey(UiThemeId id) {
  return THEMES[id < UI_THEME_COUNT ? id : UI_THEME_DARK].key;
}

const char* uiThemeFamilyName(UiThemeId id) {
  switch (uiThemeInFamily(id, true)) {
    case UI_THEME_SPOOLMAN_DARK: return "Spoolman";
    case UI_THEME_FILAMAN_DARK:  return "FilaMan";
    case UI_THEME_BAMBUDDY_DARK: return "BamBuddy";
    case UI_THEME_SPOOLY_DARK:   return "Spooly";
    default:                     return nullptr;
  }
}

UiThemeId uiThemeInFamily(UiThemeId id, bool dark) {
  const uint8_t first = (uint8_t)(id < UI_THEME_COUNT ? id : UI_THEME_DARK) & ~1u;
  return (UiThemeId)(dark ? first : first + 1);
}

bool uiWebFollowsSystem() { return prefsGetBool(WEB_OS_PREF_KEY, false); }

bool uiWebFollowsSystemStore(bool on) { return prefsPutBool(WEB_OS_PREF_KEY, on); }

bool uiThemeFromKey(const char* key, UiThemeId* out) {
  if (!key || !out) return false;
  for (uint8_t i = 0; i < UI_THEME_COUNT; i++) {
    if (strcmp(key, THEMES[i].key) == 0) { *out = (UiThemeId)i; return true; }
  }
  return false;
}

size_t uiPaletteCount() { return PALETTE_SIZE; }

const char* uiPaletteName(size_t i) {
  return i < PALETTE_SIZE ? PALETTE_NAMES[i] : "";
}

uint32_t uiPaletteValue(UiThemeId id, size_t i) {
  if (i >= PALETTE_SIZE || id >= UI_THEME_COUNT) return 0;
  return PALETTES[id][i];
}
