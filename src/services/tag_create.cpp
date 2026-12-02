#include "tag_create.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "../app/app_state.h"
#include "../bambu/material_match.h"
#include "tag_create_bambu.h"
#include "tag_create_creality.h"
#include "tag_create_ntag.h"
#include "tag_create_opt.h"
#include "tag_create_snapmaker.h"
#include "tag_create_tigertag.h"


void tagFilamentPlanClear(TagFilamentPlan* plan) {
  if (plan) memset(plan, 0, sizeof(*plan));
}

int tagCreateTare(const TagCreateInput& in, const TagFilamentPlan& plan,
                  uint8_t* from, TareQuality* quality) {
  int w = 0;
  uint8_t src = TARE_NONE;
  if (plan.state == TFS_FOUND && plan.found_spool_weight_g > 0) {
    w = plan.found_spool_weight_g; src = TARE_FILAMENT;
  } else if (plan.vendor_spool_weight_g > 0) {
    w = plan.vendor_spool_weight_g; src = TARE_VENDOR;
  } else if (plan.spool_weight_g > 0 || in.spool_weight_g > 0) {
    // The plan's is the database entry's, or the input's copied over; the
    // input's is a catalog pick or the fixed core.
    w = plan.spool_weight_g > 0 ? plan.spool_weight_g : in.spool_weight_g;
    src = TARE_SPOOL;
  }
  // Only the fixed core is a default, and an entry that says the same number
  // is none better - the filament's and the brand's included, which the
  // scale filled with that core when it created them (spoolTareQuality()).
  if (from) *from = src;
  if (quality) *quality = spoolTareQuality(w, in.spool_weight_default, in.spool_weight_g);
  return w;
}

// One per kind of tag that can become a spool, tried in this order. Each
// answers false for a scan that is not its own. A new kind is a file of its
// own (tag_create_bambu.cpp is the pattern) and a line here.
typedef bool (*TagCreateBuilder)(TagCreateInput* out);
static const TagCreateBuilder TAG_CREATE_BUILDERS[] = {
  tagCreateInputFromBambu,
  tagCreateInputFromCreality,
  tagCreateInputFromOpenPrintTag,
  tagCreateInputFromSnapmaker,
  // Before the NTAG records: those take ACE and OpenSpool only, but the
  // order says which reads a TigerTag.
  tagCreateInputFromTigerTag,
  tagCreateInputFromNtag,
};

bool tagCreateInputFromTag(TagCreateInput* in) {
  if (!in) return false;
  for (TagCreateBuilder build : TAG_CREATE_BUILDERS) {
    memset(in, 0, sizeof(*in));
    if (build(in)) return true;
  }
  memset(in, 0, sizeof(*in));
  return false;
}

void tagCreateSplitProduct(TagCreateInput* in) {
  in->subtype[0] = '\0';
  const size_t n = strlen(in->material);
  const char* p = in->product;
  if (n && strncasecmp(p, in->material, n) == 0 && (p[n] == ' ' || p[n] == '-')) {
    snprintf(in->subtype, sizeof(in->subtype), "%s", p + n + 1);
    return;
  }
  // Not led by the base: split at the first separator, the way the link
  // list reads a tag's material.
  extractBambuSubtype(p, in->subtype, sizeof(in->subtype));
}

void tagCreateAddColor(TagCreateInput* in, uint32_t rgb) {
  if (in->color_count >= TAG_CREATE_COLOURS) return;
  snprintf(in->colors_hex[in->color_count], sizeof(in->colors_hex[0]), "%06X", (unsigned)(rgb & 0xFFFFFF));
  if (in->color_count == 0) snprintf(in->color_hex, sizeof(in->color_hex), "%s", in->colors_hex[0]);
  in->color_count++;
}

void tagCreateColorsFromTag(TagCreateInput* in) {
  in->color_hex[0] = in->rgba[0] = '\0';
  in->color_count = 0;
  in->clear = false;
  if (!g_tag.color.valid) return;
  snprintf(in->rgba, sizeof(in->rgba), "%06X%02X",
           (unsigned)g_tag.color.rgb, (unsigned)g_tag.color.alpha);
  // A clear filament names no hue; 000000 would make it black.
  if (!spoolColorNamesHue(g_tag.color)) { in->clear = true; return; }
  tagCreateAddColor(in, g_tag.color.rgb);
  if (g_tag.color_count >= 2 && g_tag.color2.valid && spoolColorNamesHue(g_tag.color2))
    tagCreateAddColor(in, g_tag.color2.rgb);
}

void tagCreateColorList(const TagCreateInput& in, char* out, size_t out_size) {
  size_t o = 0;
  out[0] = '\0';
  for (uint8_t i = 0; i < in.color_count && o + 8 < out_size; i++)
    o += snprintf(out + o, out_size - o, i ? ",%s" : "%s", in.colors_hex[i]);
}

// "PLA Tough+ Cyan" names the material too; what follows it counts.
static const char* afterMaterial(const char* name, const char* material) {
  if (!material[0] || !tagCreateStartsWithWord(name, material)) return name;
  name += strlen(material);
  while (*name == ' ' || *name == '-') name++;
  return name;
}

// The colour's name with at most one bracket behind it: "Black",
// "Black (10101)" and "Neon City (Blue-Magenta)" name the colour, "Tough+
// Black" and "Black Matte" do not.
static bool namedAsColor(const char* name, const TagCreateInput& in) {
  if (!in.color_name_en[0] || !tagCreateStartsWithWord(name, in.color_name_en)) return false;
  const char* rest = name + strlen(in.color_name_en);
  while (*rest == ' ') rest++;
  if (!*rest) return true;
  const char* close = strchr(rest, ')');
  return *rest == '(' && close && close[1] == '\0';
}

bool tagCreateNameMatches(const char* name, const TagCreateInput& in) {
  if (!name || !name[0]) return false;
  name = afterMaterial(name, in.material);
  // A clear or multi colour spool shares its product line (and on a PC spool
  // that line is the bare material) with every other colour of it, and its
  // colour decides nothing: only its name tells "Transparent" from
  // "Clear Black". With or without the product line in front.
  if (in.clear || in.color_count >= 2) {
    if (namedAsColor(name, in)) return true;
    if (!in.subtype[0] || !tagCreateStartsWithWord(name, in.subtype)) return false;
    name += strlen(in.subtype);
    while (*name == ' ' || *name == '-') name++;
    return namedAsColor(name, in);
  }
  // A product without a subtype ("PLA" alone) has nothing more to compare.
  if (!in.subtype[0]) return true;
  if (tagCreateStartsWithWord(name, in.subtype)) return true;
  return tagCreatePlainLine(in) && namedAsColor(name, in);
}

bool tagCreateNamedByColor(const TagCreateInput& in) {
  return tagCreatePlainLine(in) || in.color_count >= 2 || in.clear;
}

bool tagCreatePlainLine(const TagCreateInput& in) {
  return in.plain_line[0] && strcasecmp(in.subtype, in.plain_line) == 0;
}

bool tagCreateSubgroupMatches(const char* subgroup, const char* designation,
                              const TagCreateInput& in) {
  // Equal, not contained: "tough" is in "tough-plus" and is another product.
  if (subgroup && subgroup[0]) return bambuSubtypeEquals(subgroup, in.subtype);
  // Created by hand, without a subgroup: read like a Spoolman name.
  return tagCreateNameMatches(designation, in);
}

bool tagCreateArticleInText(const char* text, const char* article) {
  if (!text || !article || !article[0]) return false;
  char needle[16];
  snprintf(needle, sizeof(needle), "(%s)", article);
  return strstr(text, needle) != nullptr;
}

bool tagCreateSameHex(const char* a, const char* b) {
  if (!a || !b) return false;
  if (*a == '#') a++;
  if (*b == '#') b++;
  // Six digits decide; an alpha pair behind them does not.
  if (strlen(a) < 6 || strlen(b) < 6) return false;
  return strncasecmp(a, b, 6) == 0;
}

static const char* colorWord(const TagCreateInput& in) {
  return in.color_name_en[0] ? in.color_name_en : in.color_hex;
}

void tagCreateSpoolmanName(const TagCreateInput& in, char* out, size_t out_size) {
  // SpoolmanDB's style: the product line in front, except where it names the
  // filament by its colour alone, or the colour's name already opens with the
  // line ("Translucent Gray", which came out as "Translucent Translucent Gray").
  if (in.subtype[0] && !tagCreateNamedByColor(in) && !tagCreateColorCarriesLine(in)) snprintf(out, out_size, "%s %s", in.subtype, colorWord(in));
  else                                             snprintf(out, out_size, "%s", colorWord(in));
}

void tagCreateFilamanColorName(const TagCreateInput& in, char* out, size_t out_size) {
  if (in.article[0]) snprintf(out, out_size, "%s (%s)", colorWord(in), in.article);
  else               snprintf(out, out_size, "%s", colorWord(in));
}

// "Tough+" as the FilamentDB writes it: "Tough Plus" in the designation,
// "tough-plus" as the subgroup.
static void subtypeSpelled(const char* subtype, bool as_subgroup, char* out, size_t out_size) {
  size_t o = 0;
  for (const char* p = subtype; *p && o + 6 < out_size; p++) {
    if (*p == '+') {
      const char* plus = as_subgroup ? "-plus" : " Plus";
      memcpy(out + o, plus, 5);
      o += 5;
    } else if (as_subgroup) {
      out[o++] = *p == ' ' ? '-' : (char)tolower((unsigned char)*p);
    } else {
      out[o++] = *p;
    }
  }
  out[o] = '\0';
}

void tagCreateFilamanSubgroup(const TagCreateInput& in, char* out, size_t out_size) {
  subtypeSpelled(in.subtype, true, out, out_size);
}

void tagCreateFilamanDesignation(const TagCreateInput& in, char* out, size_t out_size) {
  char color[64];
  tagCreateFilamanColorName(in, color, sizeof(color));
  if (!in.subtype[0] || tagCreatePlainLine(in)) { snprintf(out, out_size, "%s", color); return; }
  char words[32];
  subtypeSpelled(in.subtype, false, words, sizeof(words));
  snprintf(out, out_size, "%s - %s", words, color);
}
