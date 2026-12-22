/*******************************************************************************
 * SpoolmanScale - the symbols the UI fonts do not carry, at 18 px
 *
 * One glyph so far: the broken chain, U+F127, for releasing or unlinking a
 * tag, beside button captions at 18 px. A font of its own, so the UI fonts and
 * their line heights stay as they are. Generated, do not edit by hand:
 *
 *   npx lv_font_conv@1.5.3 --no-compress --no-prefilter --bpp 4 --size 18
 *     --font FontAwesome5-Solid+Brands+Regular.woff -r 0xF127
 *     --format lvgl --lv-include lvgl.h -o src/fonts/lv_font_icons_18.c
 *
 * Font Awesome 5 Free, SIL Open Font License 1.1, shipped with LVGL 8.3.11 in
 * scripts/built_in_font.
 ******************************************************************************/

#ifdef LV_LVGL_H_INCLUDE_SIMPLE
#include "lvgl.h"
#else
#include "lvgl.h"
#endif

#ifndef LV_FONT_ICONS_18
#define LV_FONT_ICONS_18 1
#endif

#if LV_FONT_ICONS_18

/*-----------------
 *    BITMAPS
 *----------------*/

/*Store the image of the glyphs*/
static LV_ATTRIBUTE_LARGE_CONST const uint8_t glyph_bitmap[] = {
    /* U+F127 "" */
    0x1a, 0x40, 0x0, 0x0, 0x0, 0x49, 0xba, 0x60,
    0x0, 0xcf, 0xf4, 0x0, 0x0, 0xb, 0xff, 0xff,
    0xfd, 0x20, 0xaf, 0xff, 0x40, 0x0, 0xcf, 0xff,
    0xff, 0xff, 0xe1, 0xb, 0xff, 0xf4, 0xa, 0xff,
    0xf6, 0x14, 0xdf, 0xf8, 0x0, 0xbf, 0xff, 0x43,
    0xff, 0x30, 0x0, 0x1f, 0xfd, 0x0, 0xb, 0xff,
    0xf4, 0x33, 0x0, 0x0, 0xd, 0xff, 0x0, 0x0,
    0xbf, 0xff, 0x40, 0x0, 0x0, 0xf, 0xfe, 0x0,
    0x18, 0xa, 0xff, 0xf5, 0x0, 0x0, 0xaf, 0xfa,
    0x1, 0xdf, 0xb0, 0xaf, 0xff, 0x50, 0xa, 0xff,
    0xf2, 0xc, 0xff, 0xe1, 0xa, 0xff, 0xf5, 0x1f,
    0xff, 0x50, 0x7f, 0xfe, 0x20, 0x0, 0xaf, 0xff,
    0x53, 0xe5, 0x0, 0xdf, 0xf3, 0x0, 0x0, 0xa,
    0xff, 0xf5, 0x0, 0x0, 0xff, 0xe0, 0x0, 0x0,
    0x0, 0xaf, 0xff, 0x50, 0x0, 0xef, 0xf0, 0x0,
    0x0, 0xbb, 0xa, 0xff, 0xf5, 0x0, 0xbf, 0xf8,
    0x0, 0x1b, 0xff, 0xa0, 0xaf, 0xff, 0x50, 0x4f,
    0xff, 0xdb, 0xef, 0xff, 0x30, 0xa, 0xff, 0xf5,
    0x7, 0xff, 0xff, 0xff, 0xf3, 0x0, 0x0, 0xaf,
    0xfe, 0x0, 0x4c, 0xff, 0xfa, 0x20, 0x0, 0x0,
    0xa, 0xf5, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0,
    0x0, 0x0, 0x0
};


/*---------------------
 *  GLYPH DESCRIPTION
 *--------------------*/

static const lv_font_fmt_txt_glyph_dsc_t glyph_dsc[] = {
    {.bitmap_index = 0, .adv_w = 0, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0} /* id = 0 reserved */,
    {.bitmap_index = 0, .adv_w = 288, .box_w = 18, .box_h = 19, .ofs_x = 0, .ofs_y = -3}
};

/*---------------------
 *  CHARACTER MAPPING
 *--------------------*/



/*Collect the unicode lists and glyph_id offsets*/
static const lv_font_fmt_txt_cmap_t cmaps[] =
{
    {
        .range_start = 61735, .range_length = 1, .glyph_id_start = 1,
        .unicode_list = NULL, .glyph_id_ofs_list = NULL, .list_length = 0, .type = LV_FONT_FMT_TXT_CMAP_FORMAT0_TINY
    }
};



/*--------------------
 *  ALL CUSTOM DATA
 *--------------------*/

#if LVGL_VERSION_MAJOR == 8
/*Store all the custom data of the font*/
static  lv_font_fmt_txt_glyph_cache_t cache;
#endif

#if LVGL_VERSION_MAJOR >= 8
static const lv_font_fmt_txt_dsc_t font_dsc = {
#else
static lv_font_fmt_txt_dsc_t font_dsc = {
#endif
    .glyph_bitmap = glyph_bitmap,
    .glyph_dsc = glyph_dsc,
    .cmaps = cmaps,
    .kern_dsc = NULL,
    .kern_scale = 0,
    .cmap_num = 1,
    .bpp = 4,
    .kern_classes = 0,
    .bitmap_format = 0,
#if LVGL_VERSION_MAJOR == 8
    .cache = &cache
#endif
};



/*-----------------
 *  PUBLIC FONT
 *----------------*/

/*Initialize a public general font descriptor*/
#if LVGL_VERSION_MAJOR >= 8
const lv_font_t lv_font_icons_18 = {
#else
lv_font_t lv_font_icons_18 = {
#endif
    .get_glyph_dsc = lv_font_get_glyph_dsc_fmt_txt,    /*Function pointer to get glyph's data*/
    .get_glyph_bitmap = lv_font_get_bitmap_fmt_txt,    /*Function pointer to get glyph's bitmap*/
    .line_height = 19,          /*The maximum line height required by the font*/
    .base_line = 3,             /*Baseline measured from the bottom of the line*/
#if !(LVGL_VERSION_MAJOR == 6 && LVGL_VERSION_MINOR == 0)
    .subpx = LV_FONT_SUBPX_NONE,
#endif
#if LV_VERSION_CHECK(7, 4, 0) || LVGL_VERSION_MAJOR >= 8
    .underline_position = -6,
    .underline_thickness = 1,
#endif
    .dsc = &font_dsc,          /*The custom font data. Will be accessed by `get_glyph_bitmap/dsc` */
#if LV_VERSION_CHECK(8, 2, 0) || LVGL_VERSION_MAJOR >= 9
    .fallback = NULL,
#endif
    .user_data = NULL,
};



#endif /*#if LV_FONT_ICONS_18*/

