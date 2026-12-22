#include "time_zones.h"

#include <string.h>

// Short names for the region bits, so a row stays on one line.
static constexpr uint8_t EU = TZR_EUROPE;
static constexpr uint8_t AF = TZR_AFRICA;
static constexpr uint8_t NA = TZR_NAMERICA;
static constexpr uint8_t SA = TZR_SAMERICA;
static constexpr uint8_t AS = TZR_ASIA;
static constexpr uint8_t PA = TZR_PACIFIC;

// West to east, so every region lists its rows the way a map reads.
//
// The strings are tzdata's own (the footer of its compiled zone, tzdata
// 2026f), with three kinds of exception the test names one by one:
// - A row with the same clock as another but a region of its own gets a name
//   of its own ("AST-3" for Arabia beside "<+03>-3" for Turkey): the stored
//   string must point at one row only.
// - Greenland changes at -1:00, and newlib reads a negative time as 65535
//   hours. "/0" moves its spring change one hour later, once a year at night.
// - Cuba, Palestine: tzdata lists changes its rule cannot express (Cuba keeps
//   summer time until November 2027, Palestine moves around Ramadan). The row
//   carries tzdata's rule for the years after.
//
// Strings that shipped before (0.9.3 and earlier) are all still here, so a
// stored zone keeps its name in the settings.
const TimeZoneEntry TZ_LIST[] = {
  { "Etc/UTC",              "UTC",                   "UTC0",                                           "UTC+0",              "UTC / GMT",                          0       },
  { "Pacific/Pago_Pago",    "Samoa (US)",            "SST11",                                          "UTC-11",             "Pago Pago, Niue, Midway",            PA      },
  { "Pacific/Honolulu",     "US Hawaii",             "HST10",                                          "UTC-10",             "Honolulu, Tahiti, Rarotonga",        NA | PA },
  { "America/Adak",         "Aleutian Islands",      "HST10HDT,M3.2.0,M11.1.0",                        "UTC-10 / -9",        "Adak",                               NA      },
  { "Pacific/Marquesas",    "Marquesas",             "<-0930>9:30",                                    "UTC-9:30",           "Marquesas Islands",                  PA      },
  { "Pacific/Gambier",      "Gambier",               "<-09>9",                                         "UTC-9",              "Gambier Islands",                    PA      },
  { "America/Anchorage",    "US Alaska",             "AKST9AKDT,M3.2.0,M11.1.0",                       "UTC-9 / -8",         "Anchorage, Juneau",                  NA      },
  { "Pacific/Pitcairn",     "Pitcairn",              "<-08>8",                                         "UTC-8",              "Pitcairn Islands",                   PA      },
  { "America/Los_Angeles",  "US Pacific",            "PST8PDT,M3.2.0,M11.1.0",                         "UTC-8 / -7",         "Los Angeles, Seattle, Tijuana",      NA      },
  { "America/Phoenix",      "Arizona, BC, Yukon",    "MST7",                                           "UTC-7",              "Phoenix, Vancouver, Whitehorse",     NA      },
  { "America/Denver",       "US Mountain",           "MST7MDT,M3.2.0,M11.1.0",                         "UTC-7 / -6",         "Denver, Salt Lake City, El Paso",    NA      },
  { "Pacific/Galapagos",    "Galapagos",             "<-06>6",                                         "UTC-6",              "Galapagos Islands",                  SA      },
  { "America/Mexico_City",  "Mexico, Alberta",       "CST6",                                           "UTC-6",              "Mexico City, Edmonton, Guatemala",   NA      },
  { "Pacific/Easter",       "Easter Island",         "<-06>6<-05>,M9.1.6/22,M4.1.6/22",                "UTC-6 / -5",         "Hanga Roa",                          SA      },
  { "America/Chicago",      "US Central",            "CST6CDT,M3.2.0,M11.1.0",                         "UTC-6 / -5",         "Chicago, Dallas, Houston",           NA      },
  { "America/Bogota",       "Colombia, Peru",        "<-05>5",                                         "UTC-5",              "Bogota, Lima, Quito",                SA      },
  { "America/Panama",       "Manitoba, Panama",      "EST5",                                           "UTC-5",              "Winnipeg, Cancun, Panama, Jamaica",  NA      },
  { "America/Havana",       "Cuba",                  "CST5CDT,M3.2.0/0,M11.1.0/1",                     "UTC-5 / -4",         "Havana",                             NA      },
  { "America/New_York",     "US Eastern",            "EST5EDT,M3.2.0,M11.1.0",                         "UTC-5 / -4",         "New York, Toronto, Miami",           NA      },
  { "America/Caracas",      "Venezuela, Bolivia",    "<-04>4",                                         "UTC-4",              "Caracas, La Paz, Manaus",            SA      },
  { "America/Puerto_Rico",  "Caribbean",             "AST4",                                           "UTC-4",              "San Juan, Santo Domingo, Barbados",  NA      },
  { "America/Santiago",     "Chile",                 "<-04>4<-03>,M9.1.6/24,M4.1.6/24",                "UTC-4 / -3",         "Santiago",                           SA      },
  { "America/Halifax",      "Canada Atlantic",       "AST4ADT,M3.2.0,M11.1.0",                         "UTC-4 / -3",         "Halifax, Bermuda",                   NA      },
  { "America/St_Johns",     "Newfoundland",          "NST3:30NDT,M3.2.0,M11.1.0",                      "UTC-3:30 / -2:30",   "St. John's",                         NA      },
  { "America/Sao_Paulo",    "Brazil (Sao Paulo)",    "<-03>3",                                         "UTC-3",              "Sao Paulo, Buenos Aires, Asuncion",  SA      },
  { "America/Miquelon",     "St. Pierre & Miquelon", "<-03>3<-02>,M3.2.0,M11.1.0",                     "UTC-3 / -2",         "Saint-Pierre",                       NA      },
  { "America/Noronha",      "Mid-Atlantic",          "<-02>2",                                         "UTC-2",              "Noronha, South Georgia",             SA      },
  { "America/Nuuk",         "Greenland",             "<-02>2<-01>,M3.5.0/0,M10.5.0/0",                 "UTC-2 / -1",         "Nuuk",                               NA      },
  { "Atlantic/Cape_Verde",  "Cape Verde",            "<-01>1",                                         "UTC-1",              "Praia",                              AF      },
  { "Atlantic/Azores",      "Azores",                "<-01>1<+00>,M3.5.0/0,M10.5.0/1",                 "UTC-1 / +0",         "Ponta Delgada",                      EU      },
  { "Africa/Abidjan",       "GMT, no summer time",   "GMT0",                                           "UTC+0",              "Reykjavik, Casablanca, Accra, Dakar", EU | AF },
  { "Europe/London",        "Europe (UK)",           "GMT0BST,M3.5.0/1,M10.5.0",                       "UTC+0 / +1",         "London, Dublin, Lisbon",             EU      },
  { "Africa/Lagos",         "West Africa",           "WAT-1",                                          "UTC+1",              "Lagos, Kinshasa, Algiers, Tunis",    AF      },
  { "Europe/Berlin",        "Europe (CET/CEST)",     "CET-1CEST,M3.5.0,M10.5.0/3",                     "UTC+1 / +2",         "Berlin, Paris, Rome, Madrid",        EU      },
  { "Africa/Johannesburg",  "South Africa",          "SAST-2",                                         "UTC+2",              "Johannesburg, Harare, Tripoli",      AF      },
  { "Europe/Kaliningrad",   "Kaliningrad",           "EET-2",                                          "UTC+2",              "Kaliningrad",                        EU      },
  { "Africa/Cairo",         "Egypt",                 "EET-2EEST,M4.5.5/0,M10.5.4/24",                  "UTC+2 / +3",         "Cairo",                              AF      },
  { "Asia/Beirut",          "Lebanon",               "EET-2EEST,M3.5.0/0,M10.5.0/0",                   "UTC+2 / +3",         "Beirut",                             AS      },
  { "Asia/Gaza",            "Palestine",             "EET-2EEST,M3.4.4/50,M10.4.4/50",                 "UTC+2 / +3",         "Gaza, Hebron",                       AS      },
  { "Asia/Jerusalem",       "Israel",                "IST-2IDT,M3.4.4/26,M10.5.0",                     "UTC+2 / +3",         "Jerusalem, Tel Aviv",                AS      },
  { "Europe/Athens",        "Europe (EET/EEST)",     "EET-2EEST,M3.5.0/3,M10.5.0/4",                   "UTC+2 / +3",         "Athens, Helsinki, Kyiv, Nicosia",    EU      },
  { "Europe/Istanbul",      "Turkey / Moscow",       "<+03>-3",                                        "UTC+3",              "Istanbul, Moscow, Minsk",            EU      },
  { "Africa/Nairobi",       "East Africa",           "EAT-3",                                          "UTC+3",              "Nairobi, Addis Ababa, Kampala",      AF      },
  { "Asia/Riyadh",          "Arabia",                "AST-3",                                          "UTC+3",              "Riyadh, Baghdad, Amman, Doha",       AS      },
  { "Asia/Tehran",          "Iran",                  "<+0330>-3:30",                                   "UTC+3:30",           "Tehran",                             AS      },
  { "Asia/Dubai",           "Gulf (Dubai)",          "<+04>-4",                                        "UTC+4",              "Dubai, Baku, Tbilisi, Samara",       EU | AS },
  { "Indian/Mauritius",     "Mauritius",             "MUT-4",                                          "UTC+4",              "Réunion, Mauritius, Seychelles",     AF      },
  { "Asia/Kabul",           "Afghanistan",           "<+0430>-4:30",                                   "UTC+4:30",           "Kabul",                              AS      },
  { "Asia/Karachi",         "Pakistan, Kazakhstan",  "PKT-5",                                          "UTC+5",              "Karachi, Tashkent, Almaty",          AS      },
  { "Asia/Kolkata",         "India",                 "IST-5:30",                                       "UTC+5:30",           "Mumbai, New Delhi, Colombo",         AS      },
  { "Asia/Kathmandu",       "Nepal",                 "<+0545>-5:45",                                   "UTC+5:45",           "Kathmandu",                          AS      },
  { "Asia/Dhaka",           "Bangladesh",            "<+06>-6",                                        "UTC+6",              "Dhaka, Bishkek, Omsk",               AS      },
  { "Asia/Yangon",          "Myanmar",               "<+0630>-6:30",                                   "UTC+6:30",           "Yangon",                             AS      },
  { "Asia/Bangkok",         "Thailand / Vietnam",    "<+07>-7",                                        "UTC+7",              "Bangkok, Hanoi, Jakarta",            AS      },
  { "Asia/Singapore",       "Singapore",             "<+08>-8",                                        "UTC+8",              "Beijing, Singapore, Hong Kong",      AS      },
  { "Australia/Perth",      "Australia West",        "AWST-8",                                         "UTC+8",              "Perth",                              PA      },
  { "Australia/Eucla",      "Australia Eucla",       "<+0845>-8:45",                                   "UTC+8:45",           "Eucla",                              PA      },
  { "Asia/Tokyo",           "Japan",                 "JST-9",                                          "UTC+9",              "Tokyo, Seoul, Yakutsk",              AS      },
  { "Australia/Darwin",     "Australia Darwin",      "ACST-9:30",                                      "UTC+9:30",           "Darwin",                             PA      },
  { "Australia/Adelaide",   "Australia Central",     "ACST-9:30ACDT,M10.1.0,M4.1.0/3",                 "UTC+9:30 / +10:30",  "Adelaide, Broken Hill",              PA      },
  { "Australia/Brisbane",   "Australia Queensland",  "AEST-10",                                        "UTC+10",             "Brisbane",                           PA      },
  { "Pacific/Port_Moresby", "West Pacific",          "<+10>-10",                                       "UTC+10",             "Guam, Port Moresby, Vladivostok",    AS | PA },
  { "Australia/Sydney",     "Australia Eastern",     "AEST-10AEDT,M10.1.0,M4.1.0/3",                   "UTC+10 / +11",       "Sydney, Melbourne, Hobart",          PA      },
  { "Australia/Lord_Howe",  "Lord Howe Island",      "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",           "UTC+10:30 / +11",    "Lord Howe Island",                   PA      },
  { "Pacific/Noumea",       "Solomon, New Caledonia", "<+11>-11",                                      "UTC+11",             "Noumea, Honiara, Magadan",           AS | PA },
  { "Pacific/Norfolk",      "Norfolk Island",        "<+11>-11<+12>,M10.1.0,M4.1.0/3",                 "UTC+11 / +12",       "Norfolk Island",                     PA      },
  { "Pacific/Fiji",         "Fiji",                  "<+12>-12",                                       "UTC+12",             "Suva, Majuro, Kamchatka",            AS | PA },
  { "Pacific/Auckland",     "New Zealand",           "NZST-12NZDT,M9.5.0,M4.1.0/3",                    "UTC+12 / +13",       "Auckland, Wellington",               PA      },
  { "Pacific/Chatham",      "Chatham Islands",       "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45",   "UTC+12:45 / +13:45", "Chatham Islands",                    PA      },
  { "Pacific/Tongatapu",    "Tonga, Samoa",          "<+13>-13",                                       "UTC+13",             "Nuku'alofa, Apia",                   PA      },
  { "Pacific/Kiritimati",   "Line Islands",          "<+14>-14",                                       "UTC+14",             "Kiritimati",                         PA      },
};
const size_t TZ_COUNT = sizeof(TZ_LIST) / sizeof(TZ_LIST[0]);

// The order the picker offers the regions in, west to east like the rows.
static const uint8_t REGION_ORDER[TZ_REGION_COUNT] = {
  TZR_NAMERICA, TZR_SAMERICA, TZR_EUROPE, TZR_AFRICA, TZR_ASIA, TZR_PACIFIC,
};

uint8_t timeZoneRegionBit(uint8_t region_index) {
  return region_index < TZ_REGION_COUNT ? REGION_ORDER[region_index] : 0;
}

int timeZoneFindId(const char *id) {
  if (!id || !id[0]) return -1;
  for (size_t i = 0; i < TZ_COUNT; i++)
    if (strcmp(TZ_LIST[i].id, id) == 0) return (int)i;
  return -1;
}

int timeZoneFindPosix(const char *tz) {
  if (!tz || !tz[0]) return -1;
  for (size_t i = 0; i < TZ_COUNT; i++)
    if (strcmp(TZ_LIST[i].tz, tz) == 0) return (int)i;
  return -1;
}

int timeZoneResolve(const char *stored_id, const char *stored_tz, int fallback) {
  const int by_id = timeZoneFindId(stored_id);
  const int by_tz = timeZoneFindPosix(stored_tz);
  if (by_tz >= 0 && by_tz != by_id) return by_tz;
  if (by_id >= 0) return by_id;
  if (stored_tz && stored_tz[0]) return -1;
  return fallback;
}
