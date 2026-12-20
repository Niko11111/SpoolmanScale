#include "version_compare.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

namespace {
// How the beta suffix ranks, derived from the actual release history:
//
//   v0.5.7-beta      public release
//   v0.5.7-beta.1    internal build after it
//   v0.5.7-beta.2    internal build after that
//   v0.5.8-beta      next public release
//
// So a counter means "later than the public release of the same X.Y.Z", and a
// tag with no "beta" at all is a final release that outranks every beta.
//
// The previous implementation stopped parsing at the patch number, which made
// all four tags above compare equal. Nothing inside one X.Y.Z ever counted as
// an update, which is why the pre-release path looked like it worked and never
// actually offered anything.
constexpr uint64_t BETA_PUBLIC = 0;    // "-beta", no counter
constexpr uint64_t BETA_FINAL  = 999;  // no "beta" in the tag at all
constexpr int BETA_COUNTER_MAX = 998;

// Fork builds ("-slim.N", e.g. v0.9.3-slim.1) keep the upstream version and add
// a suffix. They rank above the final release they are based on and below the
// next upstream patch:
//
//   v0.9.3-beta.1  <  v0.9.3  <  v0.9.3-slim.1  <  v0.9.3-slim.2  <  v0.9.4
//
// "-slim" with no counter ranks like "-slim.0". The weights leave room for
// the counters: slim.N sits at 1000 + N, still far below one patch step.
constexpr uint64_t SLIM_BASE = 1000;
constexpr int SLIM_COUNTER_MAX = 998;

constexpr uint64_t WEIGHT_MAJOR = 1000000000000ULL;
constexpr uint64_t WEIGHT_MINOR = 1000000000ULL;
constexpr uint64_t WEIGHT_PATCH = 1000000ULL;
}  // namespace

uint64_t parseVersion(const char* v) {
  if (!v) return 0;

  // Skip a leading "v" or any other prefix and start at the first digit.
  const char* p = v;
  while (*p && !isdigit((unsigned char)*p)) p++;

  int major = 0, minor = 0, patch = 0;
  sscanf(p, "%d.%d.%d", &major, &minor, &patch);

  uint64_t beta = BETA_FINAL;
  const char* b = strstr(v, "beta");
  if (b) {
    beta = BETA_PUBLIC;
    b += 4;  // strlen("beta")
    if (*b == '.') {
      int n = 0;
      if (sscanf(b + 1, "%d", &n) == 1 && n > 0 && n <= BETA_COUNTER_MAX) {
        beta = (uint64_t)n;
      }
    }
  }

  // "-slim[.N]" wins over any beta wording: it is a final release plus a fork
  // revision.
  const char* sl = strstr(v, "slim");
  if (sl) {
    beta = SLIM_BASE;
    sl += 4;  // strlen("slim")
    if (*sl == '.') {
      int n = 0;
      if (sscanf(sl + 1, "%d", &n) == 1 && n > 0 && n <= SLIM_COUNTER_MAX) {
        beta = SLIM_BASE + (uint64_t)n;
      }
    }
  }

  if (major < 0) major = 0;
  if (minor < 0) minor = 0;
  if (patch < 0) patch = 0;

  return (uint64_t)major * WEIGHT_MAJOR
       + (uint64_t)minor * WEIGHT_MINOR
       + (uint64_t)patch * WEIGHT_PATCH
       + beta;
}
