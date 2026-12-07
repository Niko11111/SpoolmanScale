"""Compile the production density rules and check which densities are
plausible, when a database entry is the product named on a Bambu tag (the
vendor, the product name with or without a colour word after it, the net
weight where both name one, or the product name without the material the
entry is filed under), which material a support code or a variant code is
listed under, and which typical density a material is offered
(services/density_rules.cpp)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/density_rules.h"
#include <cassert>
#include <cmath>
#include <cstring>

int main() {
  assert(densityPlausible(1.16f));
  assert(densityPlausible(0.50f) && densityPlausible(4.00f));
  assert(!densityPlausible(0.49f) && !densityPlausible(4.01f));
  assert(!densityPlausible(0.0f) && !densityPlausible(-1.2f) && !densityPlausible(NAN));
  assert(!densityPlausible(11.6f));

  // The names as SpoolmanDB carries them (Spoolman 0.27.0, 30.10.2026) and
  // as BambuStudio's catalogue names the products.
  const DensityProduct abs_s = { "Bambu Lab", "Support for ABS", 500 };
  assert(densityEntryIsProduct("Bambu Lab", "Support for ABS", "ABS", 500, abs_s));
  assert(densityEntryIsProduct(" bambu lab ", "support FOR abs ", "ABS", 500, abs_s));
  assert(densityEntryIsProduct("Bambu Lab", "Support for ABS", nullptr, 0, abs_s));
  assert(!densityEntryIsProduct("Bambu Lab", "Support for ABS", "ABS", 1000, abs_s));
  assert(!densityEntryIsProduct("Sunlu", "Support for ABS", "ABS", 500, abs_s));
  assert(!densityEntryIsProduct("Bambu Lab", "Support for ABS-GF", "ABS", 500, abs_s));
  assert(!densityEntryIsProduct("Bambu Lab", "ABS", "ABS", 500, abs_s));

  const DensityProduct pa_s = { "Bambu Lab", "Support for PA/PET", 500 };
  assert(densityEntryIsProduct("Bambu Lab", "Support for PA/PET", "PA", 500, pa_s));

  // "Support for PLA" finds the white one (1.33), not the PLA/PETG ones (1.28).
  const DensityProduct pla_s = { "Bambu Lab", "Support for PLA", 500 };
  assert(densityEntryIsProduct("Bambu Lab", "Support for PLA White", "PLA", 500, pla_s));
  assert(!densityEntryIsProduct("Bambu Lab", "Support for PLA/PETG Black", "PLA", 500, pla_s));
  const DensityProduct plapetg = { "Bambu Lab", "Support for PLA/PETG", 500 };
  assert(densityEntryIsProduct("Bambu Lab", "Support for PLA/PETG Nature", "PLA", 500, plapetg));
  assert(!densityEntryIsProduct("Bambu Lab", "Support for PLA White", "PLA", 500, plapetg));

  const DensityProduct none = { "Bambu Lab", "", 500 };
  assert(!densityEntryIsProduct("Bambu Lab", "", "PLA", 500, none));
  assert(!densityEntryIsProduct(nullptr, nullptr, nullptr, 500, abs_s));

  // SpoolmanDB files most of Bambu's products under their material and names
  // them without it (Spoolman 0.27.1, 07.12.2026): "TPU for AMS" is TPU,
  // "For AMS Gray"; "PETG HF" is PETG, "HF Black"; "PLA Matte" is PLA,
  // "Matte Ivory". The entry's material has to be the word that is left off.
  const DensityProduct tpu_ams = { "Bambu Lab", "TPU for AMS", 1000 };
  assert(densityEntryIsProduct("Bambu Lab", "For AMS Gray", "TPU", 1000, tpu_ams));
  assert(densityEntryIsProduct("Bambu Lab", "for ams", " tpu ", 0, tpu_ams));
  assert(!densityEntryIsProduct("Bambu Lab", "For AMS Gray", "PLA", 1000, tpu_ams));
  assert(!densityEntryIsProduct("Bambu Lab", "For AMS Gray", nullptr, 1000, tpu_ams));
  assert(!densityEntryIsProduct("Bambu Lab", "For AMSX Gray", "TPU", 1000, tpu_ams));
  assert(!densityEntryIsProduct("Bambu Lab", "For AMS Gray", "TPU", 500, tpu_ams));
  assert(!densityEntryIsProduct("Sunlu", "For AMS Gray", "TPU", 1000, tpu_ams));
  // The firmware passes "" for an entry without a material: nothing is filed.
  assert(!densityEntryIsProduct("Bambu Lab", "For AMS Gray", "", 1000, tpu_ams));
  const DensityProduct tpu_ams_blanks = { "Bambu Lab", "TPU  for AMS", 1000 };
  assert(densityEntryIsProduct("Bambu Lab", "For AMS Gray", "TPU", 1000, tpu_ams_blanks));
  // Two makers' words for one finish: PETG's "Matte Black" is not PLA Matte,
  // TPU 95A's "HF Black" is not PETG HF.
  const DensityProduct pla_matte = { "Bambu Lab", "PLA Matte", 1000 };
  assert(densityEntryIsProduct("Bambu Lab", "Matte Ivory", "PLA", 1000, pla_matte));
  assert(!densityEntryIsProduct("Bambu Lab", "Matte Black", "PETG", 1000, pla_matte));
  const DensityProduct petg_hf = { "Bambu Lab", "PETG HF", 1000 };
  assert(densityEntryIsProduct("Bambu Lab", "HF Black", "PETG", 1000, petg_hf));
  assert(!densityEntryIsProduct("Bambu Lab", "HF Black", "TPU-95A", 1000, petg_hf));
  // A longer word is another product here as well: Silk+ is not Silk.
  const DensityProduct pla_silk = { "Bambu Lab", "PLA Silk", 1000 };
  assert(densityEntryIsProduct("Bambu Lab", "Silk Gold", "PLA", 1000, pla_silk));
  assert(!densityEntryIsProduct("Bambu Lab", "Silk+ Gold", "PLA", 1000, pla_silk));
  // A sibling line that begins with the same word counts as the product: in
  // SpoolmanDB "Silk Multi-Color" shares Silk's density (1.32).
  assert(densityEntryIsProduct("Bambu Lab", "Silk Multi-Color Gold", "PLA", 1000, pla_silk));
  // A product name of the material alone leaves nothing to compare.
  const DensityProduct pla = { "Bambu Lab", "PLA", 1000 };
  assert(!densityEntryIsProduct("Bambu Lab", "Black", "PLA", 1000, pla));

  // The light form lists by material: the one a tag's variant code is filed
  // under, when the product name begins with it ("TPU-AMS", "TPU for AMS").
  char filed[16];
  assert(densityFiledMaterial("TPU-AMS", "TPU for AMS", filed, sizeof(filed)));
  assert(strcmp(filed, "TPU") == 0);
  assert(densityFiledMaterial("tpu-ams", " TPU for AMS", filed, sizeof(filed)));
  assert(strcmp(filed, "TPU") == 0);
  assert(!densityFiledMaterial("PLA", "PLA Basic", filed, sizeof(filed)));
  assert(!densityFiledMaterial("ABS-S", "Support for ABS", filed, sizeof(filed)));
  assert(!densityFiledMaterial("TPU-AMS", "TPU", filed, sizeof(filed)));
  assert(!densityFiledMaterial("TPUX-AMS", "TPU for AMS", filed, sizeof(filed)));
  assert(!densityFiledMaterial("TPU-AMS", "TPU for AMS", filed, 3));
  assert(!densityFiledMaterial(nullptr, "TPU for AMS", filed, sizeof(filed)));
  assert(!densityFiledMaterial("TPU-AMS", nullptr, filed, sizeof(filed)));
  assert(densityFiledMaterial(" TPU-AMS ", "TPU for AMS", filed, sizeof(filed)));
  assert(strcmp(filed, "TPU") == 0);
  assert(!densityFiledMaterial("TPU-", "TPU for AMS", filed, sizeof(filed)));
  assert(!densityFiledMaterial("", "TPU for AMS", filed, sizeof(filed)));
  assert(!densityFiledMaterial("TPU-AMS", "TPU for AMS", filed, 0));

  // The light form lists by material: the base of each support code.
  assert(strcmp(densitySupportBase("ABS-S"), "ABS") == 0);
  assert(strcmp(densitySupportBase("pa-s"), "PA") == 0);
  assert(strcmp(densitySupportBase("PLA-S"), "PLA") == 0);
  assert(densitySupportBase("PLA") == nullptr);
  assert(densitySupportBase("PETG-S") == nullptr);
  assert(densitySupportBase("PLA-SX") == nullptr);
  assert(densitySupportBase("") == nullptr);
  assert(densitySupportBase(nullptr) == nullptr);
  // Typical values: exact names only, a support code is not its base.
  assert(fabsf(densityTypical("PLA") - 1.24f) < 0.001f);
  assert(fabsf(densityTypical(" petg ") - 1.27f) < 0.001f);
  assert(fabsf(densityTypical("tpu-95a") - 1.22f) < 0.001f);
  assert(densityTypical("PLA-S") == 0.0f);
  assert(densityTypical("PAHT-CF") == 0.0f);
  assert(densityTypical("") == 0.0f && densityTypical(nullptr) == 0.0f);
  return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp), str(root / "src" / "services" / "density_rules.cpp"), "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
print("density rules: ok")
