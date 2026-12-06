# Points the ESP-IDF component manager at idf_constraints.txt, so the
# components listed there resolve to their pinned version in every build.
#
# dependencies.lock alone does not hold them. The manager keeps the lock only
# while a hash over the manifests matches, and pioarduino rewrites one of them,
# the Arduino core's idf_component.yml, depending on the kind of the previous
# build on the machine. A fresh CI runner never matched. On a mismatch the
# solver re-resolves, and components that are also pulled in indirectly, like
# mdns, take the newest version allowed. custom_component_add cannot pin a
# component the core's manifest already lists: it skips it.
#
# A constraint file is read by the manager itself, in every resolve. The
# variable reaches it because the builder runs cmake with a copy of
# os.environ. A missing file would only be a warning there, so it stops here.
Import("env")

import os
import sys

CONSTRAINT_FILE = os.path.join(env.subst("$PROJECT_DIR"), "idf_constraints.txt")

if not os.path.isfile(CONSTRAINT_FILE):
    sys.stderr.write("idf_constraints.py: %s is missing, the IDF components would float\n"
                     % CONSTRAINT_FILE)
    env.Exit(1)

os.environ["IDF_COMPONENT_CONSTRAINT_FILES"] = CONSTRAINT_FILE
