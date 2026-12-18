#!/usr/bin/env python3
import pathlib, re, shutil, sys

root = pathlib.Path.home() / "rinaturalscript-c"
main_c = root / "src/main.c"
if not main_c.exists():
    print("ERROR: src/main.c tidak ditemukan", file=sys.stderr)
    sys.exit(1)

src = main_c.read_text(encoding="utf-8", errors="replace")
if "--ui-rtson" in src:
    print("INFO: --ui-rtson sudah ada di src/main.c, tidak diubah.")
    sys.exit(0)

bak = main_c.with_suffix(".c.bak_ui_rtson")
shutil.copy2(main_c, bak)

if '#include "rtson_support.h"' not in src:
    if '#include "rts_hardening.h"' in src:
        src = src.replace('#include "rts_hardening.h"\n', '#include "rts_hardening.h"\n#include "rtson_support.h"\n', 1)
    else:
        src = '#include "rtson_support.h"\n' + src

m = re.search(r'(int\s+main\s*\(\s*int\s+argc\s*,\s*char\s*\*\*\s*argv\s*\)\s*\{)', src)
if not m:
    print("ERROR: signature int main(int argc, char **argv) tidak ketemu", file=sys.stderr)
    sys.exit(1)

hook = """
    const char *ui_rtson_path = NULL;
    RtsUiConfig rts_ui_cfg;
    rts_ui_config_defaults(&rts_ui_cfg);
    for (int ai = 1; ai < argc; ai++) {
        if (strcmp(argv[ai], "--ui-rtson") == 0 && ai + 1 < argc) {
            ui_rtson_path = argv[++ai];
        }
    }
    if (ui_rtson_path) {
        rts_load_rtson_optional(ui_rtson_path, &rts_ui_cfg);
    }
"""

pos = m.end()
src = src[:pos] + hook + src[pos:]
main_c.write_text(src, encoding="utf-8")
print(f"OK: --ui-rtson terpasang di src/main.c (backup: {bak})")
