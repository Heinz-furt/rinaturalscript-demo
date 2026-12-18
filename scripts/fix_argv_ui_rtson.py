#!/usr/bin/env python3
import pathlib, shutil, sys

root = pathlib.Path.home() / "rinaturalscript-c"
main_c = root / "src/main.c"
if not main_c.exists():
    print("ERROR: src/main.c tidak ditemukan", file=sys.stderr)
    sys.exit(1)

src = main_c.read_text(encoding="utf-8", errors="replace")
bak = main_c.with_suffix(".c.bak_argv_ui")
shutil.copy2(main_c, bak)

marker = "    const char *ui_rtson_path = NULL;"
if marker not in src:
    print("ERROR: blok ui_rtson_path tidak ditemukan di src/main.c", file=sys.stderr)
    sys.exit(1)

start = src.index(marker)
end_marker = "    if (ui_rtson_path) {\n        rts_load_rtson_optional(ui_rtson_path, &rts_ui_cfg);\n    }\n"
if end_marker not in src[start:]:
    print("ERROR: akhir blok ui_rtson_path tidak ditemukan", file=sys.stderr)
    sys.exit(1)

end = src.index(end_marker, start) + len(end_marker)

replacement = """    const char *ui_rtson_path = NULL;
    const char *ui_json_out = NULL;
    RtsUiConfig rts_ui_cfg;
    rts_ui_config_defaults(&rts_ui_cfg);
    {
        int out_argc = 1;
        for (int ai = 1; ai < argc; ai++) {
            if (strcmp(argv[ai], "--ui-rtson") == 0 && ai + 1 < argc) {
                ui_rtson_path = argv[++ai];
            } else if (strcmp(argv[ai], "--ui-json") == 0 && ai + 1 < argc) {
                ui_json_out = argv[++ai];
            } else {
                argv[out_argc++] = argv[ai];
            }
        }
        argv[out_argc] = NULL;
        argc = out_argc;
    }
    if (ui_rtson_path) {
        rts_load_rtson_optional(ui_rtson_path, &rts_ui_cfg);
    }
    if (ui_json_out) {
        rts_export_ui_json(ui_json_out, &rts_ui_cfg);
    }
"""

src = src[:start] + replacement + src[end:]
main_c.write_text(src, encoding="utf-8")
print(f"OK: argv compaction terpasang (backup: {bak})")
