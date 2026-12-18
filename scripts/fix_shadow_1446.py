#!/usr/bin/env python3
import pathlib, shutil

p = pathlib.Path.home() / "rinaturalscript-c/src/main.c"
shutil.copy2(p, p.with_suffix(".c.bak_1446"))
lines = p.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)

changed = False
for idx in range(max(0, 1435), min(len(lines), 1475)):
    if "size_t i = 0;" in lines[idx]:
        lines[idx] = lines[idx].replace("size_t i = 0;", "size_t j = 0;", 1)
        changed = True
        print(f"Patched line {idx+1}: {lines[idx].strip()}")

if changed:
    p.write_text("".join(lines), encoding="utf-8")
else:
    print("Tidak ada 'size_t i = 0;' di sekitar baris 1446")
