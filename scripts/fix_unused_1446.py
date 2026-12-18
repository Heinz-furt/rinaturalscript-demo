#!/usr/bin/env python3
import pathlib

p = pathlib.Path.home() / "rinaturalscript-c/src/main.c"
lines = p.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)

changed = False
for idx in range(max(0, 1435), min(len(lines), 1475)):
    if "size_t j = 0;" in lines[idx]:
        lines.pop(idx)
        changed = True
        print(f"Removed unused line {idx+1}")
        break

if changed:
    p.write_text("".join(lines), encoding="utf-8")
else:
    print("Tidak ada 'size_t j = 0;' di sekitar baris 1446")
