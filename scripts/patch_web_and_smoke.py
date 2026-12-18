#!/usr/bin/env python3
import pathlib

root = pathlib.Path.home() / "rinaturalscript-c"
html = root / "web/index.html"
if html.exists():
    txt = html.read_text(encoding="utf-8", errors="replace")
    txt = txt.replace("RinaturalScript Ga\n              me", "RinaturalScript Game")
    txt = txt.replace("RinaturalScript Ga me", "RinaturalScript Game")
    txt = txt.replace("r.ok ? r.json()", "r.ok ? r.json()")
    html.write_text(txt, encoding="utf-8")

smoke = root / "scripts/smoke_rtson_bridge.sh"
smoke.write_text("""#!/usr/bin/env bash
set -euo pipefail
cd ~/rinaturalscript-c

rm -f config/ui.rtson web/ui.json
./rtson_sync config/ui.rtson web/ui.json | grep -q "source=default"

cat << 'RTSON' > config/ui.rtson
title: "Tank RTS - RinaturalScript"
theme: "dark-tactical"
width: 1280
height: 720
target_fps: 60
RTSON

./rtson_sync config/ui.rtson web/ui.json | grep -q "source=rtson"
grep -q '"dark-tactical"' web/ui.json
echo "SMOKE_OK: fallback & override rtson valid"
""", encoding="utf-8")
smoke.chmod(0o755)
