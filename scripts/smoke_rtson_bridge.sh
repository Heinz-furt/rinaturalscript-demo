#!/usr/bin/env bash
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
