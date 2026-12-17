#!/usr/bin/env bash
set -e

PORT=65432

python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", '"$PORT"'))
s.listen(2)
s.settimeout(5.0)
try:
    c1, _ = s.accept()
    print("[PY-SERVER #1] Payload:", c1.recv(1024).decode("utf-8", errors="replace"))
    c1.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")
    c1.close()

    c2, _ = s.accept()
    _ = c2.recv(1024)
    html_js = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<div id=\"app\">RinaturalScript</div><script>console.log(1)</script>\n"
    c2.sendall(html_js.encode("utf-8"))
    c2.close()
finally:
    s.close()
' &
SRV_PID=$!
sleep 0.2

./rtsc tests/v07_02_web_payload_test.rts rts_bin
chmod +x rts_bin
./rts_bin

wait "$SRV_PID" 2>/dev/null || true
