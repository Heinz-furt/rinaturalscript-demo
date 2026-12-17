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
    for i in range(2):
        conn, _ = s.accept()
        data = conn.recv(1024)
        print(f"[PY-SERVER #{i+1}] Diterima:", data)
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOK_FROM_GOFHER")
        conn.close()
except Exception as e:
    print("[PY-SERVER] Info:", e)
finally:
    s.close()
' &
SRV_PID=$!
sleep 0.2

./rtsc tests/v07_01_net_socket_test.rts rts_bin
chmod +x rts_bin
./rts_bin

wait "$SRV_PID" 2>/dev/null || true
