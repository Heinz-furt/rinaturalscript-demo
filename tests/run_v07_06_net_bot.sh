#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

python3 - << 'PY'
import socket, threading, time

stop_flag = False
def srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 18080))
    s.listen(8)
    s.settimeout(0.2)
    while not stop_flag:
        try:
            conn, _ = s.accept()
            with conn:
                data = conn.recv(4096)
                body = b'{"ok":true,"bot":"rinaturalscript"}'
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                conn.sendall(resp)
        except socket.timeout:
            pass
    s.close()

t = threading.Thread(target=srv, daemon=True)
t.start()
time.sleep(0.15)
print("[PY-SERVER] Mendengarkan di 127.0.0.1:18080...")
time.sleep(1.5)
stop_flag = True
t.join(timeout=1.0)
PY

make && ./rtsc tests/v07_06_net_bot_loop.rts rts_bin && chmod +x rts_bin

python3 - << 'PY' &
import socket, time
SRV_PID_WAIT = True
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 18080))
s.listen(16)
s.settimeout(3.0)
try:
    for _ in range(8):
        try:
            conn, _ = s.accept()
            with conn:
                req = conn.recv(4096)
                if req:
                    print("[PY-SERVER] Terima:", req.splitlines()[0].decode(errors="replace"))
                payload = b'{"status":"online","engine":"rtsc-arm64"}'
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                    + payload
                )
                conn.sendall(resp)
        except socket.timeout:
            break
finally:
    s.close()
PY
PY_PID=$!
sleep 0.2
./rts_bin
wait $PY_PID 2>/dev/null || true
