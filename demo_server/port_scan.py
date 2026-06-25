import socket
import threading
import time

target_ip = "127.0.0.1"
print(f"Starting rapid Port Scan against {target_ip}...")

def scan_port(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1) # extremely short timeout
        s.connect((target_ip, port))
        s.close()
    except:
        pass

# Scan random ports continuously for 15 seconds
start_time = time.time()
port = 1

while time.time() - start_time < 15.0:
    threads = []
    # Launch a burst of 500 scans
    for _ in range(500):
        t = threading.Thread(target=scan_port, args=(port,))
        threads.append(t)
        t.start()
        port = (port + 1) % 65535
        if port == 0: port = 1
        
    time.sleep(0.2) # Small pause before next burst
    
print("Port scan finished after 15 seconds.")
