# 🛡️ TrustMesh Demo Server

A lightweight HTTP server that generates various network traffic patterns for testing and validating TrustMesh (a federated, explainable AI-powered cybersecurity and threat intelligence platform).

## 📋 Overview

The demo server simulates different types of network traffic and behaviors to help you:

- Test your IDS detection accuracy
- Generate realistic traffic patterns for monitoring
- Validate system performance under load
- Study different attack signatures

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- Flask
- pip (Python package manager)

### Installation

```bash
cd demo_server
pip install -r requirements.txt
```

### Running the Server

**Option 1: PowerShell (Windows)**

```powershell
.\start_demo_server.ps1
```

**Option 2: Batch (Windows)**

```cmd
start_demo_server.bat
```

**Option 3: Direct Python**

```bash
python app.py
```

The server will start on `http://127.0.0.1:5000`

## 🌐 Available Pages

### 1. **Home** - `http://127.0.0.1:5000`

Main dashboard with real-time server statistics and quick links to other pages.

### 2. **Dashboard** - `http://127.0.0.1:5000/pages/dashboard`

Comprehensive overview of:

- Real-time statistics (requests, uptime, bytes transferred)
- System status (Demo Server, IDS Backend, Network Sniffer, Frontend Monitor)
- Traffic types available
- Step-by-step testing guide

### 3. **Traffic Generator** - `http://127.0.0.1:5000/pages/traffic-gen`

Interactive traffic generation with 6 attack patterns:

#### ✅ Normal Traffic

Benign HTTP requests simulating regular users

- **Good for:** Baseline testing, false positive validation
- **Use case:** Test that the IDS doesn't flag normal traffic

#### ⚡ Rapid Requests

Burst of consecutive requests rapidly

- **Good for:** Bot detection, DoS pattern testing
- **Simulates:** Automated scraping, bot attacks

#### 📥 Download Traffic

Large file transfers

- **Good for:** Volume-based anomaly detection
- **Simulates:** Legitimate large downloads, data theft

#### 🔍 Port Scanning

Port enumeration behavior

- **Good for:** Reconnaissance attack detection
- **Simulates:** Network reconnaissance, vulnerability scanning

#### 💾 Data Exfiltration

Large data transfer patterns

- **Good for:** Data theft detection
- **Simulates:** Sensitive data being stolen

#### 🌊 DoS Pattern

High-rate traffic flood

- **Good for:** Denial of Service detection
- **Simulates:** DDoS attacks, volumetric attacks

### 4. **API Testing** - `http://127.0.0.1:5000/pages/api-test`

Test all demo server endpoints directly from the browser with formatted JSON responses.

## 🔌 REST API Endpoints

### Server Status

```
GET /api/demo/stats
Response: {
  "requests": 123,
  "uptime_seconds": 456.78,
  "total_bytes": 1024000,
  "timestamp": "2024-05-31T10:30:45.123456"
}
```

```
GET /api/demo/ids-check
Response: {
  "ids_available": true,
  "ids_response": {...}
}
```

### Traffic Generation

```
GET /api/demo/normal-traffic
```

```
POST /api/demo/rapid-requests
Body: {"count": 10}
```

```
GET /api/demo/file-download?size=500
Downloads 500KB of dummy data
```

```
GET /api/demo/port-scan?ports=80,443,8000
Response: List of port scan results
```

```
POST /api/demo/data-exfil
Body: {"size": 1000, "packets": 10}
```

```
POST /api/demo/dos-simulation
Body: {"rate": 500, "duration": 5}
```

```
POST /api/demo/heavy-compute
Body: {"duration": 2, "iterations": 1000000}
```

## 🧪 Testing Workflow

### Step 1: Start the Infrastructure

```bash
# Terminal 1: Backend IDS
cd backend
python main.py

# Terminal 2: Frontend
cd frontend
npm run dev

# Terminal 3: Network Sniffer (Admin required)
python network_agent/sniffer.py

# Terminal 4: Demo Server
cd demo_server
.\start_demo_server.ps1
```

### Step 2: Open Monitoring Dashboard

- Open http://127.0.0.1:3000/monitor
- Select your network interface
- Click "Start Monitoring"

### Step 3: Generate Traffic

- Open http://127.0.0.1:5000/pages/traffic-gen
- Click buttons to generate different attack patterns
- Watch predictions appear in the Monitor dashboard

### Step 4: Analyze Results

- View detected threats in real-time
- Check confidence scores
- Review traffic patterns in the Active Flows section

## 📊 Performance Testing with JMeter

### Generate Sustained Load

```bash
jmeter -n -t trustmesh_test_plan.jmx -l results.jtl -j jmeter.log
```

### Generate HTML Report

```bash
jmeter -g results.jtl -o report/
```

## 🔍 Understanding Traffic Patterns

### Normal Traffic Pattern

```
Regular interval requests
Low packet rate
Standard payload sizes
Benign user behavior
```

### DDoS Pattern

```
High request rate (500+ req/s)
Rapid sequential connections
Minimal payload
Flooding characteristic
```

### Port Scanning Pattern

```
Multiple different ports
Rapid probing
Reconnaissance behavior
Pattern of failed connections
```

### Data Exfiltration Pattern

```
Large payload sizes
Outbound data transfer
Suspicious volume
Unusual traffic direction
```

## 🛠️ Architecture

```
Demo Server (Flask)
│
├── /api/demo/* (Traffic generation endpoints)
├── /static/ (CSS, JS assets)
└── /templates/ (HTML pages)
    ├── index.html (Home)
    ├── dashboard.html (Dashboard)
    ├── traffic-gen.html (Traffic Generator)
    └── api-test.html (API Testing)
```

## 📈 Monitoring Integration

The demo server integrates with TrustMesh through:

1. **Network Sniffer** - Captures traffic from demo server
2. **IDS Backend** - Processes features and predicts attack type
3. **Monitor Dashboard** - Displays real-time predictions
4. **HTTP Polling** - Regular status updates between components

## 🐛 Troubleshooting

### Port Already in Use

If port 5000 is already in use:

```python
# Edit app.py, change the last line:
app.run(host='127.0.0.1', port=5001, debug=False)  # Use 5001 instead
```

### Python Not Found

Ensure Python is in your PATH:

```bash
python --version  # Should show version number
```

### Dependencies Missing

```bash
pip install -r requirements.txt --upgrade
```

### IDS Backend Not Responding

Ensure backend is running:

```bash
curl http://127.0.0.1:8000/api/health
```

## 📝 Example Usage

### Generate Normal Traffic

```bash
curl http://127.0.0.1:5000/api/demo/normal-traffic
```

### Generate 20 Rapid Requests

```bash
curl -X POST http://127.0.0.1:5000/api/demo/rapid-requests \
  -H "Content-Type: application/json" \
  -d '{"count": 20}'
```

### Download 1MB File

```bash
curl http://127.0.0.1:5000/api/demo/file-download?size=1024 > download.bin
```

### Simulate Port Scanning

```bash
curl "http://127.0.0.1:5000/api/demo/port-scan?ports=80,443,3306,5432,27017"
```

## 📚 Documentation

- [TrustMesh Main README](../README.md)
- [Backend API Documentation](../backend/README.md)
- [Network Sniffer Guide](../network_agent/README.md)

## 🤝 Contributing

Found a bug or want to add more traffic patterns?

1. Test your changes thoroughly
2. Document the new traffic type
3. Submit a pull request

## 📄 License

Same as the TrustMesh project

---

**Happy Testing!** 🚀

For questions or issues, refer to the main TrustMesh documentation.
