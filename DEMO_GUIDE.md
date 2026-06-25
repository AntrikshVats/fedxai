# 🚀 FedXAI-IDS Live Demonstration Guide

This guide will walk you through exactly how to run and present your project to showcase both the **Machine Learning** aspects (Explainable AI) and the **Cybersecurity** aspects (Live Intrusion Detection).

---

## Step 1: Launch the System

You will need to open three separate terminal windows to run the components of the system.

**Terminal 1: FastAPI Backend**
1. Open a terminal in the main `FEDXAI-IDS(cns_final_project)` folder.
2. Run:
   ```bash
   cd backend
   python main.py
   ```

**Terminal 2: React Frontend**
1. Open a second terminal in the main folder.
2. Run:
   ```bash
   cd frontend
   npm run dev
   ```

**Terminal 3: Network Sniffer Agent (Requires Administrator)**
1. **CRITICAL:** You must open this third terminal **as Administrator** (search for PowerShell or Command Prompt in the Start menu, right-click, and select "Run as Administrator").
2. Navigate to your project folder using `cd`, then run:
   ```bash
   cd network_agent
   python sniffer.py
   ```

---

## Step 2: Demonstrate the Web Interface (Explainable AI)

Open your web browser and go to: **http://localhost:5173**

1. **Visualizations Page:** Start here. Show the EDA (Exploratory Data Analysis). Highlight the "Feature Importance" graph and the "PCA/t-SNE" clusters to prove the data separates well.
2. **Predict Page (Manual Input):** Go back to the Predict page. Click one of the **Sample Data** buttons (e.g., "Load Sample DoS Traffic").
3. Click **Run Intrusion Detection**.
4. **Explain the SHAP Output:** This is the core of the project. Explain that traditional XGBoost is a "Black Box", but your system uses SHAP. 
   - Point to the **Waterfall Plot**. Explain how the red bars push the model toward predicting an attack, while blue bars push it toward normal traffic.
   - Point to the **Human-Readable Analysis** to show how raw network stats (`Flow_Bytes_s`) translate into human terms ("Extremely high traffic rate").

---

## Step 3: Demonstrate Live Network Detection

Now for the impressive part: proving it works on *live* traffic.

1. Bring the **black/green Network Agent terminal** to the front of your screen.
2. It is currently sniffing all packets going in and out of your computer.

### A. Show Normal Traffic
1. Open a new tab in your browser and visit a random website (like wikipedia.org), or run a speed test.
2. Look at the Agent Terminal. It groups packets into "Flows", analyzes them, and sends them to your backend. You should periodically see:
   ```text
   Prediction: Normal Traffic (99.2%)
   ```

### B. Simulate an Attack (Denial of Service - DoS)
To trigger the Intrusion Detection System, we need to generate suspicious traffic. We will simulate a simplistic DoS flood against your own local server.

1. Open a **brand new PowerShell window**.
2. Run this exact command to aggressively spam your local machine with requests:
   ```powershell
   while ($true) { Invoke-WebRequest -Uri http://127.0.0.1:8000 -UseBasicParsing -ErrorAction SilentlyContinue }
   ```
3. Look at your **Network Agent terminal**. Within 5 seconds (the flow timeout period), the agent will detect the massive spike in `Flow_Packets_s` and `Flow_Bytes_s`.
4. It will alert in **Red text**:
   ```text
   Prediction: DoS (85.0%)
    -> Extremely high traffic rate — characteristic of volumetric attacks
    -> Abnormally high packet frequency — possible flooding behavior
   ```
5. Go back to your PowerShell window running the attack and press **`Ctrl + C`** to stop the flood.

### C. Simulate an Attack (Port Scan / Probe)
*(Note: This requires Nmap installed on your computer. If you don't have it, just skip to the DoS demo).*

1. Run an aggressive stealth scan against your local network:
   ```powershell
   nmap -sS -p 1-1000 -T4 127.0.0.1
   ```
2. The agent will detect the rapid connections with zero-length backward packets (typical of a SYN scan).
3. It will alert:
   ```text
   Prediction: Probe (91.4%)
    -> Zero-length backward packets — reconnaissance signature
   ```

---

## Troubleshooting

- **"Models not loaded" error in backend:** Make sure you downloaded all `.joblib` files from Kaggle and placed them inside the `backend/models/` folder.
- **Agent crashes immediately:** Ensure you clicked "Yes" on the Administrator prompt. Packet sniffing (`scapy`) cannot run without Admin rights.
