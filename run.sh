#!/bin/bash
# Advanced ARP Controller - Setup and Run Script

# 1. Check if running as root
if [ "$EUID" -ne 0 ]; then
  echo "[!] Error: Advanced ARP Controller requires root privileges for packet manipulation."
  echo "    Please run this script with sudo:"
  echo "    sudo $0"
  exit 1
fi

echo "[*] Checking and installing Python dependencies..."
# 2. Install dependencies (handles PEP 668 safely for modern Linux environments)
python3 -m pip install flask flask-cors scapy colorama --break-system-packages 2>/dev/null || python3 -m pip install flask flask-cors scapy colorama

echo "[*] Launching Web UI in default browser..."
# 3. Open browser in the background safely, dropping privileges for the browser execution
USER_TO_RUN=${SUDO_USER:-$USER}
if [ -x "$(command -v xdg-open)" ]; then
  (sleep 2 && sudo -u $USER_TO_RUN xdg-open http://127.0.0.1:5000 >/dev/null 2>&1) &
elif [ -x "$(command -v open)" ]; then
  (sleep 2 && sudo -u $USER_TO_RUN open http://127.0.0.1:5000 >/dev/null 2>&1) &
else
  echo "[!] Could not automatically open browser. Please navigate to http://127.0.0.1:5000 manually."
fi

echo "[*] Starting Advanced ARP Controller (Web Interface)..."
# 4. Start the Flask application
python3 app.py
