@echo off
TITLE Advanced ARP Controller Setup
echo [*] Checking for Administrator privileges...

:: 1. Check for administrative privileges
net session >nul 2>&1
if %errorLevel% == 0 (
    echo [+] Running as Administrator.
) else (
    echo [!] ERROR: This script requires administrative privileges for network packet manipulation.
    echo     Please right-click the script/command prompt and select "Run as Administrator"
    pause
    exit
)

echo [*] Installing required Python dependencies...
:: 2. Install dependencies via pip
python -m pip install flask flask-cors scapy colorama

echo [*] Launching Web UI in browser...
:: 3. Open the browser pointing to the local Flask server
start http://127.0.0.1:5000

echo [*] Starting Advanced ARP Controller (Web Interface)...
:: 4. Start the application
python app.py
pause
