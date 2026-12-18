# Advanced ARP Controller

Advanced ARP Controller is a powerful, web-based and CLI-based network management tool that allows you to scan your local network, identify connected devices (with intelligent vendor and device type recognition), and control their network access. It acts similarly to "Netcut", allowing you to selectively block or restore internet connectivity for specific devices using ARP spoofing, DNS blocking, and DHCP starvation.

## Features
- **Web UI & CLI:** Easy-to-use web interface (`app.py`) and a colorful command-line interface (`net_controller.py`).
- **Device Discovery:** Scans the local subnet for active devices and resolves their MAC addresses.
- **Intelligent Fingerprinting:** Detects vendors from MAC OUI and assigns visual icons (mobile, laptop, TV, gaming console).
- **Network Control:** Instantly cut or restore internet access to specific devices.
- **Selective Stack Blocking:** Choose IPv4 only, IPv6 only, or Both per device (or globally) from the dashboard.
- **Advanced Blocking:** ARP/NDP poisoning, IPv6 Router Advertisement interception, DNS blocking, DHCP NAKs, and active TCP/UDP session resets.
- **Bandwidth Monitoring:** Live tracking of network bandwidth usage per device.

---

## ⚡ Single-Line Quick Start (Download & Run)

To instantly download the repository, install all dependencies, and run the application (which will directly open the Web UI), run the appropriate command for your OS:

### 🐧 Linux (Ubuntu / Debian / Kali, etc.)
```bash
git clone https://github.com/YOUR_USERNAME/Advanced-ARP-Controller-master.git && cd Advanced-ARP-Controller-master && chmod +x run.sh && sudo ./run.sh
```

### 🍏 Mac OS
```bash
git clone https://github.com/YOUR_USERNAME/Advanced-ARP-Controller-master.git && cd Advanced-ARP-Controller-master && chmod +x run.sh && sudo ./run.sh
```

### 🪟 Windows
*Open Command Prompt **as Administrator** and run:*
```cmd
git clone https://github.com/YOUR_USERNAME/Advanced-ARP-Controller-master.git & cd Advanced-ARP-Controller-master & run.bat
```
*(Note: Replace `YOUR_USERNAME` with your actual GitHub username/repository path if hosted online, or just execute the `run.sh`/`run.bat` if the folder is already downloaded).*

---

## 🛠️ Detailed Manual Installation

### Prerequisites
- **Python 3.x** installed.
- **Git** installed.
- **Npcap** (for Windows only): Download and install [Npcap](https://npcap.com/). Make sure to check the option **"Install Npcap in WinPcap API-compatible Mode"** during installation. Linux and Mac use `libpcap` natively.

### 1. Clone the Repository
```bash
git clone https://github.com/YOUR_USERNAME/Advanced-ARP-Controller-master.git
cd Advanced-ARP-Controller-master
```

### 2. Install Dependencies
Install the required Python modules manually:
```bash
python3 -m pip install flask flask-cors scapy colorama
```
*(On modern Linux distributions, you may need to append `--break-system-packages` if pip warns about externally managed environments).*

### 3. Run the Application

#### Web Interface (Recommended)
This tool requires **Administrator / Root privileges** to perform low-level network packet manipulation.
- **Linux / Mac:** 
  ```bash
  sudo python3 app.py
  ```
- **Windows:** 
  Open Command Prompt as Administrator and run:
  ```cmd
  python app.py
  ```

Once running, open your web browser and navigate to: **http://127.0.0.1:5000**

#### CLI Interface
If you prefer a lightweight terminal interface instead of the web dashboard:
- **Linux / Mac:** `sudo python3 net_controller.py`
- **Windows:** Open Command Prompt as Administrator and run `python net_controller.py`

---

## ⚠️ Disclaimer
This tool is built for educational, diagnostic, and authorized network management purposes only. Using this tool on networks you do not own or do not have explicit permission to manage is strictly prohibited and illegal. The author takes no responsibility for any misuse.
