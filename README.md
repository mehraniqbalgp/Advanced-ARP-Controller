# Advanced ARP Controller

Advanced ARP Controller is a web-based and CLI-based network management tool that scans your local network, identifies connected devices, and lets you selectively control their network access using ARP/NDP poisoning, DNS blocking, DHCP NAKs, and TCP/UDP session resets. The web dashboard is password-protected and intended for authorized networks you own or manage.

## Features
- **Web UI & CLI:** Password-protected web dashboard (`app.py`) and a terminal interface (`net_controller.py`).
- **Dashboard Security:** Login rate limiting, PBKDF2 password hashing, session cookies, CSRF protection, an audit log, and in-dashboard password change (requires the current password).
- **Device Discovery:** Scans the local subnet, passively discovers new devices/changes, and resolves names from active reverse DNS, mDNS/LLMNR, NBNS/NetBIOS, SSDP/UPnP descriptions, DHCP hostname/client-FQDN options, and DNS answers. Friendly names are prioritized (UPnP/mDNS TXT, NBNS, DHCP, mDNS host, reverse DNS), saved custom names are preserved, and newly discovered names refresh automatically in the dashboard.
- **Intelligent Fingerprinting:** Detects vendors from MAC OUI and assigns visual icons (mobile, laptop, TV, gaming console); flags randomized MACs.
- **Network Control:** Instantly cut or restore IPv4, IPv6, or dual-stack access for a device or globally.
- **Advanced Blocking:** Event-driven ARP/NDP poisoning (with burst/jitter and network-cache refresh handling), IPv6 Router Advertisement/NA spoofing, DNS blocking, DHCP NAKs, and active TCP/UDP session resets.
- **Kernel Firewall & Profiles:** Optional fail-closed `nftables` enforcement per target with profiles: `all`, `internet`, `lan`, `dns`, `ports`, and `allowlist`. Forwarding is enabled automatically only when required and restored on stop.
- **Persistence & Operations:** Blocklist persistence, graceful panic/restore and shutdown, periodic/pulse operations, live events, and bandwidth monitoring.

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
python3 -m pip install flask scapy colorama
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

The server binds to `0.0.0.0` by default so it is reachable from other LAN devices at `http://<server-ip>:5000` as well as `http://127.0.0.1:5000`.

Optional environment variables:
- `ARPCTRL_PASSWORD`: initial dashboard password used when `auth.json` does not yet exist; otherwise the stored password is used. Change it in the dashboard, or delete `auth.json` to reset. Without either, one is generated on first start and printed in the terminal.
- `PORT`: override the default port `5000`.

Dashboard secrets and runtime data are stored in `auth.json`, `.secret_key`, `audit.log`, and `blocklist.json` (already gitignored). Keep `.secret_key` and `auth.json` private.

`nftables` (`nft`) is used for kernel-level fail-closed blocking. If the `nft` command fails or is unavailable, forwarding is not enabled for selective profiles, so the kernel cannot accidentally pass blocked traffic; ARP/NDP poisoning, DNS blocking, DHCP NAKs, and session resets still apply. Use **Panic / Restore** to stop all attacks, restore forwarding, and clear the firewall table.

#### CLI Interface
If you prefer a lightweight terminal interface instead of the web dashboard:
- **Linux / Mac:** `sudo python3 net_controller.py`
- **Windows:** Open Command Prompt as Administrator and run `python net_controller.py`

---

## ⚠️ Disclaimer
This tool is built for educational, diagnostic, and authorized network management purposes only. Using this tool on networks you do not own or do not have explicit permission to manage is strictly prohibited and illegal. The author takes no responsibility for any misuse.
