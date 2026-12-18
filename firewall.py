"""Kernel-enforced traffic filtering for the ARP controller.

The firewall layer is a fail-closed safety net: even if ARP/NDP poisoning
momentarily loses a cache entry, the kernel still drops traffic that should be
blocked.  All rules live in a dedicated ``inet arpctrl`` nftables table so the
whole set can be replaced atomically and removed on shutdown.

Profiles:
  all       - drop every forwarded packet to/from the target
  internet  - allow LAN traffic, drop everything leaving/entering the LAN
  lan       - drop traffic to/from LAN peers, allow the gateway
  dns       - drop DNS (53/853) while forwarding everything else
  ports     - drop a user supplied TCP/UDP port set
  allowlist - drop everything except allowed ports and destination networks
"""

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile

PROFILES = ("all", "internet", "lan", "dns", "ports", "allowlist")
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def valid_mac(mac):
    return bool(mac and _MAC_RE.match(str(mac)))


def valid_ports(ports):
    out = []
    for p in ports or []:
        try:
            n = int(p)
        except (TypeError, ValueError):
            continue
        if 1 <= n <= 65535 and n not in out:
            out.append(n)
    return sorted(out)


def valid_nets(values):
    out = []
    for value in values or []:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            continue
        text = str(net)
        if text not in out:
            out.append(text)
    return out


class FirewallManager:
    def __init__(self, gateway_ip=None, gateway_ipv6=None, local_nets4=None,
                 local_nets6=None, logger=None, table_name="arpctrl"):
        self.table = table_name
        self.gateway_ip = gateway_ip
        self.gateway_ipv6 = gateway_ipv6
        self.local_nets4 = [str(n) for n in (local_nets4 or [])]
        self.local_nets6 = [str(n) for n in (local_nets6 or [])]
        self.logger = logger or (lambda msg: None)
        self.available = shutil.which("nft") is not None
        self._base_ready = False
        self._last_rules = ""
        self._lock_owner = None

    def set_networks(self, gateway_ip=None, gateway_ipv6=None,
                     local_nets4=None, local_nets6=None):
        if gateway_ip is not None:
            self.gateway_ip = gateway_ip
        if gateway_ipv6 is not None:
            self.gateway_ipv6 = gateway_ipv6
        if local_nets4 is not None:
            self.local_nets4 = [str(n) for n in local_nets4]
        if local_nets6 is not None:
            self.local_nets6 = [str(n) for n in local_nets6]

    def _run(self, args):
        try:
            return subprocess.run(
                args, capture_output=True, text=True, timeout=10
            )
        except Exception as exc:
            self.logger(f"firewall command failed: {exc}")
            return None

    def _ensure_base(self):
        if self._base_ready:
            return True
        if not self.available:
            return False
        check = self._run(["nft", "list", "table", "inet", self.table])
        if check is None or check.returncode != 0:
            add = self._run(["nft", "add", "table", "inet", self.table])
            if add is not None and add.returncode != 0:
                self.logger(f"cannot create nft table: {add.stderr.strip()}")
                return False
            chain = self._run([
                "nft", "add", "chain", "inet", self.table, "forward",
                "{ type filter hook forward priority -10; policy accept; }",
            ])
            if chain is not None and chain.returncode != 0:
                self.logger(f"cannot create nft chain: {chain.stderr.strip()}")
                return False
        self._base_ready = True
        return True

    @staticmethod
    def _set(values):
        return "{ " + ", ".join(values) + " }" if values else ""

    def _v4_rules(self, target):
        ip = target.get("ip")
        profile = target.get("profile", "all")
        mode = target.get("mode", "both")
        if mode not in ("ipv4", "both") or not ip:
            return []
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return []
        rules = []
        if profile == "all":
            rules += [f"ip saddr {ip} drop", f"ip daddr {ip} drop"]
        elif profile == "internet":
            dns = ["53", "853"]
            rules += [
                f"ip saddr {ip} udp dport {self._set(dns)} drop",
                f"ip saddr {ip} tcp dport {self._set(dns)} drop",
                f"ip daddr {ip} udp sport {self._set(dns)} drop",
                f"ip daddr {ip} tcp sport {self._set(dns)} drop",
            ]
            for net in self.local_nets4:
                rules += [f"ip saddr {ip} ip daddr {net} accept",
                          f"ip daddr {ip} ip saddr {net} accept"]
            rules += [f"ip saddr {ip} drop", f"ip daddr {ip} drop"]
        elif profile == "lan":
            if self.gateway_ip:
                for net in self.local_nets4:
                    rules += [
                        f"ip saddr {ip} ip daddr {net} ip daddr != {self.gateway_ip} drop",
                        f"ip daddr {ip} ip saddr {net} ip saddr != {self.gateway_ip} drop",
                    ]
        elif profile == "dns":
            dns = ["53", "853"]
            rules += [
                f"ip saddr {ip} udp dport {self._set(dns)} drop",
                f"ip saddr {ip} tcp dport {self._set(dns)} drop",
                f"ip daddr {ip} udp sport {self._set(dns)} drop",
                f"ip daddr {ip} tcp sport {self._set(dns)} drop",
            ]
        elif profile == "ports":
            ports = [str(p) for p in valid_ports(target.get("ports"))]
            if ports:
                pset = self._set(ports)
                rules += [
                    f"ip saddr {ip} tcp dport {pset} drop",
                    f"ip saddr {ip} udp dport {pset} drop",
                    f"ip daddr {ip} tcp sport {pset} drop",
                    f"ip daddr {ip} udp sport {pset} drop",
                ]
        elif profile == "allowlist":
            allow_ports = [str(p) for p in valid_ports(target.get("allow_ports"))]
            allow_nets = [n for n in valid_nets(target.get("allow_ips"))
                          if ipaddress.ip_network(n).version == 4]
            if allow_ports:
                pset = self._set(allow_ports)
                rules += [
                    f"ip saddr {ip} tcp dport {pset} accept",
                    f"ip saddr {ip} udp dport {pset} accept",
                    f"ip daddr {ip} tcp sport {pset} accept",
                    f"ip daddr {ip} udp sport {pset} accept",
                ]
            if allow_nets:
                nset = self._set(allow_nets)
                rules += [
                    f"ip saddr {ip} ip daddr {nset} accept",
                    f"ip daddr {ip} ip saddr {nset} accept",
                ]
            rules += [f"ip saddr {ip} drop", f"ip daddr {ip} drop"]
        return rules

    def _v6_rules(self, target):
        profile = target.get("profile", "all")
        mode = target.get("mode", "both")
        if mode not in ("ipv6", "both"):
            return []
        addrs = []
        for addr in target.get("ipv6_addrs", []) or []:
            try:
                parsed = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if parsed.version == 6 and str(parsed) not in addrs:
                addrs.append(str(parsed))
        rules = []
        for ip in addrs:
            if profile == "all":
                rules += [f"ip6 saddr {ip} drop", f"ip6 daddr {ip} drop"]
            elif profile == "internet":
                dns = ["53", "853"]
                rules += [
                    f"ip6 saddr {ip} udp dport {self._set(dns)} drop",
                    f"ip6 saddr {ip} tcp dport {self._set(dns)} drop",
                    f"ip6 daddr {ip} udp sport {self._set(dns)} drop",
                    f"ip6 daddr {ip} tcp sport {self._set(dns)} drop",
                ]
                for net in self.local_nets6:
                    rules += [f"ip6 saddr {ip} ip6 daddr {net} accept",
                              f"ip6 daddr {ip} ip6 saddr {net} accept"]
                rules += [f"ip6 saddr {ip} drop", f"ip6 daddr {ip} drop"]
            elif profile == "lan":
                if self.gateway_ipv6:
                    for net in self.local_nets6:
                        rules += [
                            f"ip6 saddr {ip} ip6 daddr {net} ip6 daddr != {self.gateway_ipv6} drop",
                            f"ip6 daddr {ip} ip6 saddr {net} ip6 saddr != {self.gateway_ipv6} drop",
                        ]
            elif profile == "dns":
                dns = ["53", "853"]
                rules += [
                    f"ip6 saddr {ip} udp dport {self._set(dns)} drop",
                    f"ip6 saddr {ip} tcp dport {self._set(dns)} drop",
                    f"ip6 daddr {ip} udp sport {self._set(dns)} drop",
                    f"ip6 daddr {ip} tcp sport {self._set(dns)} drop",
                ]
            elif profile == "ports":
                ports = [str(p) for p in valid_ports(target.get("ports"))]
                if ports:
                    pset = self._set(ports)
                    rules += [
                        f"ip6 saddr {ip} tcp dport {pset} drop",
                        f"ip6 saddr {ip} udp dport {pset} drop",
                        f"ip6 daddr {ip} tcp sport {pset} drop",
                        f"ip6 daddr {ip} udp sport {pset} drop",
                    ]
            elif profile == "allowlist":
                allow_ports = [str(p) for p in valid_ports(target.get("allow_ports"))]
                allow_nets = [n for n in valid_nets(target.get("allow_ips"))
                              if ipaddress.ip_network(n).version == 6]
                if allow_ports:
                    pset = self._set(allow_ports)
                    rules += [
                        f"ip6 saddr {ip} tcp dport {pset} accept",
                        f"ip6 saddr {ip} udp dport {pset} accept",
                        f"ip6 daddr {ip} tcp sport {pset} accept",
                        f"ip6 daddr {ip} udp sport {pset} accept",
                    ]
                if allow_nets:
                    nset = self._set(allow_nets)
                    rules += [
                        f"ip6 saddr {ip} ip6 daddr {nset} accept",
                        f"ip6 daddr {ip} ip6 saddr {nset} accept",
                    ]
                rules += [f"ip6 saddr {ip} drop", f"ip6 daddr {ip} drop"]
        return rules

    def build(self, targets):
        rules = []
        for target in targets:
            if not valid_mac(target.get("mac")):
                continue
            rules += self._v4_rules(target)
            rules += self._v6_rules(target)
        body = "\n    ".join(rules)
        return (
            f"flush table inet {self.table}\n"
            f"table inet {self.table} {{\n"
            "  chain forward {\n"
            "    type filter hook forward priority -10; policy accept;\n"
            f"    {body}\n"
            "  }\n"
            "}\n"
        )

    def sync(self, targets):
        if not self.available:
            return False
        if not self._ensure_base():
            return False
        rules = self.build(targets)
        if rules == self._last_rules:
            return True
        fd, path = tempfile.mkstemp(prefix="arpctrl-", suffix=".nft")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(rules)
            result = self._run(["nft", "-f", path])
            if result is None or result.returncode != 0:
                err = result.stderr.strip() if result is not None else "timeout"
                self.logger(f"firewall sync failed: {err}")
                return False
            self._last_rules = rules
            return True
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def clear(self):
        if not self.available:
            return True
        if self._base_ready:
            result = self._run(["nft", "delete", "table", "inet", self.table])
            if result is not None and result.returncode != 0:
                err = result.stderr.strip()
                if "No such file" not in err:
                    self.logger(f"firewall clear failed: {err}")
                    return False
        self._base_ready = False
        self._last_rules = ""
        return True
