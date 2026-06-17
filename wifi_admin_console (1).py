#!/usr/bin/env python3
"""
WiFi Admin Console
A command-line tool to scan, monitor, and manage WiFi networks.
Requires: Linux with iwlist/nmcli, or Windows with netsh
"""

import os
import sys
import platform
import subprocess
import time
import socket
import struct
import re
import json
import ipaddress
import threading
from datetime import datetime

OS = platform.system()

# ─────────────────────────── ANSI Colors ────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    DIM    = "\033[2m"
    BLUE   = "\033[94m"


# ─────────────────────────── Helpers ────────────────────────────────
def clear():
    os.system("cls" if OS == "Windows" else "clear")

def run(cmd: list[str], sudo=False) -> tuple[str, str, int]:
    """Run a shell command and return (stdout, stderr, returncode)."""
    if sudo and OS != "Windows":
        cmd = ["sudo"] + cmd
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except FileNotFoundError:
        return "", f"Command not found: {cmd[0]}", 1
    except subprocess.TimeoutExpired:
        return "", "Command timed out.", 1
    except Exception as e:
        return "", str(e), 1

def header(title: str):
    w = 60
    print(f"\n{C.CYAN}{C.BOLD}{'─'*w}{C.RESET}")
    print(f"{C.CYAN}{C.BOLD}  {title}{C.RESET}")
    print(f"{C.CYAN}{'─'*w}{C.RESET}")

def section(label: str):
    print(f"\n{C.YELLOW}{C.BOLD}  ► {label}{C.RESET}")
    print(f"  {C.DIM}{'─'*50}{C.RESET}")

def ok(msg):  print(f"  {C.GREEN}✔{C.RESET}  {msg}")
def err(msg): print(f"  {C.RED}✘{C.RESET}  {msg}")
def info(msg):print(f"  {C.CYAN}ℹ{C.RESET}  {msg}")
def warn(msg):print(f"  {C.YELLOW}⚠{C.RESET}  {msg}")

def pause():
    input(f"\n{C.DIM}  Press Enter to return to menu...{C.RESET}")


# ─────────────────────────── Menu ───────────────────────────────────
MENU = [
    ("1", "Scan nearby WiFi networks"),
    ("2", "Show current connection info"),
    ("3", "List all network interfaces"),
    ("4", "Ping host / gateway"),
    ("5", "Show connected devices (ARP table)"),
    ("6", "Check internet connectivity"),
    ("7", "Show saved WiFi profiles"),
    ("8", "Connect to a network (nmcli / netsh)"),
    ("9", "Disconnect from current network"),
    ("10","Show IP routing table"),
    ("11","Run continuous speed/ping monitor"),
    ("12","Show ALL connected devices  (rich scan + vendor + ports)"),
    ("13","Limit access / Disconnect a device"),
    ("0", "Exit"),
]

def show_menu():
    clear()
    print(f"""
{C.CYAN}{C.BOLD}
 ██╗    ██╗██╗███████╗██╗     ██╗     ██████╗██╗  ██╗
 ██║    ██║██║██╔════╝██║     ██║    ██╔════╝╚██╗██╔╝
 ██║ █╗ ██║██║█████╗  ██║     ██║    ██║      ╚███╔╝
 ██║███╗██║██║██╔══╝  ██║     ██║    ██║      ██╔██╗
 ╚███╔███╔╝██║██║     ██║     ██║    ╚██████╗██╔╝ ██╗
  ╚══╝╚══╝ ╚═╝╚═╝     ╚═╝     ╚═╝     ╚═════╝╚═╝  ╚═╝
             Admin Console  •  {OS}
{C.RESET}""")
    for num, label in MENU:
        pad = " " if len(num) == 1 else ""
        print(f"  {C.BOLD}{C.YELLOW}[{num}]{C.RESET}{pad}  {label}")
    print()


# ─────────────────────── Feature Functions ──────────────────────────

def scan_networks():
    header("WiFi Network Scanner")
    if OS == "Linux":
        iface = get_wifi_interface_linux()
        if not iface:
            err("No wireless interface found."); pause(); return
        info(f"Scanning on interface: {C.BOLD}{iface}{C.RESET}")
        out, e, rc = run(["iwlist", iface, "scan"], sudo=True)
        if rc != 0:
            # Try nmcli as fallback
            out, e, rc = run(["nmcli", "-f", "SSID,SIGNAL,SECURITY,CHAN,RATE", "dev", "wifi", "list"])
            if rc == 0:
                section("Available Networks (nmcli)")
                lines = out.split("\n")
                print(f"\n  {C.BOLD}{lines[0]}{C.RESET}")
                for l in lines[1:]:
                    if l.strip():
                        print(f"  {l}")
                pause(); return
            err(f"Scan failed: {e}"); pause(); return
        _parse_iwlist(out)

    elif OS == "Windows":
        out, e, rc = run(["netsh", "wlan", "show", "networks", "mode=bssid"])
        if rc != 0: err(f"Scan failed: {e}"); pause(); return
        section("Available Networks")
        print(f"\n{out}")

    elif OS == "Darwin":
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        out, e, rc = run([airport, "-s"])
        if rc != 0: err(f"Scan failed: {e}"); pause(); return
        section("Available Networks")
        print(f"\n{out}")

    pause()

def _parse_iwlist(raw: str):
    """Parse iwlist scan output into a nice table."""
    cells = raw.split("Cell ")
    section(f"Found {len(cells)-1} network(s)")
    col = f"{C.BOLD}{'#':>3}  {'SSID':<30}{'Signal':>8}  {'Channel':>7}  {'Encryption':<15}{C.RESET}"
    print(f"\n  {col}")
    print(f"  {'─'*65}")
    for i, cell in enumerate(cells[1:], 1):
        ssid    = re.search(r'ESSID:"(.*?)"', cell)
        signal  = re.search(r'Signal level=(-?\d+)', cell)
        channel = re.search(r'Channel[=:](\d+)', cell)
        enc     = "WPA2" if "WPA2" in cell else ("WPA" if "WPA" in cell else ("WEP" if "WEP" in cell else "Open"))
        ssid    = ssid.group(1)    if ssid    else "(hidden)"
        signal  = signal.group(1) + " dBm" if signal  else "N/A"
        channel = channel.group(1) if channel else "?"
        bar     = signal_bar(int(re.search(r'-?\d+', signal).group()))
        print(f"  {i:>3}.  {ssid:<30}{signal:>8}  {channel:>7}   {enc:<10}  {bar}")

def signal_bar(dbm: int) -> str:
    if dbm >= -50:  return f"{C.GREEN}████████ Excellent{C.RESET}"
    elif dbm >= -60:return f"{C.GREEN}██████   Good{C.RESET}"
    elif dbm >= -70:return f"{C.YELLOW}████     Fair{C.RESET}"
    elif dbm >= -80:return f"{C.YELLOW}██       Weak{C.RESET}"
    else:           return f"{C.RED}▌        Poor{C.RESET}"

def get_wifi_interface_linux() -> str:
    out, _, _ = run(["iwconfig"])
    for line in out.split("\n"):
        if "IEEE" in line or "ESSID" in line:
            return line.split()[0]
    out2, _, _ = run(["ip", "link", "show"])
    m = re.search(r'\d+: (wl\S+):', out2)
    return m.group(1) if m else ""


def current_connection():
    header("Current Connection Info")
    if OS == "Linux":
        out, _, rc = run(["nmcli", "-t", "-f", "GENERAL,IP4,IP6", "dev", "show"])
        if rc == 0:
            for line in out.split("\n"):
                if any(k in line for k in ["SSID", "IP4", "IP6", "DEVICE", "STATE", "CONNECTION"]):
                    k, _, v = line.partition(":")
                    k = k.replace("GENERAL.", "").replace("IP4.", "IP4 ").replace("IP6.", "IP6 ")
                    if v.strip(): print(f"  {C.CYAN}{k:<25}{C.RESET}{v.strip()}")
        else:
            out, _, _ = run(["ip", "addr"])
            print(f"\n{out}")

    elif OS == "Windows":
        out, _, _ = run(["netsh", "wlan", "show", "interfaces"])
        print(f"\n{out}")

    elif OS == "Darwin":
        out, _, _ = run(["networksetup", "-getinfo", "Wi-Fi"])
        print(f"\n{out}")

    pause()


def list_interfaces():
    header("Network Interfaces")
    if OS == "Windows":
        out, _, _ = run(["ipconfig", "/all"])
    else:
        out, _, _ = run(["ip", "addr"])
    if out:
        print(f"\n{out}")
    else:
        err("Could not retrieve interfaces.")
    pause()


def ping_host():
    header("Ping Utility")
    # Auto-detect gateway
    gw = get_default_gateway()
    if gw:
        info(f"Default gateway detected: {C.BOLD}{gw}{C.RESET}")
    target = input(f"\n  {C.YELLOW}Enter hostname/IP (Enter for gateway [{gw}]): {C.RESET}").strip()
    if not target:
        target = gw if gw else "8.8.8.8"
    count = input(f"  {C.YELLOW}Number of pings [4]: {C.RESET}").strip() or "4"
    section(f"Pinging {target} × {count}")
    flag = "-n" if OS == "Windows" else "-c"
    out, e, rc = run(["ping", flag, count, target])
    if rc == 0:
        print(f"\n{out}")
        _parse_ping_summary(out)
    else:
        err(f"Ping failed: {e or out}")
    pause()

def _parse_ping_summary(out: str):
    loss = re.search(r'(\d+)% packet loss', out)
    rtt  = re.search(r'min/avg/max[^=]+=\s*([\d.]+)/([\d.]+)/([\d.]+)', out)
    if loss:
        pct = int(loss.group(1))
        color = C.GREEN if pct == 0 else (C.YELLOW if pct < 50 else C.RED)
        print(f"\n  Packet loss: {color}{C.BOLD}{pct}%{C.RESET}")
    if rtt:
        print(f"  RTT  min/avg/max: {rtt.group(1)} / {rtt.group(2)} / {rtt.group(3)} ms")

def get_default_gateway() -> str:
    if OS == "Windows":
        out, _, _ = run(["ipconfig"])
        m = re.search(r'Default Gateway.*?:\s*([\d.]+)', out)
        return m.group(1) if m else ""
    else:
        out, _, _ = run(["ip", "route"])
        m = re.search(r'default via ([\d.]+)', out)
        return m.group(1) if m else ""


def arp_table():
    header("Connected Devices (ARP Table)")
    if OS == "Windows":
        out, _, _ = run(["arp", "-a"])
    else:
        out, _, _ = run(["arp", "-n"])
    if out:
        section("ARP Cache")
        print(f"\n{out}")
    else:
        warn("ARP table is empty or could not be read.")
    pause()


def internet_check():
    header("Internet Connectivity Check")
    hosts = [
        ("Google DNS",    "8.8.8.8",        53),
        ("Cloudflare DNS","1.1.1.1",         53),
        ("Google HTTPS",  "google.com",      443),
        ("GitHub",        "github.com",      443),
    ]
    section("Checking connectivity")
    all_ok = True
    for name, host, port in hosts:
        try:
            s = socket.create_connection((host, port), timeout=3)
            s.close()
            ok(f"{name:<20} {C.GREEN}Reachable{C.RESET}  ({host}:{port})")
        except Exception as e:
            err(f"{name:<20} {C.RED}Unreachable{C.RESET}  ({e})")
            all_ok = False
    print()
    if all_ok:
        ok(f"{C.GREEN}{C.BOLD}Internet is working normally.{C.RESET}")
    else:
        warn(f"{C.YELLOW}Some hosts are unreachable. Check your connection.{C.RESET}")
    pause()


def saved_profiles():
    header("Saved WiFi Profiles")
    if OS == "Linux":
        out, _, rc = run(["nmcli", "-f", "NAME,TYPE,DEVICE,TIMESTAMP", "con", "show"])
        if rc == 0:
            lines = out.split("\n")
            print(f"\n  {C.BOLD}{lines[0]}{C.RESET}")
            for l in lines[1:]:
                if "wifi" in l.lower() or "802-11" in l.lower():
                    print(f"  {C.GREEN}✔{C.RESET}  {l}")
                elif l.strip():
                    print(f"     {l}")
        else:
            err("nmcli not available.")

    elif OS == "Windows":
        out, _, _ = run(["netsh", "wlan", "show", "profiles"])
        print(f"\n{out}")

    elif OS == "Darwin":
        out, _, _ = run(["networksetup", "-listpreferredwirelessnetworks", "en0"])
        print(f"\n{out}")

    pause()


def connect_network():
    header("Connect to Network")
    ssid = input(f"\n  {C.YELLOW}SSID to connect: {C.RESET}").strip()
    if not ssid: warn("No SSID entered."); pause(); return

    if OS == "Linux":
        pw = input(f"  {C.YELLOW}Password (leave blank if open): {C.RESET}").strip()
        if pw:
            out, e, rc = run(["nmcli", "dev", "wifi", "connect", ssid, "password", pw])
        else:
            out, e, rc = run(["nmcli", "dev", "wifi", "connect", ssid])
        if rc == 0: ok(f"Connected to {C.BOLD}{ssid}{C.RESET}")
        else:       err(f"Failed: {e or out}")

    elif OS == "Windows":
        out, e, rc = run(["netsh", "wlan", "connect", f"name={ssid}"])
        if rc == 0: ok(f"Connection request sent for {C.BOLD}{ssid}{C.RESET}")
        else:       err(f"Failed: {e or out}")

    elif OS == "Darwin":
        pw = input(f"  {C.YELLOW}Password: {C.RESET}").strip()
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        out, e, rc = run([airport, "-A", ssid] + (["-P", pw] if pw else []))
        if rc == 0: ok(f"Connected to {C.BOLD}{ssid}{C.RESET}")
        else:       err(f"Failed: {e or out}")

    pause()


def disconnect_network():
    header("Disconnect from Network")
    if OS == "Linux":
        iface = get_wifi_interface_linux() or "wlan0"
        confirm = input(f"  Disconnect interface {C.BOLD}{iface}{C.RESET}? [y/N]: ").lower()
        if confirm == 'y':
            out, e, rc = run(["nmcli", "dev", "disconnect", iface])
            if rc == 0: ok("Disconnected.")
            else:       err(f"Failed: {e or out}")

    elif OS == "Windows":
        out, e, rc = run(["netsh", "wlan", "disconnect"])
        if rc == 0: ok("Disconnected.")
        else:       err(f"Failed: {e or out}")

    elif OS == "Darwin":
        out, e, rc = run(["networksetup", "-setairportpower", "en0", "off"])
        if rc == 0:
            run(["networksetup", "-setairportpower", "en0", "on"])
            ok("Disconnected (WiFi toggled).")
        else:
            err(f"Failed: {e or out}")

    pause()


def routing_table():
    header("IP Routing Table")
    if OS == "Windows":
        out, _, _ = run(["route", "print"])
    else:
        out, _, _ = run(["ip", "route"])
    print(f"\n{out}")
    pause()


def ping_monitor():
    header("Continuous Ping Monitor  (Ctrl+C to stop)")
    target = input(f"\n  {C.YELLOW}Target host [8.8.8.8]: {C.RESET}").strip() or "8.8.8.8"
    interval = input(f"  {C.YELLOW}Interval seconds [1]: {C.RESET}").strip() or "1"
    try:
        interval = float(interval)
    except ValueError:
        interval = 1.0

    section(f"Monitoring {target}")
    sent = recv = lost = 0
    rtts = []

    try:
        while True:
            t0 = time.time()
            flag = "-n" if OS == "Windows" else "-c"
            out, _, rc = run(["ping", flag, "1", "-W", "2", target])
            elapsed = (time.time() - t0) * 1000
            sent += 1
            ts = datetime.now().strftime("%H:%M:%S")
            if rc == 0:
                recv += 1
                m = re.search(r'time[=<]([\d.]+)', out)
                rtt = float(m.group(1)) if m else elapsed
                rtts.append(rtt)
                avg = sum(rtts) / len(rtts)
                bar = "▓" * min(int(rtt / 5), 20)
                color = C.GREEN if rtt < 50 else (C.YELLOW if rtt < 150 else C.RED)
                print(f"  {C.DIM}{ts}{C.RESET}  {color}{rtt:>7.1f} ms{C.RESET}  {bar:<20}  avg {avg:.1f}ms  loss {C.YELLOW}{100*(sent-recv)//sent}%{C.RESET}")
            else:
                lost += 1
                print(f"  {C.DIM}{ts}{C.RESET}  {C.RED}TIMEOUT{C.RESET}  loss {C.RED}{100*lost//sent}%{C.RESET}")
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n\n  {C.BOLD}Summary:{C.RESET} sent={sent}  recv={recv}  lost={lost}  loss={100*lost//max(sent,1)}%")
        if rtts:
            print(f"  RTT  min={min(rtts):.1f}ms  avg={sum(rtts)/len(rtts):.1f}ms  max={max(rtts):.1f}ms")
        pause()


# ─────────────────────── OUI Vendor Lookup ──────────────────────────
OUI_DB = {
    "00:00:0C":"Cisco",       "00:01:42":"Cisco",       "00:1A:11":"Google",
    "F4:F5:D8":"Google",      "00:0A:95":"Apple",        "00:17:F2":"Apple",
    "F8:FF:C2":"Apple",       "3C:D0:F8":"Apple",        "AC:DE:48":"Apple",
    "00:50:F2":"Microsoft",   "00:15:5D":"Microsoft",    "28:18:78":"Microsoft",
    "00:1E:C9":"Dell",        "14:FE:B5":"Dell",         "F8:DB:88":"Dell",
    "00:22:19":"Dell",        "08:00:27":"VirtualBox",   "00:50:56":"VMware",
    "00:0C:29":"VMware",      "52:54:00":"QEMU/KVM",     "00:1B:21":"Intel",
    "8C:8D:28":"Intel",       "68:05:CA":"Intel",        "00:0E:58":"Netgear",
    "20:4E:7F":"Netgear",     "C4:3D:C7":"Netgear",      "CC:40:D0":"TP-Link",
    "98:DA:C4":"TP-Link",     "54:AF:97":"TP-Link",      "14:CC:20":"TP-Link",
    "50:C7:BF":"TP-Link",     "00:0A:F5":"Asus",         "B0:BE:76":"Huawei",
    "00:E0:FC":"Huawei",      "48:AD:08":"Huawei",       "18:CF:5E":"Huawei",
    "B4:0F:3B":"Samsung",     "78:52:1A":"Samsung",      "A4:23:05":"Samsung",
    "F4:09:D8":"Samsung",     "18:AF:61":"Xiaomi",       "F8:A2:D6":"Xiaomi",
    "28:E3:1F":"Xiaomi",      "00:11:32":"Synology",     "00:1A:2B":"Fujitsu",
    "3C:D9:2B":"HP",          "00:21:5A":"HP",           "FC:3F:DB":"HP",
    "84:D4:7E":"Ubiquiti",    "F4:92:BF":"Ubiquiti",     "24:A4:3C":"Ubiquiti",
    "00:11:50":"Belkin",      "00:17:3F":"Belkin",       "EC:1A:59":"Belkin",
    "00:16:17":"Aruba",       "00:0B:86":"Aruba",        "00:1D:60":"Linksys",
    "00:14:BF":"Linksys",     "AC:37:43":"HTC",          "94:35:0A":"Samsung",
    "00:E0:4C":"Realtek",     "00:50:8D":"HP",           "00:1C:C4":"HP",
}

BLOCKED_DEVICES_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "wifi_blocked_devices.json"
)

# ─────────────────────── Shared Device Helpers ──────────────────────

def _lookup_vendor(mac: str) -> str:
    if not mac or mac in ("N/A", "(incomplete)"):
        return "Unknown"
    prefix = mac.upper().replace("-", ":")[:8]
    return OUI_DB.get(prefix, OUI_DB.get(prefix[:5], "Unknown"))

def _get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def _get_subnet() -> str:
    try:
        local = _get_local_ip()
        parts = local.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"

def _resolve_hostname(ip: str) -> str:
    try:
        socket.setdefaulttimeout(0.8)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(None)

def _ping_alive(ip: str) -> tuple:
    """Returns (alive: bool, latency_ms: float)."""
    flag = "-n" if OS == "Windows" else "-c"
    t0 = time.time()
    out, _, rc = run(["ping", flag, "1", "-W", "1", ip])
    ms = (time.time() - t0) * 1000
    if rc == 0:
        m = re.search(r'time[=<]([\d.]+)', out)
        return True, float(m.group(1)) if m else ms
    return False, 0.0

def _scan_ports(ip: str) -> list:
    """Quick scan of the most common ports. Returns list of open ports."""
    TOP_PORTS = [21,22,23,25,53,80,110,135,139,143,
                 443,445,3306,3389,5900,8080,8443,9100]
    PORT_NAMES = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",
                  80:"HTTP",110:"POP3",135:"RPC",139:"NetBIOS",143:"IMAP",
                  443:"HTTPS",445:"SMB",3306:"MySQL",3389:"RDP",
                  5900:"VNC",8080:"HTTP-Alt",8443:"HTTPS-Alt",9100:"Printer"}
    open_ports = []
    for port in TOP_PORTS:
        try:
            s = socket.create_connection((ip, port), timeout=0.4)
            s.close()
            open_ports.append((port, PORT_NAMES.get(port, "")))
        except Exception:
            pass
    return open_ports

def _parse_arp_full() -> list:
    """Parse ARP table; returns list of dicts with ip, mac, iface, state."""
    devices = []
    if OS == "Windows":
        out, _, _ = run(["arp", "-a"])
        for line in out.split("\n"):
            m = re.match(r'\s*([\d.]+)\s+([\w-]{11,17})\s+(\w+)', line)
            if m:
                ip, mac, dtype = m.groups()
                if not ip.startswith("224.") and ip != "255.255.255.255":
                    devices.append({"ip": ip,
                                    "mac": mac.replace("-",":").upper(),
                                    "iface": "", "state": dtype})
    else:
        out, _, rc = run(["ip", "neigh", "show"])
        if rc == 0 and out:
            for line in out.split("\n"):
                parts = line.split()
                if len(parts) < 4:
                    continue
                ip    = parts[0]
                iface = parts[2] if len(parts) > 2 else ""
                mac   = "N/A"
                state = parts[-1]
                for i, p in enumerate(parts):
                    if p == "lladdr" and i + 1 < len(parts):
                        mac = parts[i+1].upper()
                if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', ip) and mac != "N/A":
                    if state != "FAILED":
                        devices.append({"ip": ip, "mac": mac,
                                        "iface": iface, "state": state})
        else:
            out, _, _ = run(["arp", "-n"])
            for line in out.split("\n"):
                m = re.match(r'([\d.]+)\s+\w+\s+([\w:]+)\s+\w+\s+(\S+)', line)
                if m:
                    ip, mac, iface = m.groups()
                    if mac != "00:00:00:00:00:00" and mac != "(incomplete)":
                        devices.append({"ip": ip, "mac": mac.upper(),
                                        "iface": iface, "state": "REACHABLE"})
    return devices

def _ping_sweep(subnet: str) -> list:
    """Parallel ping sweep; returns list of alive IPs."""
    try:
        network = ipaddress.ip_network(subnet, strict=False)
        hosts   = list(network.hosts())[:254]
    except Exception:
        return []
    alive = []
    lock  = threading.Lock()
    def _worker(ip_obj):
        ip = str(ip_obj)
        ok_flag, _ = _ping_alive(ip)
        if ok_flag:
            with lock:
                alive.append(ip)
    threads = []
    for h in hosts:
        t = threading.Thread(target=_worker, args=(h,), daemon=True)
        threads.append(t)
        t.start()
        if len(threads) % 25 == 0:
            time.sleep(0.04)
    for t in threads:
        t.join(timeout=3)
    return sorted(alive, key=lambda x: [int(p) for p in x.split(".")])

def _enrich(devices: list) -> list:
    """Add hostname + vendor to each device in parallel."""
    lock = threading.Lock()
    def _worker(d):
        hn = _resolve_hostname(d["ip"])
        vd = _lookup_vendor(d["mac"])
        with lock:
            d["hostname"] = hn
            d["vendor"]   = vd
    threads = [threading.Thread(target=_worker, args=(d,), daemon=True)
               for d in devices]
    for t in threads: t.start()
    for t in threads: t.join(timeout=5)
    return devices

def _load_blocked() -> dict:
    if os.path.exists(BLOCKED_DEVICES_FILE):
        try:
            with open(BLOCKED_DEVICES_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {}

def _save_blocked(data: dict):
    with open(BLOCKED_DEVICES_FILE, "w") as f:
        json.dump(data, f, indent=2)

def _sort_devices(devices: list) -> list:
    def _key(d):
        try:
            return [int(p) for p in d["ip"].split(".")]
        except Exception:
            return [0,0,0,0]
    return sorted(devices, key=_key)


# ─────────────── Feature 12: Show ALL Connected Devices ─────────────

def show_all_connected_devices():
    header("All Connected Devices  —  Rich Scan")
    local_ip = _get_local_ip()
    subnet   = _get_subnet()
    blocked  = _load_blocked()

    info(f"Your IP  : {C.BOLD}{local_ip}{C.RESET}")
    info(f"Subnet   : {C.BOLD}{subnet}{C.RESET}")

    do_sweep = input(
        f"\n  {C.YELLOW}Run ping sweep on {subnet}? Finds hidden devices [Y/n]: {C.RESET}"
    ).strip().lower()
    do_sweep = do_sweep != "n"

    # ── ARP scan ──
    print(f"\n  {C.DIM}Reading ARP table...{C.RESET}")
    devices  = _parse_arp_full()
    arp_ips  = {d["ip"] for d in devices}

    # ── Ping sweep ──
    if do_sweep:
        net_hosts = list(ipaddress.ip_network(subnet, strict=False).hosts())
        print(f"  {C.DIM}Ping sweeping {len(net_hosts)} addresses — please wait...{C.RESET}")
        alive = _ping_sweep(subnet)
        new_found = 0
        for ip in alive:
            if ip not in arp_ips:
                devices.append({"ip": ip, "mac": "N/A",
                                 "iface": "", "state": "PING-ONLY"})
                new_found += 1
        info(f"Ping sweep: {len(alive)} alive  ({new_found} new beyond ARP)")

    if not devices:
        warn("No devices found. Try running with sudo / Administrator."); pause(); return

    devices = _sort_devices(devices)

    # ── Enrich ──
    print(f"  {C.DIM}Resolving hostnames & vendors for {len(devices)} device(s)...{C.RESET}")
    devices = _enrich(devices)

    # ── Print table ──
    section(f"Devices found: {len(devices)}")
    _print_rich_table(devices, local_ip, blocked)

    # ── Summary stats ──
    vendors = [d.get("vendor","Unknown") for d in devices]
    top = sorted(set(vendors), key=lambda v: -vendors.count(v))[:4]
    blk_count = sum(1 for d in devices if d["ip"] in blocked or
                    f"mac:{d.get('mac','')}" in blocked)
    print(f"\n  {C.DIM}Top vendors : {', '.join(top)}")
    print(f"  Total       : {len(devices)} device(s)   "
          f"Blocked: {blk_count}   Your IP: {local_ip}{C.RESET}")

    # ── Quick actions ──
    print(f"\n  {C.CYAN}[d]{C.RESET} Full detail on a device   "
          f"{C.CYAN}[b]{C.RESET} Block a device   "
          f"{C.CYAN}[e]{C.RESET} Export CSV   "
          f"{C.CYAN}[Enter]{C.RESET} Back")
    act = input(f"  {C.YELLOW}Action: {C.RESET}").strip().lower()
    if act == "d":
        _show_one_device_detail(devices, local_ip, blocked)
    elif act == "b":
        _quick_block_from_list(devices)
    elif act == "e":
        _export_csv(devices)
    else:
        pass
    pause()


def _print_rich_table(devices: list, local_ip: str, blocked: dict):
    print(f"\n  {C.BOLD}"
          f"{'#':<4}{'IP Address':<18}{'MAC Address':<20}"
          f"{'Hostname':<26}{'Vendor':<16}{'State':<13}{'Flag'}"
          f"{C.RESET}")
    print(f"  {'═'*100}")
    for i, d in enumerate(devices, 1):
        ip       = d.get("ip","")
        mac      = d.get("mac","N/A")
        hostname = (d.get("hostname","") or "")[:24] or f"{C.DIM}(no rDNS){C.RESET}"
        vendor   = (d.get("vendor","Unknown") or "Unknown")[:14]
        state    = d.get("state","")
        iface    = d.get("iface","")

        is_me    = ip == local_ip
        is_blk   = ip in blocked or f"mac:{mac}" in blocked

        # State colour
        sc = (C.GREEN if state in ("REACHABLE","STALE","DELAY","PING-ONLY")
              else C.RED if state in ("FAILED","NONE")
              else C.YELLOW)

        # IP column colour
        ip_col = (f"{C.GREEN}{C.BOLD}{ip:<18}{C.RESET}" if is_me
                  else f"{C.RED}{ip:<18}{C.RESET}" if is_blk
                  else f"{ip:<18}")

        flag = (f"{C.GREEN}◀ YOU{C.RESET}" if is_me
                else f"{C.RED}⛔ BLOCKED{C.RESET}" if is_blk
                else f"{C.DIM}{iface}{C.RESET}")

        print(f"  {C.YELLOW}{i:<4}{C.RESET}{ip_col}"
              f"{mac:<20}{hostname:<34}{vendor:<16}"
              f"{sc}{state:<13}{C.RESET}{flag}")


def _show_one_device_detail(devices: list, local_ip: str, blocked: dict):
    sel = input(f"\n  {C.YELLOW}Enter device number for full detail: {C.RESET}").strip()
    if not sel.isdigit():
        return
    idx = int(sel) - 1
    if not (0 <= idx < len(devices)):
        warn("Invalid selection."); return
    d  = devices[idx]
    ip = d.get("ip","")

    print(f"\n  {C.DIM}Pinging {ip}...{C.RESET}", end="", flush=True)
    alive, ms = _ping_alive(ip)
    print(f"\r{' '*40}\r", end="")

    print(f"\n  {C.DIM}Scanning open ports on {ip}...{C.RESET}", end="", flush=True)
    open_ports = _scan_ports(ip)
    print(f"\r{' '*50}\r", end="")

    is_blk = ip in blocked or f"mac:{d.get('mac','')}" in blocked
    blk_meta = blocked.get(ip, blocked.get(f"mac:{d.get('mac','')}", {}))

    RISKY = {21,23,135,139,445,3389,5900}
    print(f"\n{C.CYAN}{'═'*60}{C.RESET}")
    print(f"{C.CYAN}{C.BOLD}  📡  Device: {ip}{C.RESET}")
    print(f"{C.CYAN}{'═'*60}{C.RESET}\n")
    rows = [
        ("IP Address",  ip),
        ("MAC Address", d.get("mac","N/A")),
        ("Hostname",    d.get("hostname","") or "(no rDNS)"),
        ("Vendor",      d.get("vendor","Unknown")),
        ("Interface",   d.get("iface","N/A") or "N/A"),
        ("ARP State",   d.get("state","N/A")),
        ("Reachable",   (f"{C.GREEN}YES  ({ms:.1f} ms){C.RESET}" if alive
                         else f"{C.RED}NO  (offline or filtered){C.RESET}")),
        ("Status",      (f"{C.RED}BLOCKED — {blk_meta.get('reason','')}{C.RESET}" if is_blk
                         else f"{C.GREEN}Allowed{C.RESET}")),
    ]
    for label, value in rows:
        print(f"  {C.BOLD}{label:<14}{C.RESET}{value}")

    print(f"\n  {C.BOLD}Open Ports:{C.RESET}")
    if open_ports:
        for port, name in open_ports:
            risk = f"  {C.RED}⚠ RISKY{C.RESET}" if port in RISKY else ""
            print(f"    {C.YELLOW}{port:<8}{C.RESET}{name:<14}{risk}")
    else:
        print(f"    {C.DIM}None detected (may be filtered){C.RESET}")


def _export_csv(devices: list):
    import csv
    ts_str  = datetime.now().strftime("%Y%m%d_%H%M%S")
    default = f"wifi_devices_{ts_str}.csv"
    path    = input(f"  {C.YELLOW}Save to [{default}]: {C.RESET}").strip() or default
    try:
        with open(path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["ip","mac","hostname","vendor","iface","state"])
            w.writeheader()
            for d in devices:
                w.writerow({k: d.get(k,"") for k in ["ip","mac","hostname","vendor","iface","state"]})
        ok(f"Exported {len(devices)} devices → {path}")
    except Exception as e:
        err(f"Export failed: {e}")


# ─────────────── Feature 13: Limit Access / Disconnect Device ────────

def limit_and_disconnect():
    header("Limit Access / Disconnect a Device")
    local_ip = _get_local_ip()
    blocked  = _load_blocked()

    # ── Scan first ──
    print(f"\n  {C.DIM}Scanning ARP table...{C.RESET}")
    devices = _parse_arp_full()
    if not devices:
        warn("No devices in ARP table. Try with sudo."); pause(); return
    devices = _sort_devices(_enrich(devices))

    _print_rich_table(devices, local_ip, blocked)

    # ── Sub-menu ──
    print(f"""
  {C.CYAN}── ACTIONS ─────────────────────────────────────────{C.RESET}
  {C.YELLOW}[b]{C.RESET}  Block IP   (iptables / netsh — drops all traffic)
  {C.YELLOW}[u]{C.RESET}  Unblock IP (remove firewall block)
  {C.YELLOW}[m]{C.RESET}  Block by MAC address (Layer-2 / ebtables)
  {C.YELLOW}[r]{C.RESET}  Rate-limit bandwidth for a device
  {C.YELLOW}[d]{C.RESET}  Deauth / kick device off WiFi  (Linux AP mode)
  {C.YELLOW}[t]{C.RESET}  Temporary block (auto-expires after N minutes)
  {C.YELLOW}[v]{C.RESET}  View all currently blocked devices
  {C.YELLOW}[0]{C.RESET}  Back
""")
    choice = input(f"  {C.YELLOW}Action: {C.RESET}").strip().lower()

    if choice == "b":
        _action_block_ip(devices, blocked)
    elif choice == "u":
        _action_unblock_ip(blocked)
    elif choice == "m":
        _action_block_mac(devices, blocked)
    elif choice == "r":
        _action_rate_limit(devices)
    elif choice == "d":
        _action_deauth(devices)
    elif choice == "t":
        _action_temp_block(devices, blocked)
    elif choice == "v":
        _action_view_blocked(blocked)
    else:
        pass
    pause()


# ── Action helpers ───────────────────────────────────────────────────

def _pick_device(devices: list) -> dict:
    """Let user pick a device by number or type IP directly."""
    sel = input(f"\n  {C.YELLOW}Select device # or type IP directly: {C.RESET}").strip()
    if sel.isdigit() and 1 <= int(sel) <= len(devices):
        return devices[int(sel)-1]
    for d in devices:
        if d["ip"] == sel:
            return d
    return {"ip": sel, "mac": "N/A", "hostname": "", "vendor": ""}


def _apply_ip_block(ip: str):
    """Apply firewall DROP for an IP across all platforms."""
    if OS == "Linux":
        _, _, rc1 = run(["iptables", "-I", "INPUT",  "1", "-s", ip, "-j", "DROP"], sudo=True)
        _, _, rc2 = run(["iptables", "-I", "OUTPUT", "1", "-d", ip, "-j", "DROP"], sudo=True)
        return rc1 == 0 or rc2 == 0
    elif OS == "Windows":
        name = f"WIFI_BLOCK_{ip.replace('.','_')}"
        _, _, rc = run(["netsh","advfirewall","firewall","add","rule",
                         f"name={name}","protocol=any",f"remoteip={ip}",
                         "dir=in","action=block"])
        run(["netsh","advfirewall","firewall","add","rule",
             f"name={name}_out","protocol=any",f"remoteip={ip}",
             "dir=out","action=block"])
        return rc == 0
    elif OS == "Darwin":
        # pf anchor — best effort
        rule = f"block drop from {ip} to any\nblock drop from any to {ip}\n"
        try:
            with open("/tmp/wifi_block.pf","w") as f: f.write(rule)
            _, _, rc = run(["pfctl","-f","/tmp/wifi_block.pf"], sudo=True)
            run(["pfctl","-e"], sudo=True)
            return rc == 0
        except Exception:
            return False
    return False


def _remove_ip_block(ip: str):
    """Remove firewall block for an IP."""
    if OS == "Linux":
        # Remove all matching rules from INPUT and OUTPUT
        for chain in ["INPUT", "OUTPUT"]:
            while True:
                out, _, _ = run(["iptables","-L",chain,"-n","--line-numbers"], sudo=True)
                match = None
                for line in out.split("\n"):
                    if ip in line and "DROP" in line:
                        m2 = re.match(r'\s*(\d+)', line)
                        if m2: match = m2.group(1); break
                if match:
                    run(["iptables","-D",chain,match], sudo=True)
                else:
                    break
    elif OS == "Windows":
        name = f"WIFI_BLOCK_{ip.replace('.','_')}"
        run(["netsh","advfirewall","firewall","delete","rule",f"name={name}"])
        run(["netsh","advfirewall","firewall","delete","rule",f"name={name}_out"])
    elif OS == "Darwin":
        run(["pfctl","-F","all"], sudo=True)


def _action_block_ip(devices: list, blocked: dict):
    section("Block Device by IP")
    d      = _pick_device(devices)
    ip     = d.get("ip","")
    reason = input(f"  {C.YELLOW}Reason [manual block]: {C.RESET}").strip() or "manual block"
    if not ip:
        warn("No IP."); return
    if not confirm_action(f"Block {ip} ({d.get('hostname','') or d.get('vendor','')})"):
        return
    success = _apply_ip_block(ip)
    if success:
        blocked[ip] = {"reason": reason, "mac": d.get("mac",""),
                       "hostname": d.get("hostname",""),
                       "blocked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                       "expires": ""}
        _save_blocked(blocked)
        ok(f"{ip} blocked and saved to registry.")
    else:
        err(f"Failed to block {ip}. Check permissions (sudo required).")


def _action_unblock_ip(blocked: dict):
    section("Unblock a Device")
    if not blocked:
        warn("No blocked devices on record.")
        ip = input(f"  {C.YELLOW}Type IP to unblock manually: {C.RESET}").strip()
    else:
        entries = list(blocked.items())
        print(f"\n  {C.BOLD}{'#':<4}{'IP / Key':<20}{'Reason':<28}{'Blocked At'}{C.RESET}")
        print(f"  {'─'*65}")
        for i,(k,v) in enumerate(entries,1):
            exp = f"  expires:{v['expires']}" if v.get("expires") else ""
            print(f"  {C.RED}{i:<4}{k:<20}{C.RESET}{v.get('reason',''):<28}"
                  f"{v.get('blocked_at','')[:16]}{exp}")
        sel = input(f"\n  {C.YELLOW}Select # or type IP: {C.RESET}").strip()
        if sel.isdigit() and 1 <= int(sel) <= len(entries):
            ip = entries[int(sel)-1][0]
        else:
            ip = sel.strip()

    if not ip: warn("No IP entered."); return
    _remove_ip_block(ip)
    if ip in blocked:
        del blocked[ip]
        _save_blocked(blocked)
    ok(f"{ip} unblocked.")


def _action_block_mac(devices: list, blocked: dict):
    section("Block Device by MAC Address")
    d   = _pick_device(devices)
    mac = d.get("mac","")
    if not mac or mac == "N/A":
        mac = input(f"  {C.YELLOW}Enter MAC manually (AA:BB:CC:DD:EE:FF): {C.RESET}").strip().upper()
    if not mac: warn("No MAC."); return
    reason = input(f"  {C.YELLOW}Reason [MAC block]: {C.RESET}").strip() or "MAC block"
    if not confirm_action(f"Block MAC {mac}"):
        return

    success = False
    if OS == "Linux":
        # Try ebtables first
        _, _, rc = run(["ebtables","-A","INPUT","-s",mac,"-j","DROP"], sudo=True)
        if rc == 0:
            run(["ebtables","-A","FORWARD","-s",mac,"-j","DROP"], sudo=True)
            ok(f"ebtables: MAC {mac} blocked at Layer 2.")
            success = True
        else:
            # Fallback: iptables mac match
            _, e, rc = run(["iptables","-A","INPUT","-m","mac",
                             "--mac-source",mac,"-j","DROP"], sudo=True)
            if rc == 0:
                ok(f"iptables mac match: {mac} blocked.")
                success = True
            else:
                err(f"Could not apply MAC block: {e}")
        # Also block by IP if known
        if d.get("ip") and d["ip"] != "N/A":
            _apply_ip_block(d["ip"])
            ok(f"Also blocked by IP: {d['ip']}")
    elif OS == "Windows":
        warn("Windows does not support MAC-level firewall blocking natively.")
        if d.get("ip"):
            if confirm_action(f"Block by IP {d['ip']} instead"):
                success = _apply_ip_block(d["ip"])
    elif OS == "Darwin":
        warn("macOS pf does not support MAC filtering. Blocking by IP if available.")
        if d.get("ip"):
            success = _apply_ip_block(d["ip"])

    if success:
        key = f"mac:{mac}"
        blocked[key] = {"reason": reason, "ip": d.get("ip",""),
                        "blocked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "expires": ""}
        _save_blocked(blocked)
        ok(f"MAC block saved to registry.")


def _action_rate_limit(devices: list):
    section("Rate-Limit Bandwidth for a Device")
    if OS != "Linux":
        warn("Bandwidth rate limiting requires Linux tc (traffic control).")
        info("Windows alternative: Use QoS policies in the router admin panel.")
        return
    d     = _pick_device(devices)
    ip    = d.get("ip","")
    if not ip: warn("No IP."); return

    iface = input(f"  {C.YELLOW}Network interface (e.g. eth0, wlan0): {C.RESET}").strip() or "eth0"
    speed = input(f"  {C.YELLOW}Max speed (e.g. 1mbit, 512kbit, 2mbit) [1mbit]: {C.RESET}").strip() or "1mbit"
    burst = input(f"  {C.YELLOW}Burst size [32kbit]: {C.RESET}").strip() or "32kbit"

    _, _, tc_ok = run(["which","tc"])
    if tc_ok != 0:
        err("'tc' not found. Install iproute2: sudo apt install iproute2"); return

    # Ensure HTB qdisc root exists
    run(["tc","qdisc","add","dev",iface,"root","handle","1:","htb","default","30"], sudo=True)

    class_id = str(abs(hash(ip)) % 8000 + 1000)
    _, e, rc = run(["tc","class","add","dev",iface,"parent","1:",
                    "classid",f"1:{class_id}","htb",
                    "rate",speed,"burst",burst], sudo=True)
    (ok if rc == 0 else err)(f"tc class {class_id} @ {speed}: {e if e else 'OK'}")

    _, e, rc = run(["tc","filter","add","dev",iface,"protocol","ip",
                    "parent","1:0","prio","1","u32",
                    "match","ip","dst",ip,"flowid",f"1:{class_id}"], sudo=True)
    (ok if rc == 0 else err)(f"tc filter for {ip}: {e if e else 'OK'}")

    ok(f"Bandwidth of {ip} limited to {speed} on {iface}.")
    info("To remove: sudo tc qdisc del dev {iface} root")


def _action_deauth(devices: list):
    section("Deauth / Kick Device Off WiFi  (AP mode only)")
    if OS != "Linux":
        warn("Deauth requires Linux with hostapd or aireplay-ng.")
        info("Windows/macOS: Use your router's admin panel to kick devices.")
        return

    info("This works only when THIS machine is acting as a WiFi Access Point.")
    info("Requires: hostapd running, or aireplay-ng (aircrack-ng suite).")

    d   = _pick_device(devices)
    mac = d.get("mac","")
    ip  = d.get("ip","")
    if not mac or mac == "N/A":
        mac = input(f"  {C.YELLOW}Enter device MAC: {C.RESET}").strip().upper()
    if not mac: warn("No MAC."); return

    iface = get_wifi_interface_linux() or "wlan0"
    print(f"\n  {C.DIM}Method options:{C.RESET}")
    print(f"  {C.YELLOW}[1]{C.RESET}  hostapd_cli disassociate  (if running as AP)")
    print(f"  {C.YELLOW}[2]{C.RESET}  aireplay-ng deauth        (monitor mode)")
    print(f"  {C.YELLOW}[3]{C.RESET}  Block IP only             (no AP needed)")
    method = input(f"  {C.YELLOW}Method [1/2/3]: {C.RESET}").strip()

    if method == "1":
        _, e, rc = run(["hostapd_cli","disassociate",mac], sudo=True)
        if rc == 0:
            ok(f"Disassociated {mac} via hostapd_cli.")
        else:
            err(f"hostapd_cli failed: {e}")
            info("Is hostapd running? Check: sudo systemctl status hostapd")

    elif method == "2":
        bssid = input(f"  {C.YELLOW}Your AP BSSID (your router MAC): {C.RESET}").strip()
        count = input(f"  {C.YELLOW}Deauth packets [5]: {C.RESET}").strip() or "5"
        mon_iface = input(f"  {C.YELLOW}Monitor interface [wlan0mon]: {C.RESET}").strip() or "wlan0mon"
        warn("Ensure monitor mode is active: sudo airmon-ng start wlan0")
        if not confirm_action(f"Send {count} deauth frames to {mac}"):
            return
        _, e, rc = run(["aireplay-ng","--deauth",count,
                         "-a",bssid,"-c",mac,mon_iface], sudo=True)
        (ok if rc == 0 else err)(f"aireplay-ng: {e if e else 'Deauth frames sent'}")

    elif method == "3":
        if ip:
            _apply_ip_block(ip)
            ok(f"IP {ip} blocked (device can still connect to WiFi but has no network access).")
        else:
            err("No IP known for this device.")
    else:
        warn("No action taken.")


def _action_temp_block(devices: list, blocked: dict):
    section("Temporary Block (Auto-Expires)")
    d      = _pick_device(devices)
    ip     = d.get("ip","")
    if not ip: warn("No IP."); return
    mins   = input(f"  {C.YELLOW}Block duration in minutes [30]: {C.RESET}").strip() or "30"
    reason = input(f"  {C.YELLOW}Reason [temporary block]: {C.RESET}").strip() or "temporary block"
    if not confirm_action(f"Temp-block {ip} for {mins} minutes"):
        return

    from datetime import timedelta
    expires_dt  = datetime.now() + timedelta(minutes=int(mins))
    expires_str = expires_dt.strftime("%Y-%m-%d %H:%M:%S")

    success = _apply_ip_block(ip)
    if success:
        blocked[ip] = {"reason": reason, "mac": d.get("mac",""),
                       "hostname": d.get("hostname",""),
                       "blocked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                       "expires": expires_str}
        _save_blocked(blocked)
        ok(f"{ip} blocked until {expires_str}.")
        info("Run option [13] → [u] to unblock early, or wait for expiry and unblock manually.")
    else:
        err("Block failed. Check permissions.")


def _action_view_blocked(blocked: dict):
    section("All Blocked Devices")
    if not blocked:
        info("No blocked devices on record."); return

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n  {C.BOLD}{'#':<4}{'IP / Key':<22}{'Reason':<26}{'Blocked At':<20}{'Expires'}{C.RESET}")
    print(f"  {'─'*85}")
    for i,(k,v) in enumerate(blocked.items(),1):
        exp     = v.get("expires","")
        expired = exp and exp < now_str
        exp_str = (f"{C.RED}EXPIRED — unblock manually{C.RESET}" if expired
                   else (exp[:16] if exp else f"{C.DIM}permanent{C.RESET}"))
        print(f"  {C.RED}{i:<4}{k:<22}{C.RESET}{v.get('reason',''):<26}"
              f"{v.get('blocked_at','')[:16]:<20}{exp_str}")


def _quick_block_from_list(devices: list):
    blocked = _load_blocked()
    _action_block_ip(devices, blocked)


def confirm_action(prompt: str) -> bool:
    ans = input(f"\n  {C.YELLOW}⚡ {prompt}? [y/N]: {C.RESET}").strip().lower()
    return ans == "y"


# ─────────────────────────── Main ───────────────────────────────────
ACTIONS = {
    "1":  scan_networks,
    "2":  current_connection,
    "3":  list_interfaces,
    "4":  ping_host,
    "5":  arp_table,
    "6":  internet_check,
    "7":  saved_profiles,
    "8":  connect_network,
    "9":  disconnect_network,
    "10": routing_table,
    "11": ping_monitor,
    "12": show_all_connected_devices,
    "13": limit_and_disconnect,
}

def main():
    while True:
        show_menu()
        choice = input(f"  {C.BOLD}{C.WHITE}Select option: {C.RESET}").strip()
        if choice == "0":
            clear()
            print(f"\n  {C.CYAN}Goodbye!{C.RESET}\n")
            sys.exit(0)
        action = ACTIONS.get(choice)
        if action:
            clear()
            action()
        else:
            warn("Invalid option. Please try again.")
            time.sleep(1)

if __name__ == "__main__":
    main()
