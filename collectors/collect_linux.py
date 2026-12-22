#!/usr/bin/env python3
"""Raw collector for a Linux host (Kali, Debian, Ubuntu). The partner of collect_windows.ps1.

It only reads settings. Results go to raw/<host name>, for translators/linux.py to read.

Run:  sudo python3 collect_linux.py          (sudo shows which program is behind each port)
"""
import csv
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path

HOST = sys.argv[1] if len(sys.argv) > 1 else socket.gethostname().split(".")[0]
HERE = Path(__file__).resolve().parent
# Inside the inventory project, save to its raw folder. Anywhere else, save next to this script.
OUT = (HERE.parent if (HERE.parent / "build_database.py").exists() else HERE) / "raw" / HOST
OUT.mkdir(parents=True, exist_ok=True)
LOG = []


def run(*command):
    return subprocess.run(command, capture_output=True, text=True, check=True, env={**os.environ, "LC_ALL": "C"}).stdout


def read(path):
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return ""


def raw(name, columns, collect):
    """Run one step and save it. If it fails, the others still run."""
    status, rows = "ok", []
    try:
        rows = list(collect())
        if rows:
            with open(OUT / f"{name}.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(columns)
                w.writerows(rows)
        print(f"{name:<14}{len(rows):>6} rows")
    except Exception as e:
        status = f"failed: {e}"
        print(f"WARNING: {name} {status}")
    LOG.append([name, len(rows), status, datetime.now().isoformat(timespec="seconds")])


def system():
    info = dict(re.findall(r'^(\w+)="?(.*?)"?$', read("/etc/os-release"), re.M))
    started = datetime.fromtimestamp(int(re.search(r"^btime (\d+)", read("/proc/stat"), re.M).group(1)))
    yield info.get("PRETTY_NAME", "Linux"), os.uname().release, os.uname().machine, started.isoformat(timespec="seconds")


def computer():
    memory = int(re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo")).group(1)) * 1024
    yield HOST, read("/sys/class/dmi/id/sys_vendor"), read("/sys/class/dmi/id/product_name"), memory


def product():
    yield read("/sys/class/dmi/id/product_uuid"), read("/sys/class/dmi/id/product_serial")


def disks():
    d = shutil.disk_usage("/")
    yield "/", d.total, d.free


def adapters():
    for a in json.loads(run("ip", "-j", "link")):
        driver = Path(f"/sys/class/net/{a['ifname']}/device/driver")
        yield a["ifindex"], a["ifname"], driver.resolve().name if driver.exists() else "", a.get("operstate", ""), a.get("address", "")


def addresses():
    for a in json.loads(run("ip", "-j", "addr")):
        for i in a.get("addr_info", []):
            if i.get("local"):
                yield a["ifindex"], a["ifname"], i["local"], i["prefixlen"]


def routes():
    index = {a["ifname"]: a["ifindex"] for a in json.loads(run("ip", "-j", "link"))}
    for r in json.loads(run("ip", "-j", "-4", "route")):
        to = "0.0.0.0/0" if r["dst"] == "default" else r["dst"] if "/" in r["dst"] else r["dst"] + "/32"
        yield to, r.get("gateway", "0.0.0.0"), index.get(r.get("dev"), ""), r.get("dev", ""), r.get("metric", 0)


def dns():
    """Linux has one list for the whole machine, so it goes with the adapter that leads to the internet."""
    servers = re.findall(r"^nameserver\s+(\S+)", read("/etc/resolv.conf"), re.M)
    way_out = next((r for r in routes() if r[0] == "0.0.0.0/0"), None)
    if servers and way_out:
        yield way_out[2], way_out[3], 2, "|".join(servers)


def sockets(kind):
    states = {"LISTEN": "Listen", "ESTAB": "Established"}
    for line in run("ss", "-H", "-a", "-n", "-p", "-t" if kind == "tcp" else "-u").splitlines():
        part = line.split(None, 5)
        (here, port), (there, far) = (x.rsplit(":", 1) for x in part[3:5])
        here, there = (re.sub(r"%\w+", "", x).strip("[]").replace("*", "0.0.0.0") for x in (here, there))
        pid = re.search(r"pid=(\d+)", part[5] if len(part) > 5 else "")
        yield here, port, there, far, states.get(part[0], part[0]), pid.group(1) if pid else ""


def processes():
    for p in Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                path = os.readlink(p / "exe")
            except OSError:
                path = ""
            if name := read(p / "comm"):
                yield p.name, name, path, ""


def programs():
    """Every package. SystemComponent is 1 for ones that were only pulled in by another package."""
    chosen = set(run("apt-mark", "showmanual").split())
    for line in run("dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Architecture}\t${Version}\t${Maintainer}\n").splitlines():
        state, name, arch, version, maker = line.split("\t")
        if state.startswith("ii"):
            files = [f for f in (Path(f"/var/lib/dpkg/info/{name}.list"), Path(f"/var/lib/dpkg/info/{name}:{arch}.list")) if f.exists()]
            when = datetime.fromtimestamp(files[0].stat().st_mtime).isoformat(timespec="seconds") if files else ""
            yield name, version, maker, when, "", 0 if name in chosen or f"{name}:{arch}" in chosen else 1, "", "", "", "dpkg"


def services():
    starts = {"enabled": "Auto", "enabled-runtime": "Auto", "static": "Manual", "indirect": "Manual", "disabled": "Disabled", "masked": "Disabled"}
    units = run("systemctl", "show", "*.service", "--all", "--property=Id,Description,LoadState,ActiveState,UnitFileState,MainPID,User,ExecStart")
    for block in units.strip().split("\n\n"):
        u = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if u.get("LoadState") == "loaded":
            path = re.search(r"path=(\S+)", u.get("ExecStart", ""))
            state = u.get("UnitFileState", "")
            yield (u["Id"].removesuffix(".service"), u.get("Description", ""), starts.get(state, state), "Running" if u.get("ActiveState") == "active" else "Stopped",
                   u.get("User") or "root", path.group(1) if path else "", u.get("MainPID", "0"))


def users():
    for u in pwd.getpwall():
        person = u.pw_uid == 0 or 1000 <= u.pw_uid < 60000
        can_log_in = not re.search(r"(nologin|false)$", u.pw_shell)
        yield u.pw_name, u.pw_uid, can_log_in, "", "" if person or can_log_in else "system account"


def admins():
    import grp
    names = {u.pw_name for u in pwd.getpwall() if u.pw_uid == 0}
    for group in ("sudo", "wheel", "admin"):
        try:
            g = grp.getgrnam(group)
            names |= set(g.gr_mem) | {u.pw_name for u in pwd.getpwall() if u.pw_gid == g.gr_gid}
        except KeyError:
            pass
    for n in sorted(names):
        yield n, pwd.getpwnam(n).pw_uid


def settings():
    """Security and patching settings, as name and value. No passwords, hashes or keys."""
    def attempt(*command):
        try:
            return subprocess.run(command, capture_output=True, text=True, timeout=60, env={**os.environ, "LC_ALL": "C"}).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return ""
    if shutil.which("sshd"):
        for line in attempt("sshd", "-T").splitlines():
            name, _, value = line.partition(" ")
            if name in ("port", "permitrootlogin", "passwordauthentication", "pubkeyauthentication"):
                yield "ssh." + name, value
    if shutil.which("ufw"):
        yield "firewall.ufw", attempt("ufw", "status").splitlines()[0].replace("Status: ", "") if attempt("ufw", "status") else "unknown"
    if shutil.which("nft"):
        yield "firewall.nft_rules", sum(1 for x in attempt("nft", "list", "ruleset").splitlines() if re.search(r"\b(accept|drop|reject|jump|masquerade)\b", x))
    for name in ("PASS_MAX_DAYS", "PASS_MIN_LEN"):
        if m := re.search(rf"^{name}\s+(\d+)", read("/etc/login.defs"), re.M):
            yield "login." + name, m.group(1)
    if m := re.search(r"^\s*minlen\s*=\s*(\d+)", read("/etc/security/pwquality.conf"), re.M):
        yield "login.minlen", m.group(1)
    if os.geteuid() == 0:
        rules = "\n".join(read(p) for p in [Path("/etc/sudoers"), *Path("/etc/sudoers.d").glob("*")])
        yield "sudo.nopasswd", "|".join(sorted(set(re.findall(r"^\s*([^#\s]\S*)\s.*NOPASSWD", rules, re.M))))
    yield "disk.encrypted_root", "crypt" in attempt("lsblk", "-s", "-n", "-o", "TYPE", attempt("findmnt", "-n", "-o", "SOURCE", "/"))
    boot = next(Path("/sys/firmware/efi/efivars").glob("SecureBoot-*"), None) if Path("/sys/firmware/efi/efivars").is_dir() else None
    yield "boot.secure", bool(boot.read_bytes()[-1]) if boot else "not supported"
    yield "apparmor", read("/sys/module/apparmor/parameters/enabled")
    yield "patch.reboot_required", Path("/var/run/reboot-required").exists()
    yield "patch.automatic", (re.search(r'"(.*?)"', attempt("apt-config", "dump", "APT::Periodic::Unattended-Upgrade")) or [None, ""])[1]
    lists = Path("/var/lib/apt/lists")
    if lists.is_dir():
        yield "patch.lists_updated", datetime.fromtimestamp(max(p.stat().st_mtime for p in [lists, *lists.iterdir()])).isoformat(timespec="seconds")
    yield "patch.held", attempt("apt-mark", "showhold").replace("\n", "|")
    yield "patch.broken", bool(attempt("dpkg", "--audit"))


def waiting_updates():
    """What apt already knows about. Run "sudo apt update" first for a fresh list. Installs nothing."""
    for line in run("apt", "list", "--upgradable").splitlines():
        if m := re.match(r"([^/]+)/(\S+) (\S+) \S+ \[upgradable from: (.+)\]", line):
            yield m.group(1), m.group(4), m.group(3), m.group(2)


def apt_errors():
    started, found = "", []
    for line in read("/var/log/apt/term.log").splitlines():
        if m := re.match(r"Log started: (.+)", line):
            started = re.sub(r"\s+", "T", m.group(1).strip())
        elif re.search(r"^(E:|dpkg: error|Errors were encountered)|returned error exit status", line.strip()):
            found.append((started, line.strip()))
    return found[-30:]


if os.geteuid() != 0:
    print("Not running with sudo, so some programs behind open ports will be missing.")
SOCKET = ["LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "State", "OwningProcess"]
raw("os", ["Caption", "BuildNumber", "OSArchitecture", "LastBootUpTime"], system)
raw("computer", ["Name", "Manufacturer", "Model", "TotalPhysicalMemory"], computer)
raw("product", ["UUID", "IdentifyingNumber"], product)
raw("disks", ["DeviceID", "Size", "FreeSpace"], disks)
raw("adapters", ["ifIndex", "Name", "InterfaceDescription", "Status", "MacAddress"], adapters)
raw("addresses", ["InterfaceIndex", "InterfaceAlias", "IPAddress", "PrefixLength"], addresses)
raw("routes", ["DestinationPrefix", "NextHop", "InterfaceIndex", "InterfaceAlias", "RouteMetric"], routes)
raw("dns", ["InterfaceIndex", "InterfaceAlias", "AddressFamily", "ServerAddresses"], dns)
raw("tcp", SOCKET, lambda: sockets("tcp"))
raw("udp", SOCKET, lambda: sockets("udp"))
raw("processes", ["Id", "ProcessName", "Path", "ProductVersion"], processes)
raw("programs", ["DisplayName", "DisplayVersion", "Publisher", "InstallDate", "InstallLocation", "SystemComponent", "ParentDisplayName", "DisplayIcon", "ExeVersion", "PSPath"], programs)
raw("services", ["Name", "DisplayName", "StartMode", "State", "StartName", "PathName", "ProcessId"], services)
raw("users", ["Name", "SID", "Enabled", "LastLogon", "Description"], users)
raw("admins", ["Name", "SID"], admins)

raw("settings", ["Name", "Value"], settings)
raw("waiting_updates", ["Package", "Current", "Waiting", "From"], waiting_updates)
raw("apt_errors", ["Started", "Line"], apt_errors)

# Linux firewalls come in several styles, so the rules are kept as text for now
text = ""
for command in (["ufw", "status", "verbose"], ["nft", "list", "ruleset"], ["iptables-save"]):
    if shutil.which(command[0]):
        done = subprocess.run(command, capture_output=True, text=True)
        text += f"### {' '.join(command)}\n{done.stdout}{done.stderr}\n"
(OUT / "firewall.txt").write_text(text or "No firewall tool found.\n")

with open(OUT / "_log.csv", "w", newline="", encoding="utf-8") as f:
    csv.writer(f).writerows([["Name", "Rows", "Status", "Collected"], *LOG])
if "SUDO_UID" in os.environ:                     # give the files back to you, not root
    for p in [OUT.parent, OUT, *OUT.iterdir()]:
        os.chown(p, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
print(f"Saved to {OUT}")
