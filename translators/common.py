"""Cleanup rules and file reading shared by the translators."""
import csv
import ipaddress
import re
from datetime import datetime

DATE_FORMATS = ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%Y%m%d", "%Y%d%m", "%m/%d/%Y", "%d/%m/%Y"]
PROTOCOLS = {"1": "ICMPv4", "2": "IGMP", "6": "TCP", "17": "UDP", "41": "IPv6", "47": "GRE", "58": "ICMPv6"}
COMPANY_ENDINGS = r"[,.]?\s+(incorporated|inc|llc|ltd|limited|corporation|corporations|corp|co|gmbh|s\.?r\.?o|b\.?v|ag|oy|ab)\.?$"


def clean_date(text):
    """Any known date style to YYYY-MM-DD. Impossible dates become blank."""
    text = (text or "").strip().split(".")[0]
    for style in DATE_FORMATS:
        try:
            day = datetime.strptime(text, style)
        except ValueError:
            continue
        if 1990 <= day.year <= datetime.now().year + 1:
            return day.strftime("%Y-%m-%d")
    return ""


def clean_version(text):
    text = re.sub(r"\s*,\s*", ".", (text or "").strip())            # 7, 1, 4, 0 -> 7.1.4.0
    return re.sub(r"^v(?=\d)", "", text, flags=re.I)


def clean_name(text):
    """The version has its own column, so take it out of the name."""
    text = re.sub(r"\s+", " ", (text or "").strip())
    short = re.sub(r"\s*-?\s*\b(version\s+)?v?\d+(\.\d+)+\b", "", text, flags=re.I)
    return re.sub(r"\s+", " ", short).strip(" -") or text


def clean_company(text):
    text = (text or "").strip()
    if m := re.match(r'CN="?([^",]+)', text):                        # Store apps: CN=Name, O=...
        text = m.group(1)
    if re.fullmatch(r"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", text):
        return ""                                                    # an ID, not a name
    before = None
    while before != text:
        before, text = text, re.sub(COMPANY_ENDINGS, "", text, flags=re.I)
    return text


def gb(text):
    return round(float(text) / 1024 ** 3) if text else None


def unique(rows):
    return list({tuple(r.items()): r for r in rows}.values())


def network_of(ip, prefix):
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def is_local(address):
    """Only reachable from the device itself."""
    return address.startswith(("127.", "169.254.")) or address == "::1"


class CsvFiles:
    """The CSV files a computer collector saves. Files that failed to collect are remembered in .missing"""
    def __init__(self, folder):
        self.folder = folder
        self.log = {r["Name"]: r for r in self._read("_log")}
        self.missing = {n: r["Status"] for n, r in self.log.items() if r["Status"] != "ok"}

    def _read(self, name):
        with open(self.folder / f"{name}.csv", encoding="utf-8-sig", newline="") as f:
            return list(csv.DictReader(f))

    def __call__(self, name):
        entry = self.log.get(name)
        return self._read(name) if entry and entry["Status"] == "ok" and int(entry["Rows"]) else []

    def first(self, name):
        return (self(name) or [{}])[0]

    @property
    def collected_at(self):
        return self.log["os"]["Collected"].replace("T", " ")


def computer_network(raw):
    """Interfaces, addresses, routes and DNS. Windows and Linux collectors save these the same way."""
    names = {a["InterfaceIndex"]: a["InterfaceAlias"] for a in raw("addresses")}
    return {
        "interfaces": [{"interface": a["Name"], "hardware": a["InterfaceDescription"], "mac": a["MacAddress"].replace("-", ":").upper(),
                        "status": a.get("Status", "").capitalize()} for a in raw("adapters") if a["Name"] != "lo"],
        "ip_addresses": [{"interface": a["InterfaceAlias"], "ip": a["IPAddress"], "prefix": a["PrefixLength"], "network": network_of(a["IPAddress"], a["PrefixLength"])}
                         for a in raw("addresses") if ":" not in a["IPAddress"] and not is_local(a["IPAddress"])],
        "routes": unique({"destination": r["DestinationPrefix"], "next_hop": "direct" if r["NextHop"] == "0.0.0.0" else r["NextHop"],
                          "interface": r["InterfaceAlias"], "metric": r["RouteMetric"]}
                         for r in raw("routes") if ":" not in r["DestinationPrefix"] and not r["DestinationPrefix"].startswith(("127.", "224."))
                         and not (r["DestinationPrefix"].endswith("/32") and r["NextHop"] == "0.0.0.0")),
        "dns_servers": unique({"interface": d.get("InterfaceAlias") or names.get(d["InterfaceIndex"], ""), "server": ip}
                              for d in raw("dns") for ip in d["ServerAddresses"].split("|") if ip and ":" not in ip),
    }


def computer_ports(raw):
    """Ports other devices could reach. High UDP ports are skipped because they come and go."""
    programs = {p["Id"]: p["ProcessName"] for p in raw("processes")}
    found = {}
    for protocol, rows in (("TCP", raw("tcp")), ("UDP", raw("udp"))):
        for p in rows:
            listening = p["State"] == "Listen" if protocol == "TCP" else int(p["LocalPort"]) < 49152
            if listening and not is_local(p["LocalAddress"]):
                found.setdefault((protocol, int(p["LocalPort"])), {"port_number": int(p["LocalPort"]), "protocol": protocol, "program": programs.get(p["OwningProcess"], "")})
    return [found[k] for k in sorted(found)]


def computer_accounts(raw):
    admins = {a["SID"] for a in raw("admins")}
    return [{"account": u["Name"], "enabled": "Yes" if u["Enabled"] == "True" else "No",
             "administrator": "Unknown" if not admins else "Yes" if u["SID"] in admins else "No", "last_login": clean_date(u["LastLogon"])}
            for u in raw("users") if u.get("Description") != "system account"]


def is_virtual(model):
    return bool(re.search(r"virtual|vmware|kvm|qemu|parallels|innotek", model, re.I))


class Settings(list):
    """Rows for the security_settings table. Anything unknown is simply left out."""
    def put(self, area, setting, value):
        if value not in (None, ""):
            self.append({"area": area, "setting": setting, "value": str(value)})

    def on_off(self, area, setting, value):
        self.put(area, setting, {"true": "On", "1": "On", "yes": "On", "false": "Off", "0": "Off", "no": "Off"}.get(str(value).strip().lower(), value))
