"""Cisco routers and switches (IOS and IOS XE): reads show.txt, a saved session of "show" commands.
See collectors/cisco_ios.txt for the commands to run."""
import re
from datetime import datetime
from .common import network_of


def recognizes(folder):
    return (folder / "show.txt").exists()


def translate(folder):
    path = folder / "show.txt"
    data = path.read_bytes()
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", errors="replace").replace("\r", "")
    text = re.sub(r" ?--More-- ?[\x08 ]*", "", text)
    parts = re.split(r"^\S+[>#]\s*(sh[a-z]*\s.+?)\s*$", text, flags=re.M | re.I)
    said = {" ".join(c.lower().split()): body for c, body in zip(parts[1::2], parts[2::2])}

    def show(*words):
        """The output of a command, even if it was typed in short form, such as sh ip int"""
        for command, body in said.items():
            typed = command.split()[1:]
            if len(typed) == len(words) and all(w.startswith(t) for t, w in zip(typed, words)):
                return body
        return ""
    wanted = [("version",), ("interfaces",), ("ip", "interface"), ("ip", "route"), ("access-lists",), ("cdp", "neighbors", "detail")]
    missing = {"show " + " ".join(w): "not in show.txt" for w in wanted if not show(*w)}
    if "show version" in missing:
        raise ValueError("show.txt has no 'show version' output. Save the whole session, including the prompts.")

    find = lambda pattern, where: (m.group(1).strip() if (m := re.search(pattern, where, re.M | re.I)) else None)
    v = show("version")
    model = find(r"^Model number\s*:\s*(\S+)", v) or find(r"^cisco (\S+).*(?:processor|memory)", v)
    device = {
        "device_type": "switch" if re.search(r"WS-C|C9[2-5]\d\d|C[23]\d{3}[A-Z]*-|catalyst.*switch", f"{model} {v[:400]}", re.I) else "router",
        "os_family": "cisco_ios", "vendor": "Cisco", "model": model,
        "serial": find(r"^System serial number\s*:\s*(\S+)", v) or find(r"^Processor board ID (\S+)", v),
        "os_name": "Cisco IOS XE" if re.search(r"IOS[ -]XE", v) else "Cisco IOS", "os_version": find(r"Version ([^\s,]+)", v),
        "collected_at": datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")}
    device["hardware_id"] = device["serial"]

    def blocks(body):
        """Interface sections, which start with a line like: GigabitEthernet0/1 is up, line protocol is up"""
        p = re.split(r"^(\S+) is ((?:administratively )?(?:up|down|deleted)).*$", body, flags=re.M)
        return zip(p[1::3], p[2::3], p[3::3])
    interfaces = [{"interface": n, "description": find(r"^\s+Description: (.+)$", b), "hardware": find(r"^\s+Hardware is ([^,\n]+)", b),
                   "mac": mac(find(r"address is ([0-9a-f.]{14})", b)), "status": s.capitalize()} for n, s, b in blocks(show("interfaces"))]
    addresses, applied = [], {}
    for name, _, body in blocks(show("ip", "interface")):
        for ip, prefix in re.findall(r"(?:Internet|Secondary) address (?:is )?(\d[\d.]+)/(\d+)", body):
            addresses.append({"interface": name, "ip": ip, "prefix": prefix, "network": network_of(ip, prefix)})
        for word, direction in (("Inbound", "Inbound"), ("Outgoing", "Outbound")):
            acl = find(rf"^\s+{word}\s+access list is (\S+)", body)
            if acl and acl != "not":
                applied.setdefault(acl, []).append((name, direction))
    return missing, {"devices": [device], "interfaces": interfaces, "ip_addresses": addresses, "routes": routes(show("ip", "route")),
                     "firewall_rules": access_lists(show("access-lists"), applied), "neighbors": neighbors(show("cdp", "neighbors", "detail"))}


def mac(text):
    digits = (text or "").replace(".", "").upper()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2)) if len(digits) == 12 else None


def routes(body):
    found, shared_prefix = [], None
    for line in body.splitlines():
        if m := re.match(r"\s+[\d.]+/(\d+) is subnetted", line):   # older IOS gives the size once for a group
            shared_prefix = m.group(1)
        elif m := re.match(r"([A-Z][\w*]*(?: [A-Z\d*]{1,3})?)\s+(\d[\d.]+)(?:/(\d+))?\s+(.*)", line):
            code, net, prefix, rest = m.groups()
            if code.startswith("L"):                               # the router's own address
                continue
            to = f"{net}/{prefix or shared_prefix or '?'}"
            hop = re.search(r"via ([\d.]+)", rest)
            out = re.search(r"([A-Z][A-Za-z-]+[\d/.]+)\s*$", rest)
            cost = re.search(r"\[\d+/(\d+)\]", rest)
            found.append({"destination": to, "next_hop": hop.group(1) if hop else "direct", "interface": out.group(1) if out else None, "metric": cost.group(1) if cost else None})
    return found


def access_lists(body, applied):
    """Splits lines such as: 10 permit tcp any host 10.0.0.5 eq 443 (12 matches)"""
    rules, name, kind = [], None, None
    for line in body.splitlines():
        if m := re.match(r"(Standard|Extended) IP access list (\S+)", line):
            kind, name = m.groups()
        elif name and (m := re.match(r"\s+(\d+) (permit|deny)\s+(.*)", line)):
            number, action, rest = m.groups()
            words = re.sub(r"\s*\(.*?\)|, wildcard bits", lambda x: "" if "(" in x.group() else " wildcard", rest).replace(",", "").split()
            protocol = "Any" if kind == "Standard" or words[0] == "ip" else words.pop(0).upper()
            if kind == "Extended" and words and words[0] == "ip":
                words.pop(0)
            source = address(words)
            from_port = port_filter(words)
            target = address(words) if kind == "Extended" else "Any"
            row = {"rule": f"{name} {number}", "action": "Allow" if action == "permit" else "Block", "protocol": protocol, "source_address": source,
                   "destination_address": target, "ports": port_filter(words) or "Any", "as_written": f"{action} {re.sub(r' *[(][0-9]+ match.*', '', rest)}".strip()}
            if from_port:
                row["ports"] += f" (only from source port {from_port})"
            if "established" in words:
                row["ports"] += " (replies only)"
            for interface, direction in applied.get(name, [(None, "Not applied to an interface")]):
                rules.append({**row, "interface": interface, "direction": direction})
        elif line and not line.startswith(" "):
            name = None
    return rules


def address(words):
    if not words:
        return "Any"
    first = words.pop(0)
    if first == "any":
        return "Any"
    if first == "host" and words:
        return words.pop(0)
    if first == "object-group" and words:
        return "group " + words.pop(0)
    if words and words[0] == "wildcard":
        words.pop(0)
    if words and re.fullmatch(r"[\d.]+", words[0]):                # a wildcard mask: 0.0.0.255 means /24
        bits = [int(x) for x in words.pop(0).split(".")]
        number = int.from_bytes(bytes(bits), "big")
        return f"{first}/{32 - number.bit_length()}" if number & (number + 1) == 0 else f"{first} wildcard {'.'.join(map(str, bits))}"
    return first


def port_filter(words):
    if words and words[0] in ("eq", "gt", "lt", "neq", "range"):
        how, values = words.pop(0), []
        while words and re.fullmatch(r"\d+|[a-z][a-z0-9-]*", words[0]) and words[0] not in ("any", "host", "log", "log-input", "established", "object-group"):
            values.append(words.pop(0))
        return {"eq": ", ".join(values), "range": "-".join(values)}.get(how, f"{how} {' '.join(values)}")
    return None


def neighbors(body):
    found = []
    for part in re.split(r"^-{5,}\s*$", body, flags=re.M):
        get = lambda pattern: m.group(1).strip() if (m := re.search(pattern, part)) else None
        if name := get(r"Device ID:\s*(\S+)"):
            found.append({"interface": get(r"Interface: ([^,]+),"), "neighbor": name.split(".")[0] if not re.fullmatch(r"[\d.]+", name) else name, "neighbor_interface": get(r"Port ID \(outgoing port\): (.+)"),
                          "neighbor_ip": get(r"IP(?:v4)? address: ([\d.]+)"), "neighbor_model": get(r"Platform: (?:cisco )?([^,]+),"), "seen_by": "CDP"})
    return found
