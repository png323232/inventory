"""Windows: reads the CSV files saved by collectors/collect_windows.ps1"""
import re
from .common import (PROTOCOLS, CsvFiles, Settings, clean_company, clean_date, clean_name, clean_version, computer_accounts,
                     computer_network, computer_ports, gb, is_virtual, unique)


def recognizes(folder):
    return (folder / "winver.csv").exists()


def translate(folder):
    raw = CsvFiles(folder)
    os_, version, pc, product = raw.first("os"), raw.first("winver"), raw.first("computer"), raw.first("product")
    disk = next((d for d in raw("disks") if d["DeviceID"].upper() == "C:"), {})
    device = {
        "device_type": "virtual machine" if is_virtual(f'{pc.get("Manufacturer")} {pc.get("Model")}') else "computer",
        "os_family": "windows", "vendor": clean_company(pc.get("Manufacturer")), "model": pc.get("Model"),
        "serial": product.get("IdentifyingNumber"), "hardware_id": product.get("UUID"),
        "os_name": f'{os_.get("Caption", "").replace("Microsoft ", "")} {version.get("DisplayVersion", "")}'.strip(),
        "os_version": ".".join(x for x in (os_.get("BuildNumber"), version.get("UBR")) if x),
        "memory_gb": gb(pc.get("TotalPhysicalMemory")), "free_disk_gb": gb(disk.get("FreeSpace")),
        "last_restart": clean_date(os_.get("LastBootUpTime")), "collected_at": raw.collected_at}
    tail = lambda t: re.sub(r"_[0-9a-f]{4,}$", "", t)      # per-user services get a random ending at each login
    return raw.missing, {
        "devices": [device], **computer_network(raw), "open_ports": computer_ports(raw), "accounts": computer_accounts(raw),
        "firewall_rules": firewall(raw), "software": software(raw), "security_settings": security(raw), "patch_errors": patch_errors(raw),
        "waiting_updates": [{"component": u["Title"], "update_id": u["KB"], "severity": u["Severity"]} for u in raw("waiting_updates")],
        "services": list({tail(s["Name"]).lower(): {"service": tail(s["Name"]), "name": tail(s["DisplayName"]),
                          "starts": {"Auto": "Automatic"}.get(s["StartMode"], s["StartMode"]), "state": s["State"]} for s in raw("services")}.values()),
        "windows_kbs": unique({"kb": h["HotFixID"], "kind": h["Description"], "installed_on": clean_date(h["InstalledOn"])} for h in raw("hotfixes")),
        "shares": [{"share": s["Name"], "folder": s["Path"]} for s in raw("shares")]}


def firewall(raw):
    ports, addresses = ({r["InstanceID"]: r for r in raw(n)} for n in ("fw_ports", "fw_addresses"))
    rules = []
    for f in raw("fw_rules"):
        if f["Enabled"] == "True":
            p, a = ports.get(f["InstanceID"], {}), addresses.get(f["InstanceID"], {})
            inbound = f["Direction"] == "Inbound"
            far = a.get("RemoteAddress", "").replace("|", ", ")
            rules.append({"rule": f["DisplayName"].strip(), "direction": f["Direction"], "action": f["Action"],
                          "protocol": PROTOCOLS.get(p.get("Protocol", ""), p.get("Protocol", "")),
                          "source_address": far if inbound else "this device", "destination_address": "this device" if inbound else far,
                          "ports": p.get("LocalPort" if inbound else "RemotePort", "").replace("|", ", ")})
    return sorted(unique(rules), key=lambda r: (r["direction"], r["rule"].lower()))


def software(raw):
    apps = {}
    for p in raw("programs"):
        if p["DisplayName"].strip() and p["SystemComponent"] != "1" and not p["ParentDisplayName"]:
            name, version = clean_name(p["DisplayName"]), clean_version(p["DisplayVersion"] or p["ExeVersion"])
            apps.setdefault((name.lower(), version), {"program": name, "version": version, "publisher": clean_company(p["Publisher"]),
                                                      "source": "desktop", "installed_on": clean_date(p["InstallDate"])})
    for p in raw("store_apps"):
        if p["IsFramework"] != "True" and p["SignatureKind"] != "System":
            apps.setdefault((p["Name"].lower(), p["Version"]), {"program": p["Name"], "version": p["Version"], "publisher": clean_company(p["Publisher"]), "source": "microsoft store"})
    return [apps[k] for k in sorted(apps)]


def security(raw):
    s = Settings()
    registry = {(r["Path"].rsplit("\\", 1)[-1], r["Name"]): r for r in raw("registry")}
    reg = lambda key, name: registry.get((key, name), {}).get("Value", "")
    here = lambda key: registry.get((key, ""), {}).get("KeyExists") == "True"

    for p in raw("fw_profiles"):
        s.on_off("Firewall", f'{p["Name"]} profile', p["Enabled"])
        s.put("Firewall", f'{p["Name"]} profile, unmatched inbound', {"NotConfigured": "Block (default)"}.get(p["DefaultInboundAction"], p["DefaultInboundAction"]))
    d = raw.first("defender")
    s.put("Malware protection", "Defender mode", d.get("AMRunningMode"))
    s.on_off("Malware protection", "Defender real-time protection", d.get("RealTimeProtectionEnabled", ""))
    s.on_off("Malware protection", "Tamper protection", d.get("IsTamperProtected", ""))
    s.put("Malware protection", "Defender definitions updated", clean_date(d.get("AntivirusSignatureLastUpdated")))
    for b in raw("bitlocker"):
        s.on_off("Encryption", f'BitLocker on {b["MountPoint"]}', {"FullyDecrypted": "Off"}.get(b["VolumeStatus"], b["ProtectionStatus"]))
    s.on_off("Startup", "Secure Boot", raw.first("secure_boot").get("Enabled", ""))
    s.on_off("Startup", "TPM ready", raw.first("tpm").get("TpmReady", ""))
    if raw("registry"):
        s.put("Remote access", "Remote Desktop", {"0": "On"}.get(reg("Terminal Server", "fDenyTSConnections"), "Off"))
        s.on_off("Remote access", "Remote Desktop needs login first (NLA)", reg("RDP-Tcp", "UserAuthentication"))
        s.on_off("Accounts", "Admin prompts (UAC)", reg("System", "EnableLUA"))
        s.put("Accounts", "Admin prompt style", {"0": "Never asks", "1": "Password, secure screen", "2": "Yes or no, secure screen", "3": "Password", "4": "Yes or no",
                                                 "5": "Yes or no for non-Windows programs (default)"}.get(reg("System", "ConsentPromptBehaviorAdmin")))
        s.put("Accounts", "Login secrets protected (LSA)", {"0": "Off", "1": "On", "2": "On"}.get(reg("Lsa", "RunAsPPL"), "Not set"))
        s.put("Old features", "TLS 1.0 for incoming connections", {"0": "Off", "": "Not set, Windows decides"}.get(reg("Server", "Enabled"), "On"))
    for line in raw("password_policy"):               # net accounts, English Windows
        for text, name in (("Minimum password length", "Minimum password length"), ("Lockout threshold", "Failed logins before lockout"), ("Maximum password age", "Maximum password age (days)")):
            if line["Line"].startswith(text):
                s.put("Accounts", name, line["Line"].rsplit(":", 1)[-1].strip())
    smb = raw.first("smb")
    s.on_off("Old features", "SMBv1 file sharing", smb.get("EnableSMB1Protocol", ""))
    s.on_off("File sharing", "Signing required", smb.get("RequireSecuritySignature", ""))
    a, mode = raw.first("app_control"), {"0": "Off", "1": "Watching only", "2": "Blocking"}
    s.put("Application control", "Drivers and Windows files", mode.get(a.get("CodeIntegrityPolicyEnforcementStatus")))
    s.put("Application control", "Programs", mode.get(a.get("UsermodeCodeIntegrityPolicyEnforcementStatus")))
    for p in raw("script_policy"):
        if p["Scope"] != "Process" and p["ExecutionPolicy"] != "Undefined":
            s.put("Application control", f'PowerShell scripts ({p["Scope"]})', p["ExecutionPolicy"])

    # What tends to stop a patch from installing
    if raw("registry"):
        s.put("Patching", "Restart waiting", "Yes" if here("RebootPending") or here("RebootRequired") else "No")
        s.put("Patching", "Gets updates from", reg("WindowsUpdate", "WUServer") if reg("AU", "UseWUServer") == "1" else "Microsoft")
        s.put("Patching", "Automatic updates", "Off by policy" if reg("AU", "NoAutoUpdate") == "1" else "On")
        s.put("Patching", "Windows Update blocked by policy", "Yes" if reg("WindowsUpdate", "DisableWindowsUpdateAccess") == "1" else "No")
        s.put("Patching", "Updates paused until", clean_date(reg("Settings", "PauseUpdatesExpiryTime").rstrip("Z")))
        s.put("Patching", "Proxy", (reg("Internet Settings", "ProxyServer") or "On") if reg("Internet Settings", "ProxyEnable") == "1" else "None")
        s.put("Patching", "TLS 1.2 for outgoing connections", {"0": "Off", "": "Not set, Windows decides"}.get(reg("Client", "Enabled"), "On"))
    s.put("Patching", "Windows component store", {"Healthy": "Healthy", "Repairable": "Damaged, can be repaired", "NonRepairable": "Damaged, can't be repaired"}.get(raw.first("image_health").get("ImageHealthState")))
    times = raw.first("update_times")
    s.put("Patching", "Last successful check for updates", clean_date(times.get("LastSearchSuccessDate")))
    s.put("Patching", "Last successful update install", clean_date(times.get("LastInstallationSuccessDate")))
    services = {x["Name"].lower(): x for x in raw("services")}
    for name, label in (("wuauserv", "Windows Update"), ("bits", "Background downloads (BITS)"), ("cryptsvc", "Cryptographic Services"), ("trustedinstaller", "Windows Modules Installer")):
        if x := services.get(name):                    # these start when needed, so Stopped is normal and Disabled isn't
            s.put("Patching", f"{label} service", "Disabled" if x["StartMode"] == "Disabled" else f'{x["State"]}, can start')
    return s


def patch_errors(raw):
    code = lambda text: m.group(0).lower() if (m := re.search(r"0x[0-9a-f]{8}", text, re.I)) else None
    found = [{"happened_at": e["TimeCreated"].replace("T", " "), "log": "Windows Update", "code": code(e["Message"]), "message": " ".join(e["Message"].split())} for e in raw("update_failures")]
    for e in raw("cbs_errors"):                        # 2026-12-21 20:10:05, Error    CBS    Failed to ... [HRESULT = 0x...]
        when, _, message = e["Line"].partition(", Error")
        found.append({"happened_at": when.strip(), "log": "CBS", "code": code(message), "message": " ".join(message.split())})
    return unique(found)
