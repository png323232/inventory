"""Linux (Kali, Debian, Ubuntu): reads the CSV files saved by collectors/collect_linux.py"""
import re
from .common import CsvFiles, Settings, clean_company, clean_date, computer_accounts, computer_network, computer_ports, gb, is_virtual


def recognizes(folder):
    return (folder / "_log.csv").exists() and not (folder / "winver.csv").exists()


def translate(folder):
    raw = CsvFiles(folder)
    os_, pc, product = raw.first("os"), raw.first("computer"), raw.first("product")
    device = {
        "device_type": "virtual machine" if is_virtual(f'{pc.get("Manufacturer")} {pc.get("Model")}') else "computer",
        "os_family": "linux", "vendor": clean_company(pc.get("Manufacturer")), "model": pc.get("Model"),
        "serial": product.get("IdentifyingNumber"), "hardware_id": product.get("UUID"),
        "os_name": os_.get("Caption"), "os_version": os_.get("BuildNumber"), "memory_gb": gb(pc.get("TotalPhysicalMemory")),
        "free_disk_gb": gb(raw.first("disks").get("FreeSpace")), "last_restart": clean_date(os_.get("LastBootUpTime")), "collected_at": raw.collected_at}
    return {**raw.missing, "firewall rules": "not translated yet, see firewall.txt"}, {
        "devices": [device], **computer_network(raw), "open_ports": computer_ports(raw), "accounts": computer_accounts(raw), "security_settings": security(raw),
        "waiting_updates": [{"component": u["Package"], "current_version": u["Current"], "waiting_version": u["Waiting"]} for u in raw("waiting_updates")],
        "patch_errors": [{"happened_at": e["Started"].replace("T", " "), "log": "apt", "message": e["Line"]} for e in raw("apt_errors")],
        # only packages someone chose; the rest were pulled in automatically
        "software": [{"program": p["DisplayName"], "version": p["DisplayVersion"], "publisher": clean_company(re.sub(r"\s*<.*", "", p["Publisher"])),
                      "source": "package", "installed_on": clean_date(p["InstallDate"])} for p in raw("programs") if p["SystemComponent"] != "1"],
        "services": [{"service": s["Name"], "name": s["DisplayName"], "starts": {"Auto": "Automatic"}.get(s["StartMode"], s["StartMode"]), "state": s["State"]}
                     for s in raw("services")]}


def security(raw):
    s, found = Settings(), {r["Name"]: r["Value"] for r in raw("settings")}
    get = lambda name: found.get(name, "")
    if found:
        rules = get("firewall.nft_rules")
        s.put("Firewall", "Active", "Yes" if get("firewall.ufw") == "active" or rules not in ("", "0") else "No")
        s.put("Remote access", "SSH server", "Installed" if "ssh.port" in found else "Not installed, or not readable")
        s.put("Remote access", "SSH port", get("ssh.port"))
        s.put("Remote access", "SSH login as root", get("ssh.permitrootlogin").capitalize())
        s.on_off("Remote access", "SSH login with a password", get("ssh.passwordauthentication"))
        s.put("Accounts", "Minimum password length", get("login.minlen") or get("login.PASS_MIN_LEN"))
        s.put("Accounts", "Maximum password age (days)", get("login.PASS_MAX_DAYS"))
        s.put("Accounts", "Admin (sudo) without a password", (get("sudo.nopasswd").replace("|", ", ") or "Nobody") if "sudo.nopasswd" in found else "")
        s.on_off("Encryption", "Main disk", get("disk.encrypted_root"))
        s.on_off("Startup", "Secure Boot", get("boot.secure").capitalize())
        s.put("Application control", "AppArmor", {"Y": "On"}.get(get("apparmor"), "Off"))
        s.put("Patching", "Restart waiting", {"True": "Yes"}.get(get("patch.reboot_required"), "No"))
        s.put("Patching", "Automatic updates", "On" if get("patch.automatic") not in ("", "0") else "Off")
        s.put("Patching", "Last successful check for updates", clean_date(get("patch.lists_updated")))
        s.put("Patching", "Packages held back", get("patch.held").replace("|", ", ") or "None")
        s.put("Patching", "Broken packages", {"True": "Yes"}.get(get("patch.broken"), "No"))
    return s
