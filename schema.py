"""The shared tables. Every kind of device is translated into these.

Every table has a "device" column, which matches devices.device.
A translator fills in the tables that make sense for its device and skips the rest.
"""

REQUIRED = {"device"}
NUMBERS = {"port_number", "prefix", "metric", "memory_gb", "free_disk_gb"}

TABLES = {
    # One row per device of any kind
    "devices": ["device", "device_type", "os_family", "vendor", "model", "serial", "hardware_id", "os_name", "os_version",
                "memory_gb", "free_disk_gb", "last_restart", "source", "collected_at"],
    # Network
    "interfaces": ["device", "interface", "description", "hardware", "mac", "status"],
    "ip_addresses": ["device", "interface", "ip", "prefix", "network"],
    "routes": ["device", "destination", "next_hop", "interface", "metric"],
    "dns_servers": ["device", "interface", "server"],
    "neighbors": ["device", "interface", "neighbor", "neighbor_interface", "neighbor_ip", "neighbor_model", "seen_by"],
    # Security
    "firewall_rules": ["device", "rule", "interface", "direction", "action", "protocol", "source_address", "destination_address", "ports", "as_written"],
    "open_ports": ["device", "port_number", "protocol", "program"],
    "security_settings": ["device", "area", "setting", "value"],
    "accounts": ["device", "account", "enabled", "administrator", "last_login"],
    "shares": ["device", "share", "folder"],
    # Software
    "software": ["device", "program", "version", "publisher", "source", "installed_on"],
    "services": ["device", "service", "name", "starts", "state"],
    # Patching
    "waiting_updates": ["device", "component", "current_version", "waiting_version", "update_id", "severity"],
    "patch_errors": ["device", "happened_at", "log", "code", "message"],
    # Things only one kind of device has go in a table of their own
    "windows_kbs": ["device", "kb", "kind", "installed_on"],
}

VIEWS = {
    "overview": """
        SELECT d.device, d.device_type, d.os_name, d.os_version, d.model,
               (SELECT group_concat(ip, ', ') FROM ip_addresses x WHERE x.device = d.device) AS ip_addresses,
               (SELECT count(*) FROM software x WHERE x.device = d.device) AS programs,
               (SELECT count(*) FROM open_ports x WHERE x.device = d.device) AS open_ports,
               (SELECT count(*) FROM firewall_rules x WHERE x.device = d.device) AS firewall_rules,
               d.collected_at
        FROM devices d ORDER BY d.device_type, d.device""",
}
