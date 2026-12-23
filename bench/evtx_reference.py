"""Previous Python EVTX path, retained only as a regression and benchmark reference."""
import json

# Derive routing labels from the channel and event data, independently of
# the rule being run. See SigmaHQ/sigma tests/thor.yml for category names.
CHANNELS = {
    "security": "security", "system": "system", "application": "application",
    "microsoft-windows-sysmon/operational": "sysmon",
    "microsoft-windows-powershell/operational": "powershell",
    "windows powershell": "powershell-classic",
    "microsoft-windows-windows defender/operational": "windefend",
    "microsoft-windows-wmi-activity/operational": "wmi",
    "microsoft-windows-taskscheduler/operational": "taskscheduler",
    "microsoft-windows-bits-client/operational": "bits-client",
    "microsoft-windows-appxdeploymentserver/operational": "appxdeployment-server",
    "microsoft-windows-windows firewall with advanced security/firewall": "firewall-as",
}
CATEGORIES = {
    "security": {4688: "process_creation", 4689: "process_termination"},
    "powershell": {4103: "ps_module", 4104: "ps_script"},
    "powershell-classic": {400: "ps_classic_start", 600: "ps_classic_provider_start",
                           800: "ps_classic_script"},
    "sysmon": {
        1: "process_creation", 2: "file_change", 3: "network_connection",
        4: "sysmon_status", 5: "process_termination", 6: "driver_load",
        7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread",
        10: "process_access", 11: "file_event", 12: "registry_event",
        13: "registry_set", 14: "registry_rename", 15: "create_stream_hash",
        16: "sysmon_status", 17: "pipe_created", 18: "pipe_created",
        19: "wmi_event", 20: "wmi_event", 21: "wmi_event", 22: "dns_query",
        23: "file_delete", 24: "clipboard_change", 25: "process_tampering",
        26: "file_delete_detected", 27: "file_block_executable",
        28: "file_block_shredding", 29: "file_executable_detected", 255: "sysmon_error",
    },
}


def windows_source(channel, event_id, data):
    source = {"product": "windows"}
    service = CHANNELS.get(str(channel).casefold())
    if not service:
        return source
    source["service"] = service
    code = int(event_id) if str(event_id).isdecimal() else None
    category = CATEGORIES.get(service, {}).get(code)
    if service == "sysmon" and code in (12, 13, 14):
        if code == 12:
            category = {"CreateKey": "registry_add", "DeleteKey": "registry_delete",
                        "DeleteValue": "registry_delete"}.get(data.get("EventType"), "registry_event")
        # A specific registry operation belongs to the general category too.
        if category != "registry_event":
            category = [category, "registry_event"]
    if category:
        source["category"] = category
    return source


def windows_record(record):
    event = json.loads(record["data"])["Event"]
    system = event["System"]
    channel = system.get("Channel", "")
    event_id = system.get("EventID")
    if isinstance(event_id, dict):
        event_id = event_id.get("#text", event_id.get("$text"))
    ts = (system.get("TimeCreated_attributes") or {}).get("SystemTime")
    # Preserve the decoded envelope. Top-level System fields win collisions.
    data = event.get("EventData")
    row = dict(data) if isinstance(data, dict) else {}
    source = windows_source(channel, event_id, row)
    if source.get("service") == "windefend":
        for field, value in list(row.items()):
            if " " in field:
                row.setdefault(field.replace(" ", ""), value)
    if source.get("service") == "wmi":
        for key, fields in (event.get("UserData") or {}).items():
            if key.endswith("_attributes") or not isinstance(fields, dict):
                continue
            for name, value in fields.items():
                row.setdefault(name, value)
    provider = system.get("Provider_attributes") or {}
    if "Name" in provider:
        row["Provider_Name"] = provider["Name"]
        row["ProviderName"] = provider["Name"]
    for key in ("Level", "Task", "Opcode", "Keywords", "Version"):
        if key in system:
            row.setdefault(key, system[key])
    row.update(
        Event=event,
        EventID=event_id,
        EventRecordID=system.get("EventRecordID", record["event_record_id"]),
        Channel=channel,
        Computer=system.get("Computer"),
        host=system.get("Computer"),
        timestamp=ts or record["timestamp"].removesuffix(" UTC"),
        logsource=source,
    )
    if source.get("service") == "security" and str(event_id) == "4688":
        for alias, original in (
            ("Image", "NewProcessName"), ("ParentImage", "ParentProcessName"),
            ("ParentProcessId", "ProcessId"), ("User", "SubjectUserName"),
        ):
            if original in row:
                row.setdefault(alias, row[original])
    return row


def evtx_rows(path, threads):
    from evtx import PyEvtxParser

    parser = PyEvtxParser(path, number_of_threads=threads, validate_checksums=True,
                          separate_json_attributes=True, indent=False)
    for record in parser.records_json():
        yield windows_record(record)
