//! Windows aliases are derived from telemetry alone. Keep the decoded Event
//! envelope intact and prefer System fields over colliding EventData values.
use evtx::SerializedEvtxRecord;
use serde_json::{Map, Value, json};

type Object = Map<String, Value>;

fn service(channel: &str) -> Option<&'static str> {
    Some(match channel.to_ascii_lowercase().as_str() {
        "security" => "security",
        "system" => "system",
        "application" => "application",
        "microsoft-windows-sysmon/operational" => "sysmon",
        "microsoft-windows-powershell/operational" => "powershell",
        "windows powershell" => "powershell-classic",
        "microsoft-windows-windows defender/operational" => "windefend",
        "microsoft-windows-wmi-activity/operational" => "wmi",
        "microsoft-windows-taskscheduler/operational" => "taskscheduler",
        "microsoft-windows-bits-client/operational" => "bits-client",
        "microsoft-windows-appxdeploymentserver/operational" => "appxdeployment-server",
        "microsoft-windows-windows firewall with advanced security/firewall" => "firewall-as",
        _ => return None,
    })
}

fn category(service: &str, code: u64, data: &Object) -> Option<Value> {
    let kind = match (service, code) {
        ("security", 4688) | ("sysmon", 1) => "process_creation",
        ("security", 4689) | ("sysmon", 5) => "process_termination",
        ("powershell", 4103) => "ps_module",
        ("powershell", 4104) => "ps_script",
        ("powershell-classic", 400) => "ps_classic_start",
        ("powershell-classic", 600) => "ps_classic_provider_start",
        ("powershell-classic", 800) => "ps_classic_script",
        ("sysmon", 2) => "file_change",
        ("sysmon", 3) => "network_connection",
        ("sysmon", 4 | 16) => "sysmon_status",
        ("sysmon", 6) => "driver_load",
        ("sysmon", 7) => "image_load",
        ("sysmon", 8) => "create_remote_thread",
        ("sysmon", 9) => "raw_access_thread",
        ("sysmon", 10) => "process_access",
        ("sysmon", 11) => "file_event",
        ("sysmon", 12) => match data.get("EventType").and_then(Value::as_str) {
            Some("CreateKey") => "registry_add",
            Some("DeleteKey" | "DeleteValue") => "registry_delete",
            _ => "registry_event",
        },
        ("sysmon", 13) => "registry_set",
        ("sysmon", 14) => "registry_rename",
        ("sysmon", 15) => "create_stream_hash",
        ("sysmon", 17 | 18) => "pipe_created",
        ("sysmon", 19..=21) => "wmi_event",
        ("sysmon", 22) => "dns_query",
        ("sysmon", 23) => "file_delete",
        ("sysmon", 24) => "clipboard_change",
        ("sysmon", 25) => "process_tampering",
        ("sysmon", 26) => "file_delete_detected",
        ("sysmon", 27) => "file_block_executable",
        ("sysmon", 28) => "file_block_shredding",
        ("sysmon", 29) => "file_executable_detected",
        ("sysmon", 255) => "sysmon_error",
        _ => return None,
    };
    Some(
        if service == "sysmon" && (12..=14).contains(&code) && kind != "registry_event" {
            json!([kind, "registry_event"])
        } else {
            kind.into()
        },
    )
}

fn number(id: &Value) -> Option<u64> {
    id.as_u64().or_else(|| {
        let s = id.as_str()?;
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse().ok())?
    })
}

pub(crate) fn normalize(mut record: SerializedEvtxRecord<Value>) -> Result<Value, &'static str> {
    let event = record.data.get_mut("Event").ok_or("missing Event")?.take();
    let system = event
        .get("System")
        .and_then(Value::as_object)
        .ok_or("missing Event.System")?;
    let channel = system.get("Channel").cloned().unwrap_or_else(|| "".into());
    let id = system.get("EventID").unwrap_or(&Value::Null);
    let id = if let Some(fields) = id.as_object() {
        fields
            .get("#text")
            .or_else(|| fields.get("$text"))
            .unwrap_or(&Value::Null)
    } else {
        id
    };
    let mut row = event
        .get("EventData")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let service = channel.as_str().and_then(service);
    let mut source = json!({"product": "windows"});
    if let Some(name) = service {
        source["service"] = name.into();
        if let Some(category) = number(id).and_then(|code| category(name, code, &row)) {
            source["category"] = category;
        }
    }
    if service == Some("windefend") {
        let aliases: Vec<_> = row
            .iter()
            .filter(|(k, _)| k.contains(' '))
            .map(|(k, v)| (k.replace(' ', ""), v.clone()))
            .collect();
        for (key, value) in aliases {
            row.entry(key).or_insert(value);
        }
    }
    if service == Some("wmi")
        && let Some(data) = event.get("UserData").and_then(Value::as_object)
    {
        for (name, value) in data {
            if !name.ends_with("_attributes")
                && let Some(fields) = value.as_object()
            {
                for (key, value) in fields {
                    row.entry(key).or_insert_with(|| value.clone());
                }
            }
        }
    }
    if let Some(name) = system
        .get("Provider_attributes")
        .and_then(|v| v.get("Name"))
    {
        row.insert("Provider_Name".into(), name.clone());
        row.insert("ProviderName".into(), name.clone());
    }
    for key in ["Level", "Task", "Opcode", "Keywords", "Version"] {
        if let Some(value) = system.get(key) {
            row.entry(key).or_insert_with(|| value.clone());
        }
    }
    row.insert("Event".into(), Value::Null);
    row.insert("EventID".into(), id.clone());
    row.insert(
        "EventRecordID".into(),
        system
            .get("EventRecordID")
            .cloned()
            .unwrap_or_else(|| record.event_record_id.into()),
    );
    row.insert("Channel".into(), channel);
    for key in ["Computer", "host"] {
        row.insert(
            key.into(),
            system.get("Computer").cloned().unwrap_or_default(),
        );
    }
    let timestamp = system
        .get("TimeCreated_attributes")
        .and_then(|v| v.get("SystemTime"))
        .filter(|v| !v.is_null() && v.as_str() != Some(""))
        .cloned()
        .unwrap_or_else(|| record.timestamp.to_string().into());
    row.insert("timestamp".into(), timestamp);
    row.insert("logsource".into(), source);
    if service == Some("security") && (id == 4688 || id == "4688") {
        for (alias, original) in [
            ("Image", "NewProcessName"),
            ("ParentImage", "ParentProcessName"),
            ("ParentProcessId", "ProcessId"),
            ("User", "SubjectUserName"),
        ] {
            if let Some(value) = row.get(original).cloned() {
                row.entry(alias).or_insert(value);
            }
        }
    }
    row.insert("Event".into(), event);
    Ok(Value::Object(row))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(channel: &str, code: Value, data: Value, user: Value) -> Value {
        let event = json!({"System":{"Channel": channel, "EventID": code, "Computer":"lab",
            "Provider_attributes":{"Name":"sys"}}, "EventData":data, "UserData": user});
        let row = normalize(SerializedEvtxRecord {
            data: json!({"Event": event}),
            event_record_id: 14,
            timestamp: "2025-02-03T11:00:00Z".parse().unwrap(),
            recovered: false,
        })
        .unwrap();
        assert_eq!(row["Event"], event);
        assert_eq!(row["Provider_Name"], "sys");
        assert_eq!(row["EventRecordID"], 14);
        assert_eq!(row["timestamp"], "2025-02-03T11:00:00Z");
        row
    }

    #[test]
    fn collision_and_alias() {
        let row = mapped(
            "Security",
            json!({"#text":4688}),
            json!({"EventID":0,"Computer":"other","NewProcessName":"demo","ProcessId":"0x10","Provider_Name":"spoof","SubjectUserName":"user","User":"keep"}),
            Value::Null,
        );
        assert_eq!(row["Computer"], "lab");
        assert_eq!(row["EventID"], 4688);
        assert_eq!(row["Image"], "demo");
        assert_eq!(row["ParentProcessId"], "0x10");
        assert_eq!(row["User"], "keep");
        assert_eq!(row["logsource"]["category"], "process_creation");
    }

    #[test]
    fn multiple_categories_and_unknown_channel() {
        let row = mapped(
            "MICROSOFT-Windows-Sysmon/Operational",
            json!({"$text":"12"}),
            json!({"EventType":"DeleteKey"}),
            Value::Null,
        );
        assert_eq!(
            row["logsource"]["category"],
            json!(["registry_delete", "registry_event"])
        );
        let other = mapped("Unknown", json!(1), Value::Null, Value::Null);
        assert_eq!(other["logsource"], json!({"product":"windows"}));
    }

    #[test]
    fn defender_and_wmi_preserve_originals() {
        let row = mapped(
            "Microsoft-Windows-Windows Defender/Operational",
            json!(5007),
            json!({"New Value":"x"}),
            Value::Null,
        );
        assert_eq!(row["NewValue"], "x");
        assert_eq!(row["New Value"], "x");
        let row = mapped(
            "Microsoft-Windows-WMI-Activity/Operational",
            json!(5858),
            Value::Null,
            json!({"Operation":{"Query":"demo"}, "Operation_attributes":{"Name":"skip"}}),
        );
        assert_eq!(row["Query"], "demo");
        assert!(row.get("Name").is_none());
    }
}
