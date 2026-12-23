use super::*;

fn remap(src: &str) -> Pipeline {
    let mut pipeline = Pipeline::new("UTC").unwrap();
    let report = pipeline.compile("demo.vrl", src, Role::Remap);
    assert_eq!(report["valid"], true, "{report}");
    pipeline
}

#[test]
fn read_only_rules_keep_typed_metadata_and_isolate_aborts() {
    let mut p = remap("%origin = .id\n.at = parse_timestamp!(.ts, format: \"%+\")");
    for (name, code) in [
        ("timestamp", "is_timestamp(.at) && %origin == .id"),
        ("abort", "if .id == 1 { abort }\nfalse"),
        ("later", ".id == 1"),
    ] {
        assert_eq!(p.compile(name, code, Role::Rule)["valid"], true);
    }
    for code in ["del(.id)\ntrue", "%origin = 0\ntrue", "42"] {
        assert_eq!(p.compile("bad", code, Role::Rule)["valid"], false);
    }
    let mut w = Scratch::default();
    for (id, flags) in [(1, [1, 2, 1]), (2, [1, 0, 0])] {
        let data = json!({"id": id, "ts": "2026-03-01T10:00:02Z"});
        p.apply(&mut w, &serde_json::to_vec(&data).unwrap())
            .unwrap();
        p.detect(&mut w, b"").unwrap();
        assert_eq!(w.output, flags);
        assert!(
            p.detect(&mut w, b"").is_err(),
            "pending targets are single-use"
        );
    }
}

#[test]
fn rule_failure_does_not_spill_into_the_next_row() {
    let mut p = Pipeline::new("UTC").unwrap();
    for code in ["true", ".dynamic"] {
        assert_eq!(p.compile("gate", code, Role::Rule)["valid"], true);
    }
    let mut w = Scratch::default();
    let error = p.detect(&mut w, br#"{"dynamic":"secret"}"#).unwrap_err();
    assert_eq!(error, "gate: VRL rule did not return a boolean");
    p.detect(&mut w, br#"{"dynamic":false}"#).unwrap();
    assert_eq!(w.output, [1, 0]);
}

#[test]
fn no_environment_network_files_or_log_sink() {
    // All these identifiers must be unregistered, even if a future feature
    // change accidentally enables the upstream defaults.
    for call in [
        "get_env_var",
        "get_hostname",
        "get_timezone_name",
        "parse_etld",
        "parse_proto",
        "encode_proto",
        "validate_json_schema",
        "dns_lookup",
        "reverse_dns",
        "http_request",
        "log",
    ] {
        let report = Pipeline::new("UTC").unwrap().compile(
            "disabled.vrl",
            &format!(".x = {call}()"),
            Role::Remap,
        );
        assert_eq!(report["valid"], false, "{report}");
        assert_eq!(report["errors"][0]["code"], 105, "{call}: {report}");
    }
}

#[test]
fn coalesce_fallible_assignment_and_abort_are_distinct() {
    let pipeline = remap(
        r#"
        if .ignore == true { abort }
        .v = to_int(.number) ?? -1
        .name = downcase!(.name)
    "#,
    );
    let mut work = Scratch::default();
    assert_eq!(
        pipeline.apply(&mut work, br#"{"ignore":true}"#).unwrap(),
        Outcome::Abort
    );
    let err = pipeline
        .apply(&mut work, br#"{"name":{"sensitive":"value"}}"#)
        .unwrap_err();
    assert_eq!(err, "demo.vrl:4:17: VRL runtime error");
    pipeline.apply(&mut work, br#"{"name":"SAM"}"#).unwrap();
    assert_eq!(
        serde_json::from_slice::<Json>(&work.output).unwrap(),
        json!({"v":0, "name":"sam"})
    );
    pipeline
        .apply(&mut work, br#"{"name":"SAM","number":"bad"}"#)
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Json>(&work.output).unwrap(),
        json!({"v":-1, "name":"sam", "number":"bad"})
    );
}

#[test]
fn stages_share_event_and_metadata_but_no_locals_or_cross_event_state() {
    let mut p = remap(
        r#"
        if .tag != null { %tag = .tag }
        .when = parse_timestamp!(.time, format: "%+")
    "#,
    );
    let report = p.compile(
        "next",
        ".seen = %tag\n.typed = is_timestamp(.when)",
        Role::Remap,
    );
    assert_eq!(report["valid"], true);
    let mut work = Scratch::default();
    for tag in [Some("a"), None, Some("b"), None] {
        let row = json!({"tag":tag, "time":"2026-03-01T10:00:02.000000042+03:00"});
        p.apply(&mut work, &serde_json::to_vec(&row).unwrap())
            .unwrap();
        let out: Json = serde_json::from_slice(&work.output).unwrap();
        assert_eq!(out["seen"], json!(tag));
        assert_eq!(out["typed"], true);
        assert_eq!(out["when"], "2026-03-01T07:00:02.000000042Z");
    }
}

#[test]
fn filter_must_be_boolean_and_read_only() {
    let mut p = Pipeline::new("UTC").unwrap();
    for code in [".x = 4\ntrue", "del(.x)\ntrue", "%y = 3\ntrue", "42"] {
        let report = p.compile("bad", code, Role::Filter);
        assert_eq!(report["valid"], false, "{report}");
    }
    assert!(p.stages.is_empty());
    assert_eq!(p.compile("dynamic", ".pass", Role::Filter)["valid"], true);
    let mut w = Scratch::default();
    assert_eq!(
        p.apply(&mut w, br#"{"pass":true}"#).unwrap(),
        Outcome::Original
    );
    assert_eq!(
        p.apply(&mut w, br#"{"pass":false}"#).unwrap(),
        Outcome::Filtered
    );
    assert!(p.apply(&mut w, br#"{"pass":1}"#).is_err());
}

#[test]
fn integer_boundary_preserves_ids_and_ignores_strings_and_exponents() {
    let p = remap(".ok = true");
    let mut w = Scratch::default();
    for num in [
        "9223372036854775808",
        "-9223372036854775809",
        "1844674407370955161500",
    ] {
        let input = format!("{{\"id\":[{num}]}}");
        assert!(
            p.apply(&mut w, input.as_bytes())
                .unwrap_err()
                .contains("64-bit")
        );
    }
    let input = br#"{"id":9223372036854775807,"s":"\"9223372036854775808\\","i":-9223372036854775808,"f":1234567890123456789012e-2}"#;
    assert!(!out_of_range_integer(input));
    p.apply(&mut w, input).unwrap();
    let out: Json = serde_json::from_slice(&w.output).unwrap();
    assert_eq!(out["id"], i64::MAX);
    assert_eq!(out["i"], i64::MIN);
}

#[test]
fn invalid_timezone_and_invalid_root() {
    assert!(Pipeline::new("Not/AZone").is_none());
    let mut p = Pipeline::new("UTC").unwrap();
    assert_eq!(p.compile("wrong", ". = [1,2]", Role::Remap)["valid"], false);
    assert_eq!(
        p.compile("dynamic", ". = .payload", Role::Remap)["valid"],
        true
    );
    let mut w = Scratch::default();
    assert!(p.apply(&mut w, br#"{"payload":null}"#).is_err());
    assert!(p.apply(&mut w, b"[]").is_err());
}

#[test]
fn bounded_encoding_never_leaves_a_partial_success() {
    let p = remap(".other = .s");
    let mut w = Scratch::default();
    let large = serde_json::to_vec(&json!({"s":"A".repeat(MAX_BYTES / 2)})).unwrap();
    assert!(p.apply(&mut w, &large).unwrap_err().contains("8 MiB"));
    assert!(w.output.len() <= MAX_BYTES);
    p.apply(&mut w, br#"{"s":"ok"}"#).unwrap();
    assert_eq!(
        serde_json::from_slice::<Json>(&w.output).unwrap(),
        json!({"s":"ok","other":"ok"})
    );
}

#[test]
fn multiple_threads_use_an_immutable_plan() {
    let p = remap(".n = to_int!(.id)\n.id = del(.src)");
    std::thread::scope(|scope| {
        for id in 1..=8 {
            let pipeline = &p;
            scope.spawn(move || {
                let mut w = Scratch::default();
                let input = format!(r#"{{"id":"{id}","src":{id}}}"#);
                for _ in 0..250 {
                    pipeline.apply(&mut w, input.as_bytes()).unwrap();
                    let out: Json = serde_json::from_slice(&w.output).unwrap();
                    assert_eq!(out, json!({"id":id, "n":id}));
                }
            });
        }
    });
}
