//! Optional, in-process Vector Remap Language runtime for BloodLog.
//! Blood owns the readers, scheduling, source positions and error policy.
mod abi;
mod predicate;
#[cfg(test)]
mod tests;

use std::io::{self, Write};
use std::ops::ControlFlow;

use serde_json::{Value as Json, json};
use vrl::compiler::{
    self, CompileConfig, ExpressionError, Program, TargetValue, TimeZone,
    runtime::{Runtime, Terminate},
    state::ExternalEnv,
};
use vrl::diagnostic::Diagnostic;
use vrl::value::{ObjectMap, Secrets, Value};

const MAX_BYTES: usize = 8 * 1024 * 1024;
const CHECKPOINTS: usize = 1_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Remap,
    Filter,
    Rule,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Remap => "remap",
            Self::Filter => "filter",
            Self::Rule => "rule",
        }
    }
}

struct Stage {
    file: String,
    source: String,
    program: Program,
    role: Role,
}

struct Pipeline {
    timezone: TimeZone,
    stages: Vec<Stage>,
    rules: Vec<Stage>,
}

// Exactly one of these per contiguous partition. No target, metadata, local
// variables or secrets can leak from an event into the next one.
#[derive(Default)]
struct Scratch {
    runtime: Runtime,
    output: Vec<u8>,
    // Keep typed timestamps and %metadata alive across Blood's --where and
    // time gates, only when independent detectors follow the remap stages.
    pending: Option<TargetValue>,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Transformed,
    Original,
    Abort,
    Filtered,
}

fn location(source: &str, diagnostic: &Diagnostic) -> (usize, usize) {
    let offset = diagnostic
        .labels
        .iter()
        .find(|l| l.primary)
        .map_or(0, |l| l.span.start().min(source.len()));
    let prefix = &source[..source.floor_char_boundary(offset)];
    let line = 1 + prefix.bytes().filter(|b| *b == b'\n').count();
    let column = 1 + prefix.rsplit('\n').next().unwrap_or("").chars().count();
    (line, column)
}

// Compiler messages refer to the supplied program only. Runtime diagnostics
// use the span alone because the offending value may contain sensitive data.
fn diagnostics(source: &str, entries: &[Diagnostic]) -> Json {
    Json::Array(entries.iter().take(32).map(|d| {
        let (line, column) = location(source, d);
        let hint = d.labels.iter().find(|l| l.primary).map(|l| l.message.as_str());
        json!({"code": d.code, "message": d.message, "line": line, "column": column, "hint": hint})
    }).collect())
}

impl Pipeline {
    fn new(zone: &str) -> Option<Self> {
        if zone.is_empty() {
            return None;
        }
        Some(Self {
            timezone: TimeZone::parse(zone)?,
            stages: Vec::new(),
            rules: Vec::new(),
        })
    }

    fn compile(&mut self, file: &str, source: &str, role: Role) -> Json {
        let mut report = json!({
            "file": file, "role": role.name(),
            "valid": false, "vrl": "0.41.0",
        });
        if source.trim().is_empty() {
            report["error"] = json!("empty VRL program");
            return report;
        }
        let mut config = CompileConfig::default();
        if role != Role::Remap {
            config.set_read_only();
        }
        let mut functions = vrl::stdlib::all();
        // Keep stdout reserved for results and stderr for BloodLog diagnostics.
        functions.retain(|f| f.identifier() != "log");
        let compiled = match compiler::compile_with_external(
            source,
            &functions,
            &ExternalEnv::default(),
            config,
        ) {
            Ok(compiled) => compiled,
            Err(errors) => {
                report["errors"] = diagnostics(source, &errors);
                return report;
            }
        };
        let program = compiled.program;
        let types = program.final_type_info();
        if role != Role::Remap && !types.result.kind().contains_boolean() {
            report["error"] = json!(format!("VRL {} must return a boolean", role.name()));
            return report;
        }
        if role == Role::Remap && !types.state.external.target_kind().contains_object() {
            report["error"] = json!("VRL remap must leave an object at the event root");
            return report;
        }
        let info = program.info();
        report["warnings"] = diagnostics(source, &compiled.warnings);
        report["reads"] = json!(
            info.target_queries
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
        report["writes"] = json!(
            info.target_assignments
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
        report["fallible"] = json!(info.fallible);
        report["abortable"] = json!(info.abortable);
        report["valid"] = json!(true);
        let destination = if role == Role::Rule {
            &mut self.rules
        } else {
            &mut self.stages
        };
        destination.push(Stage {
            file: file.into(),
            source: source.into(),
            program,
            role,
        });
        report
    }

    fn target(input: &[u8]) -> Result<TargetValue, String> {
        let value: Value = serde_json::from_slice(input)
            .map_err(|_| "invalid or excessively nested VRL input".to_owned())?;
        if !value.is_object() {
            return Err("VRL input must be an object".into());
        }
        if input.len() >= 19 && out_of_range_integer(input) {
            return Err(
                "integer outside VRL signed 64-bit range (use a string for identifiers)".into(),
            );
        }
        Ok(TargetValue {
            value,
            metadata: Value::Object(ObjectMap::new()),
            secrets: Secrets::default(),
        })
    }

    fn apply(&self, work: &mut Scratch, input: &[u8]) -> Result<Outcome, String> {
        work.pending = None;
        let mut target = Self::target(input)?;
        let mut transformed = false;
        for stage in &self.stages {
            match stage.evaluate(&mut work.runtime, &mut target, &self.timezone)? {
                None => return Ok(Outcome::Abort),
                Some(false) => return Ok(Outcome::Filtered),
                Some(true) => transformed |= stage.role == Role::Remap,
            }
        }
        // A read-only predicate need not round-trip the event through JSON.
        if transformed {
            work.output.clear();
            serde_json::to_writer(Bounded(&mut work.output), &target.value)
                .map_err(|_| "VRL result exceeds 8 MiB or cannot be encoded".to_owned())?;
        }
        if !self.rules.is_empty() {
            work.pending = Some(target);
        }
        Ok(if transformed {
            Outcome::Transformed
        } else {
            Outcome::Original
        })
    }

    // One byte in file order per rule. An explicit abort belongs to that
    // rule only. A runtime error invalidates all hits from the current row.
    fn detect(&self, work: &mut Scratch, input: &[u8]) -> Result<(), String> {
        let mut target = if self.stages.is_empty() {
            Self::target(input)?
        } else {
            work.pending
                .take()
                .ok_or("missing VRL target before rule evaluation")?
        };
        work.output.clear();
        for rule in &self.rules {
            let result = rule.evaluate(&mut work.runtime, &mut target, &self.timezone)?;
            work.output.push(match result {
                Some(false) => 0,
                Some(true) => 1,
                None => 2,
            });
        }
        Ok(())
    }
}

impl Stage {
    fn evaluate(
        &self,
        runtime: &mut Runtime,
        target: &mut TargetValue,
        timezone: &TimeZone,
    ) -> Result<Option<bool>, String> {
        runtime.clear();
        let mut steps = 0;
        let resolved = runtime.resolve_with_control(target, &self.program, timezone, &mut || {
            steps += 1;
            if steps > CHECKPOINTS {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        let value = match resolved {
            Err(Terminate::Abort(ExpressionError::Abort { .. })) => return Ok(None),
            Err(Terminate::Interrupted) => {
                return Err(format!("{}: VRL checkpoint limit exceeded", self.file));
            }
            Err(error) => {
                let diagnostic = Diagnostic::from(error.get_expression_error());
                let (line, column) = location(&self.source, &diagnostic);
                return Err(format!("{}:{line}:{column}: VRL runtime error", self.file));
            }
            Ok(value) => value,
        };
        if self.role == Role::Remap {
            if !target.value.is_object() {
                return Err(format!(
                    "{}: VRL remap did not produce an object",
                    self.file
                ));
            }
            return Ok(Some(true));
        }
        match value {
            Value::Boolean(b) => Ok(Some(b)),
            _ => Err(format!(
                "{}: VRL {} did not return a boolean",
                self.file,
                self.role.name()
            )),
        }
    }
}

// serde_json/VRL normally promote integers beyond i64 to a lossy float. This
// check runs only on valid JSON and deliberately ignores string contents,
// fractions and exponents. Event IDs cannot silently change at the boundary.
fn out_of_range_integer(input: &[u8]) -> bool {
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'"' => {
                i += 1;
                while i < input.len() && input[i] != b'"' {
                    i += if input[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                let mut integer = true;
                while let Some(c) = input.get(i) {
                    match c {
                        b'.' | b'E' | b'e' => integer = false,
                        b'-' | b'+' | b'0'..=b'9' => {}
                        _ => break,
                    }
                    i += 1;
                }
                if integer
                    && i - start >= 19
                    && std::str::from_utf8(&input[start..i])
                        .unwrap_or("")
                        .parse::<i64>()
                        .is_err()
                {
                    return true;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

struct Bounded<'a>(&'a mut Vec<u8>);

impl Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > MAX_BYTES - self.0.len() {
            return Err(io::Error::other("VRL output size limit"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
