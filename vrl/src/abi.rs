//! C ABI v1. The host resolves these symbols from one trusted local library.
//! Opaque handles are owned by the caller, never by event data. Compile with
//! exclusive access before sharing an immutable pipeline across worker tasks.
//! Every call borrows its input only for the duration of that call.

use super::{Bounded, Outcome, Pipeline, Role, Scratch};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::{ptr, slice, str};

const OK: i32 = 0;
const ORIGINAL: i32 = 1;
const ABORT: i32 = 2;
const FILTERED: i32 = 3;
const INVALID: i32 = 4;
const FATAL: i32 = 5;

const REMAP: u8 = 0;
const FILTER: u8 = 1;
const OPTIMIZE: u8 = 2;
const CHECK_REMAP: u8 = 3;
const CHECK_FILTER: u8 = 4;
const RULE: u8 = 5;
const OPTIMIZE_RULE: u8 = 6;
const CHECK_RULE: u8 = 7;

// Rust's empty slices still require a non-null address. Blood may pass NULL
// for an empty slice. The caller guarantees a readable range otherwise.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_vrl_v1_new(zone: *const u8, len: usize) -> *mut Pipeline {
    fn require_shared<T: Sync>() {}
    require_shared::<Pipeline>();
    let zone = str::from_utf8(unsafe { bytes(zone, len) }).unwrap_or("");
    Pipeline::new(zone).map_or(ptr::null_mut(), |p| Box::into_raw(Box::new(p)))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_vrl_v1_free(plan: *mut Pipeline) {
    // All workers have joined, and this handle is consumed exactly once.
    drop(unsafe { Box::from_raw(plan) });
}

#[unsafe(no_mangle)]
extern "C" fn bloodlog_vrl_v1_scratch() -> *mut Scratch {
    Box::into_raw(Box::<Scratch>::default())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_vrl_v1_release(work: *mut Scratch) {
    drop(unsafe { Box::from_raw(work) });
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_vrl_v1_compile(
    plan: *mut Pipeline,
    work: *mut Scratch,
    name: *const u8,
    name_len: usize,
    code: *const u8,
    code_len: usize,
    mode: u8,
) -> i32 {
    let (plan, work, name, code) = unsafe {
        (
            &mut *plan,
            &mut *work,
            bytes(name, name_len),
            bytes(code, code_len),
        )
    };
    let (Ok(file), Ok(source)) = (str::from_utf8(name), str::from_utf8(code)) else {
        return FATAL;
    };
    let role = match mode {
        REMAP | CHECK_REMAP => Role::Remap,
        FILTER | OPTIMIZE | CHECK_FILTER => Role::Filter,
        RULE | OPTIMIZE_RULE | CHECK_RULE => Role::Rule,
        _ => return FATAL,
    };
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    catch_unwind(AssertUnwindSafe(|| {
        let mut report = plan.compile(file, source, role);
        if matches!(mode, CHECK_REMAP | CHECK_FILTER | CHECK_RULE) {
            plan.stages.clear();
            plan.rules.clear();
        }
        if matches!(mode, OPTIMIZE | CHECK_FILTER | OPTIMIZE_RULE | CHECK_RULE)
            && report["valid"] == true
        {
            let eligible = report["fallible"] == false && report["abortable"] == false;
            let native = eligible.then(|| crate::predicate::lower(source)).flatten();
            report["native_eligible"] = native.is_some().into();
            // Never print predicate literals in a vrl-check report.
            if matches!(mode, OPTIMIZE | OPTIMIZE_RULE)
                && let Some(code) = native
            {
                report["predicate_code"] = code;
            }
        }
        work.output.clear();
        if serde_json::to_writer(Bounded(&mut work.output), &report).is_err() {
            return FATAL;
        }
        if report["valid"] == true { OK } else { INVALID }
    }))
    .unwrap_or(FATAL)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_vrl_v1_apply(
    plan: *const Pipeline,
    work: *mut Scratch,
    data: *const u8,
    len: usize,
) -> i32 {
    let (plan, work, input) = unsafe { (&*plan, &mut *work, bytes(data, len)) };
    catch_unwind(AssertUnwindSafe(|| match plan.apply(work, input) {
        Ok(Outcome::Transformed) => OK,
        Ok(Outcome::Original) => ORIGINAL,
        Ok(Outcome::Abort) => ABORT,
        Ok(Outcome::Filtered) => FILTERED,
        Err(message) => {
            work.output.clear();
            work.output.extend_from_slice(message.as_bytes());
            INVALID
        }
    }))
    .unwrap_or(FATAL)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_vrl_v1_detect(
    plan: *const Pipeline,
    work: *mut Scratch,
    data: *const u8,
    len: usize,
) -> i32 {
    let (plan, work, input) = unsafe { (&*plan, &mut *work, bytes(data, len)) };
    catch_unwind(AssertUnwindSafe(|| match plan.detect(work, input) {
        Ok(()) => OK,
        Err(message) => {
            work.output.clear();
            work.output.extend_from_slice(message.as_bytes());
            INVALID
        }
    }))
    .unwrap_or(FATAL)
}

// A short buffer is a size inquiry. No program is re-evaluated to resize a
// buffer (important for now(), UUIDs and other non-deterministic functions).
#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_vrl_v1_read(
    work: *const Scratch,
    dst: *mut u8,
    capacity: usize,
) -> usize {
    let output = unsafe { &(*work).output };
    if !output.is_empty() && output.len() <= capacity {
        unsafe { ptr::copy_nonoverlapping(output.as_ptr(), dst, output.len()) };
    }
    output.len()
}
