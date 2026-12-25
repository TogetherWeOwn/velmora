pub mod attest;
pub mod compare;
pub mod json;
pub mod parse;
pub mod pg;
pub mod pg_wire;
pub mod types;

use crate::compare::{compare, exit_code_for};
use crate::parse::{
    parse_header_line, read_first_nonempty_line, read_ledger, read_offsite, read_records,
};
use crate::pg::{decode_catalogue, fetch_raw_buffers, pg_settings, PgRawBuffers};
use crate::types::{
    fail, require, Failure, FORMAT, OFFSITE_FORMAT, RECORDS_FORMAT_1, RECORDS_FORMAT_2,
};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::ser::{PrettyFormatter, Serializer};
use std::fs::File;
use std::io::{self, Write};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub struct CliArgs {
    pub pg_env: PathBuf,
    pub ledger: PathBuf,
    pub records: PathBuf,
    pub offsite: Option<PathBuf>,
    /// The launcher's nonce: the report then ends with its attestation line.
    pub attest: Option<String>,
}

pub enum ParseCli {
    Run(CliArgs),
    Help,
    Error(String),
}

pub fn parse_cli(args: &[String]) -> ParseCli {
    let mut pg_env: Option<PathBuf> = None;
    let mut ledger: Option<PathBuf> = None;
    let mut records: Option<PathBuf> = None;
    let mut offsite: Option<PathBuf> = None;
    let mut attest: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            return ParseCli::Help;
        }
        let (flag, inline_val) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg, None),
        };
        let next_val = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = inline_val {
                Ok(v.to_owned())
            } else {
                *i += 1;
                args.get(*i)
                    .cloned()
                    .ok_or_else(|| format!("argument {flag}: expected one argument"))
            }
        };
        match flag {
            "--pg-env" => match next_val(&mut i) {
                Ok(v) => pg_env = Some(PathBuf::from(v)),
                Err(e) => return ParseCli::Error(e),
            },
            "--ledger" => match next_val(&mut i) {
                Ok(v) => ledger = Some(PathBuf::from(v)),
                Err(e) => return ParseCli::Error(e),
            },
            "--records" => match next_val(&mut i) {
                Ok(v) => records = Some(PathBuf::from(v)),
                Err(e) => return ParseCli::Error(e),
            },
            "--offsite" => match next_val(&mut i) {
                Ok(v) => offsite = Some(PathBuf::from(v)),
                Err(e) => return ParseCli::Error(e),
            },
            "--attest" => match next_val(&mut i) {
                Ok(v) => attest = Some(v),
                Err(e) => return ParseCli::Error(e),
            },
            _ => return ParseCli::Error(format!("unrecognized arguments: {flag}")),
        }
        i += 1;
    }
    let mut missing = Vec::new();
    if pg_env.is_none() {
        missing.push("--pg-env");
    }
    if ledger.is_none() {
        missing.push("--ledger");
    }
    if records.is_none() {
        missing.push("--records");
    }
    if !missing.is_empty() {
        return ParseCli::Error(format!(
            "the following arguments are required: {}",
            missing.join(", ")
        ));
    }
    ParseCli::Run(CliArgs {
        pg_env: pg_env.unwrap_or_default(),
        ledger: ledger.unwrap_or_default(),
        records: records.unwrap_or_default(),
        offsite,
        attest,
    })
}

fn read_header_line_regular(path: &Path, label: &str) -> Result<Option<(Vec<u8>, u64)>, Failure> {
    let f = File::open(path).map_err(|_| fail(format!("{label} file cannot be read")))?;
    let meta = f
        .metadata()
        .map_err(|_| fail(format!("{label} file cannot be read")))?;
    if !meta.is_file() {
        return Ok(None);
    }
    let size = meta.len();
    let mut reader = io::BufReader::new(f);
    let mut line = Vec::new();
    let mut scanned = 0usize;
    loop {
        line.clear();
        let n = io::BufRead::read_until(&mut reader, b'\n', &mut line)
            .map_err(|_| fail(format!("{label} file cannot be read")))?;
        if n == 0 {
            return Ok(Some((Vec::new(), size)));
        }
        scanned += n;
        if read_first_nonempty_line(&line)?.is_some() {
            return Ok(Some((line, size)));
        }
        if scanned > 64 * 1024 {
            return Ok(None);
        }
    }
}

#[cfg(unix)]
fn read_file_bytes(path: &Path, label: &str) -> Result<Vec<u8>, Failure> {
    use std::os::unix::fs::FileExt;
    let f = File::open(path).map_err(|_| fail(format!("{label} file cannot be read")))?;
    let meta = f
        .metadata()
        .map_err(|_| fail(format!("{label} file cannot be read")))?;
    let len = meta.len() as usize;
    if !meta.is_file() || len < 2 * 1024 * 1024 {
        return std::fs::read(path).map_err(|_| fail(format!("{label} file cannot be read")));
    }
    // calloc backs large Vec allocations lazily, so parallel read_at faults pages across cores.
    let mut buf = vec![0u8; len];
    let chunk_size = (len / rayon::current_num_threads().max(1)).clamp(512 * 1024, 4 * 1024 * 1024);
    buf.par_chunks_mut(chunk_size)
        .enumerate()
        .try_for_each(|(idx, dst)| {
            let mut off = (idx * chunk_size) as u64;
            let mut done = 0usize;
            while done < dst.len() {
                match f.read_at(&mut dst[done..], off) {
                    Ok(0) => return Err(fail(format!("{label} file cannot be read"))),
                    Ok(n) => {
                        done += n;
                        off += n as u64;
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(fail(format!("{label} file cannot be read"))),
                }
            }
            Ok(())
        })?;
    Ok(buf)
}

#[cfg(not(unix))]
fn read_file_bytes(path: &Path, label: &str) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|_| fail(format!("{label} file cannot be read")))
}

fn check_headers_prefix(args: &CliArgs) -> Result<bool, Failure> {
    let Some((l_pre, l_sz)) = read_header_line_regular(&args.ledger, "ledger")? else {
        return Ok(false);
    };
    let Some((r_pre, r_sz)) = read_header_line_regular(&args.records, "records")? else {
        return Ok(false);
    };
    let l_line = read_first_nonempty_line(&l_pre)?
        .ok_or_else(|| fail("ledger is empty or has no closing count row"))?;
    let (_, cutoff) = parse_header_line(l_line, &[FORMAT], "ledger")?;
    let r_line = read_first_nonempty_line(&r_pre)?
        .ok_or_else(|| fail("records listing is empty or has no closing count row"))?;
    let (_, r_cutoff) =
        parse_header_line(r_line, &[RECORDS_FORMAT_1, RECORDS_FORMAT_2], "records")?;
    let o_cutoff = if let Some(ref op) = args.offsite {
        let Some((o_pre, _)) = read_header_line_regular(op, "off-site")? else {
            return Ok(l_sz + r_sz >= 512 * 1024);
        };
        let o_line = read_first_nonempty_line(&o_pre)?
            .ok_or_else(|| fail("off-site listing is empty or has no closing count row"))?;
        let (_, oc) = parse_header_line(o_line, &[OFFSITE_FORMAT], "off-site")?;
        oc
    } else {
        r_cutoff
    };
    require(
        r_cutoff.min(o_cutoff) >= cutoff,
        "a records listing is older than the ledger: recovery state unknown",
    )?;
    Ok(l_sz + r_sz >= 512 * 1024)
}

fn format_report(val: &serde_json::Value) -> Result<String, Failure> {
    let mut out = Vec::with_capacity(4096);
    let formatter = PrettyFormatter::with_indent(b" ");
    let mut ser = Serializer::with_formatter(&mut out, formatter);
    val.serialize(&mut ser)
        .map_err(|_| fail("failed to serialize report"))?;
    out.push(b'\n');
    String::from_utf8(out).map_err(|_| fail("invalid utf8 in report"))
}

pub fn run_verify(args: &CliArgs) -> Result<(i32, String), Failure> {
    run_verify_inner(args, false)
}

/// Python's byte totals have no limit. A total past i64 is refused here: wrapped, it could look right.
fn run_verify_inner(args: &CliArgs, leak_on_ok: bool) -> Result<(i32, String), Failure> {
    let run = catch_unwind(AssertUnwindSafe(|| compare_all(args, leak_on_ok)));
    run.unwrap_or_else(|panic| {
        let text = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str));
        // The wording of rustc for the overflow checks that Cargo.toml turns on for this crate.
        if text.is_some_and(|t| t.ends_with(" with overflow")) {
            return Err(fail("a total is past the native range"));
        }
        resume_unwind(panic)
    })
}

fn compare_all(args: &CliArgs, leak_on_ok: bool) -> Result<(i32, String), Failure> {
    let pg_cfg = pg_settings(&args.pg_env, "kofra_ro")?;
    let use_parallel_pg = check_headers_prefix(args)?;

    let pg_raw_cell: OnceLock<PgRawBuffers> = OnceLock::new();
    let ledger_cell: OnceLock<Vec<u8>> = OnceLock::new();
    let records_cell: OnceLock<Vec<u8>> = OnceLock::new();
    let offsite_cell: OnceLock<Option<Vec<u8>>> = OnceLock::new();

    let (actual_res, files_res) = std::thread::scope(|s| {
        let pg_h = s.spawn(|| {
            let raw = fetch_raw_buffers(&pg_cfg, use_parallel_pg)?;
            let _ = pg_raw_cell.set(raw);
            let raw_ref = pg_raw_cell
                .get()
                .ok_or_else(|| fail("catalogue read failed"))?;
            decode_catalogue(raw_ref)
        });

        let (l_res, (r_res, o_res)) = rayon::join(
            || {
                let b = read_file_bytes(&args.ledger, "ledger")?;
                let _ = ledger_cell.set(b);
                let slice = ledger_cell
                    .get()
                    .ok_or_else(|| fail("ledger file cannot be read"))?;
                read_ledger(slice)
            },
            || {
                rayon::join(
                    || {
                        let b = read_file_bytes(&args.records, "records")?;
                        let _ = records_cell.set(b);
                        let slice = records_cell
                            .get()
                            .ok_or_else(|| fail("records file cannot be read"))?;
                        read_records(slice)
                    },
                    || match args.offsite {
                        Some(ref p) => {
                            let b = read_file_bytes(p, "off-site")?;
                            let _ = offsite_cell.set(Some(b));
                            let slice = offsite_cell
                                .get()
                                .and_then(|o| o.as_deref())
                                .ok_or_else(|| fail("off-site file cannot be read"))?;
                            read_offsite(slice).map(Some)
                        }
                        None => {
                            let _ = offsite_cell.set(None);
                            Ok(None)
                        }
                    },
                )
            },
        );

        let actual = pg_h
            .join()
            .unwrap_or_else(|_| Err(fail("catalogue read failed (worker panic)")));
        (actual, (l_res, r_res, o_res))
    });

    let (expected, cutoff) = files_res.0?;
    let (records, records_cutoff) = files_res.1?;
    let (offsite, offsite_cutoff) = match files_res.2? {
        Some((set, c)) => (Some(set), c),
        None => (None, records_cutoff),
    };
    require(
        records_cutoff.min(offsite_cutoff) >= cutoff,
        "a records listing is older than the ledger: recovery state unknown",
    )?;
    let actual = actual_res?;

    let (result, report) = compare(&expected, &actual, &records, offsite.as_ref());
    let text = format_report(&report)?;
    let code = exit_code_for(&result);

    if leak_on_ok {
        std::mem::forget((expected, actual, records, offsite));
        std::mem::forget((pg_raw_cell, ledger_cell, records_cell, offsite_cell));
    }
    Ok((code, text))
}

pub fn run_cli() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let prog = args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("velmora-inventory");
    if let [_, flag, nonce] = args.as_slice() {
        if flag == "--identify" {
            let mut stdout = io::stdout().lock();
            let line = attest::identity(nonce);
            let written = stdout.write_all(line.as_bytes());
            return i32::from(written.and_then(|()| stdout.flush()).is_err());
        }
    }
    let parsed = match parse_cli(&args) {
        ParseCli::Run(a) => a,
        ParseCli::Help => {
            println!("usage: {prog} --pg-env FILE --ledger FILE --records FILE [--offsite FILE]");
            return 0;
        }
        ParseCli::Error(msg) => {
            eprintln!("{prog}: error: {msg}");
            return 2;
        }
    };
    match run_verify_inner(&parsed, true) {
        Ok((code, mut text)) => {
            if let Some(nonce) = &parsed.attest {
                text += &attest::attestation(nonce, code, &text);
            }
            let mut stdout = io::stdout().lock();
            if stdout.write_all(text.as_bytes()).is_err() || stdout.flush().is_err() {
                return 1;
            }
            code
        }
        Err(e) => {
            eprintln!("{prog}: {e}");
            1
        }
    }
}
