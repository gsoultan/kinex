// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Coverage-guided differential fuzzing against Go's regexp itself. The
//! input is a pattern and a haystack, split at the first 0xFE byte; Go runs
//! as a subprocess (tools/oracle, built on first use, or the binary named by
//! `KINEX_ORACLE`). kinex must accept exactly what Go accepts, with Go's
//! error text, the same group count, and the same submatch positions,
//! matches and replacements.
#![no_main]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use kinex::Regex;
use libfuzzer_sys::fuzz_target;

struct Go {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Go {
    fn start() -> Go {
        let bin = std::env::var_os("KINEX_ORACLE").map(PathBuf::from).unwrap_or_else(|| {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tools/oracle");
            let out = std::env::temp_dir().join(format!("kinex-fuzz-oracle-{}", std::process::id()));
            let ok = Command::new("go").args(["build", "-o"]).arg(&out).arg(".").current_dir(dir).status();
            assert!(ok.is_ok_and(|s| s.success()), "building tools/oracle needs Go");
            out
        });
        let mut child =
            Command::new(bin).arg("serve").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("oracle");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Go { _child: child, stdin, stdout }
    }

    fn ask(&mut self, q: &str) -> String {
        self.stdin.write_all(q.as_bytes()).expect("write");
        self.stdin.write_all(b"\n").expect("write");
        self.stdin.flush().expect("flush");
        let mut s = String::new();
        self.stdout.read_line(&mut s).expect("oracle reply");
        assert!(s.ends_with('\n'), "oracle died on {q:.200}");
        s.pop();
        s
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

fn ints(s: &str) -> Option<Vec<Option<usize>>> {
    (s != "nil").then(|| s.split(',').map(|x| x.parse::<usize>().ok()).collect())
}

fuzz_target!(|data: &[u8]| {
    static GO: OnceLock<Mutex<Go>> = OnceLock::new();
    let Some(cut) = data.iter().position(|&b| b == 0xFE) else { return };
    let (pat, hay) = (&data[..cut], &data[cut + 1..]);
    let Ok(pat) = std::str::from_utf8(pat) else { return };
    if pat.len() > 300 {
        return;
    }
    let mut go = GO.get_or_init(|| Mutex::new(Go::start())).lock().expect("oracle lock");

    let said = go.ask(&format!("C {}", hex(pat.as_bytes())));
    let re = match (said.split_once(' '), Regex::new(pat)) {
        (Some(("ok", n)), Ok(re)) => {
            assert_eq!(re.captures_len().to_string(), (n.parse::<usize>().expect("n") + 1).to_string(), "{pat:?}");
            re
        }
        (Some(("err", m)), Err(e)) => {
            assert_eq!(e.to_string().as_bytes(), unhex(m), "{pat:?}: error text differs");
            return;
        }
        (_, r) => panic!("{pat:?}: Go said {said}, kinex {:?}", r.map(|_| ()).map_err(|e| e.to_string())),
    };

    let want = ints(&go.ask(&format!("F {}", hex(hay))));
    let have = re.captures(hay).map(|c| c.slots().to_vec());
    assert_eq!(have, want, "{pat:?} captures {hay:?}");
    assert_eq!(re.find(hay).map(|m| vec![Some(m.start), Some(m.end)]), want.map(|w| w[..2].to_vec()), "{pat:?} find");

    let all = go.ask(&format!("A {}", hex(hay)));
    let want: Vec<Vec<Option<usize>>> =
        if all == "nil" { Vec::new() } else { all.split(';').map(|g| ints(g).expect("group")[..2].to_vec()).collect() };
    let have: Vec<Vec<Option<usize>>> = re.find_iter(hay).map(|m| vec![Some(m.start), Some(m.end)]).collect();
    assert_eq!(have, want, "{pat:?} find_iter {hay:?}");

    let tmpl: &[u8] = b"<$0|$1|${1}x|$name|$$>";
    let want = unhex(&go.ask(&format!("R {} {}", hex(hay), hex(tmpl))));
    assert_eq!(re.replace_all(hay, tmpl), want, "{pat:?} replace_all {hay:?}");
});
