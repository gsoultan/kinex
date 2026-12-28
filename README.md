# kinex

A regular-expression engine for Rust with the semantics of Go's `regexp`
(RE2 syntax), built for a WAF: [gwaf](https://github.com/gsoultan/gwaf)'s
Rust port runs every rule through it, over hostile input, on every request.

- **Go's answers, exactly.** Same syntax, same errors (message included),
  same leftmost-first matches and groups, same `\d \w \s \b` (ASCII), same
  Unicode tables (17.0.0), same handling of invalid UTF-8. Checked against
  Go itself on every pattern gwaf compiles, every `@rx` pattern of the
  OWASP Core Rule Set, RE2's own test suite, and random patterns.
- **Linear time.** No backtracking: a lazy DFA, with a Pike VM for groups
  and as a fallback. `(a|aa)*b` over a megabyte is a megabyte of work.
- **Metered.** Every search can be given `Fuel`; it stops with `OutOfFuel`
  instead of exceeding it, so a WAF's per-request budget is enforceable.
- **No allocation after warm-up.** Searches with an explicit `Cache`
  allocate nothing once the cache has seen its workload.
- **Bounded memory.** A cache's DFA never grows past its limit (512 KiB by
  default); when a pattern needs more, the cache resets or the search falls
  back to the Pike VM.
- **No panics, no `unsafe`, no dependencies.**

```rust
use kinex::{Fuel, Regex};

let re = Regex::new(r"(?i)\bunion\s+select\b").unwrap();
assert_eq!(re.find(b"id=1 UNION  SELECT password").unwrap().range(), 5..18);

// The WAF form: an explicit cache (one per thread) and a work budget.
let mut cache = re.create_cache();
let mut fuel = Fuel::new(1 << 20);
let hit = re.is_match_with(&mut cache, b"q=1 union select 2", &mut fuel);
assert_eq!(hit, Ok(true));
```

The convenience methods (`is_match`, `find`, `captures`, `find_iter`,
`replace_all`) keep a cache inside the `Regex`; a `Regex` is `Send + Sync`
and cheap to clone.

## Performance

Each pattern searched over each input in turn, as a WAF does for each rule
over each request field, against Go 1.27.5's `regexp` (`FindIndex`) on the
same machine (4-core Xeon @ 2.1 GHz):

| Corpus | Patterns × inputs | kinex | Go | Overall | Median per pattern | Slower than Go |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| gwaf's rules | 67 × 32,701 (1.4 MB) | 81.5 ms | 1,791 ms | **22.0x** | 12.9x | 0 of 67 |
| OWASP CRS 4.25 `@rx` | 274 × 3,469 (0.26 MB) | 75.2 ms | 4,779 ms | **63.5x** | 26.1x | 0 of 274 |

Per-pattern tables are in [BENCHMARKS.md](BENCHMARKS.md). Where a pattern is
a literal or begins with one, Go already uses an assembly substring search
and both engines spend most of their time on the call itself; kinex is 1.1x
to 3x faster there. Everywhere Go has to run its NFA or backtracker, kinex's
DFA is 10x to 400x faster.

Against the [regex](https://crates.io/crates/regex) crate, which uses SIMD
substring search with runtime CPU detection and is not bound to Go's
semantics, kinex is currently slower on most patterns (median 0.7x to 0.8x).

Run it yourself:

```sh
cargo build --release -p kinex-bench
cd tools/oracle && go build -o ../../target/oracle . && cd ../..
(cd tools/oracle && ../../target/oracle bench ../../tests/data/gwaf-patterns.txt ../../tests/data/gwaf-inputs.txt) > go.tsv
target/release/kinex-bench tests/data/gwaf-patterns.txt tests/data/gwaf-inputs.txt go.tsv
```

## Differences from Go

- A literal prefix containing U+FFFD: Go's prefix scan uses `bytes.Index`
  on the UTF-8 encoding and so misses an invalid byte that the rest of its
  engine would match as U+FFFD. kinex matches it either way.
- `\C` (any byte) is rejected, as Go rejects it.

## Tests

`cargo test --release` needs Go (the oracle) and `bzip2` (RE2's exhaustive
suite). It runs:

| Test | What it proves |
| :--- | :--- |
| `re2_suite` | RE2's search and exhaustive suites, 5.7 million cases, in all four of Go's modes |
| `differential` | Compile errors, groups, `find_iter` and `replace_all` identical to Go on gwaf's and the CRS's patterns over 35,000 inputs, plus 6,000 random patterns over random bytes |
| `alloc` | No heap allocation after warm-up, counted with a global allocator, for 219 regexes |
| `bounds` | Linear time on patterns that make backtracking engines explode, fuel bounds every search, the DFA cache stays under its limit, no panic on 200,000 random patterns |

## License

MIT. RE2's test data in `tests/data` is BSD-3-Clause; see
[tests/data/README.md](tests/data/README.md).
