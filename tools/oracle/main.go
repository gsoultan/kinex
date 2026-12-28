// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

// Command oracle is Go's regexp, answering kinex's differential tests.
//
//	oracle serve          answer queries on stdin (see serve)
//	oracle crs-patterns   print every @rx pattern of the OWASP CRS, quoted
//	oracle crs-inputs     print the payloads of the CRS regression tests, quoted
//	oracle bench P I      time Go's regexp: FindIndex of each pattern in P
//	                      over every input in I, one line per pattern
//
// Patterns and inputs are Go-quoted strings, one per line.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/corazawaf/coraza-coreruleset/v4"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: oracle serve|crs-patterns|crs-inputs|bench")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		serve()
	case "crs-patterns":
		crsPatterns()
	case "crs-inputs":
		crsInputs()
	case "bench":
		bench(os.Args[2], os.Args[3])
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

// serve answers one query per line:
//
//	C <hex pattern>        compile         -> "ok <groups>" | "err <hex message>"
//	L 0|1                  set Longest     -> "ok"
//	M <hex input>          Match           -> "1" | "0"
//	F <hex input>          FindSubmatchIndex -> "nil" | "a,b,c,d,..."
//	A <hex input>          FindAllSubmatchIndex -> "nil" | groups joined by ";"
//	R <hex src> <hex tmpl> ReplaceAll      -> hex result
func serve() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 64<<20)
	out := bufio.NewWriter(os.Stdout)
	var re *regexp.Regexp
	for in.Scan() {
		line := in.Text()
		cmd, arg, _ := strings.Cut(line, " ")
		switch cmd {
		case "C":
			p, _ := hex.DecodeString(arg)
			var err error
			re, err = regexp.Compile(string(p))
			if err != nil {
				fmt.Fprintf(out, "err %x\n", err.Error())
			} else {
				fmt.Fprintf(out, "ok %d\n", re.NumSubexp())
			}
		case "L":
			re.Longest()
			if arg == "0" {
				// Longest cannot be undone; recompile.
				re = regexp.MustCompile(re.String())
			}
			fmt.Fprintln(out, "ok")
		case "M":
			b, _ := hex.DecodeString(arg)
			if re.Match(b) {
				fmt.Fprintln(out, "1")
			} else {
				fmt.Fprintln(out, "0")
			}
		case "F":
			b, _ := hex.DecodeString(arg)
			fmt.Fprintln(out, ints(re.FindSubmatchIndex(b)))
		case "A":
			b, _ := hex.DecodeString(arg)
			all := re.FindAllSubmatchIndex(b, -1)
			if all == nil {
				fmt.Fprintln(out, "nil")
			} else {
				parts := make([]string, len(all))
				for i, m := range all {
					parts[i] = ints(m)
				}
				fmt.Fprintln(out, strings.Join(parts, ";"))
			}
		case "R":
			a, t, _ := strings.Cut(arg, " ")
			src, _ := hex.DecodeString(a)
			tmpl, _ := hex.DecodeString(t)
			fmt.Fprintf(out, "%x\n", re.ReplaceAll(src, tmpl))
		default:
			fmt.Fprintln(out, "bad")
		}
		out.Flush()
	}
}

func ints(m []int) string {
	if m == nil {
		return "nil"
	}
	s := make([]string, len(m))
	for i, v := range m {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}

func crsDir() string {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/corazawaf/coraza-coreruleset/v4").Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go list:", err)
		os.Exit(1)
	}
	return strings.TrimSpace(string(out))
}

var rxOp = regexp.MustCompile(`"@rx ((?:[^"\\]|\\.)*)"`)

func crsPatterns() {
	seen := map[string]bool{}
	dir := filepath.Join(crsDir(), "rules")
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".conf") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Rules continue across lines ending in a backslash.
		text := strings.ReplaceAll(string(b), "\\\n", "")
		for _, m := range rxOp.FindAllStringSubmatch(text, -1) {
			p := strings.ReplaceAll(m[1], `\"`, `"`)
			if !seen[p] {
				seen[p] = true
				fmt.Println(strconv.Quote(p))
			}
		}
		return nil
	})
}

var payload = regexp.MustCompile(`^\s*(?:uri|data|value|User-Agent|Referer|Cookie|Content-Type):\s*(.*)$`)

func crsInputs() {
	seen := map[string]bool{}
	dir := filepath.Join(crsDir(), "tests")
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			m := payload.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			v := strings.TrimSpace(m[1])
			if u, err := strconv.Unquote(v); err == nil {
				v = u
			} else {
				v = strings.Trim(v, `'"`)
			}
			if v != "" && !seen[v] {
				seen[v] = true
				fmt.Println(strconv.Quote(v))
			}
		}
		return nil
	})
}

func readQuoted(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		s, err := strconv.Unquote(sc.Text())
		if err == nil {
			out = append(out, s)
		}
	}
	return out
}

// bench prints, for each pattern, the nanoseconds one FindIndex over every
// input takes in total, measured by testing.Benchmark.
func bench(patternsFile, inputsFile string) {
	patterns := readQuoted(patternsFile)
	inputs := readQuoted(inputsFile)
	bin := make([][]byte, len(inputs))
	total := 0
	for i, s := range inputs {
		bin[i] = []byte(s)
		total += len(s)
	}
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			fmt.Printf("%s\terr\n", strconv.Quote(p))
			continue
		}
		start := time.Now()
		r := testing.Benchmark(func(b *testing.B) {
			for b.Loop() {
				for _, in := range bin {
					re.FindIndex(in)
				}
			}
		})
		_ = start
		fmt.Printf("%s\t%d\n", strconv.Quote(p), r.NsPerOp())
	}
}
