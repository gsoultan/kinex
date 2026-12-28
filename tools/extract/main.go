// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

// Command extract collects, from a gwaf checkout, every regular expression
// gwaf compiles with a constant pattern and every string its tests and
// corpora feed it, for kinex's differential tests:
//
//	go run ./tools/extract ../gwaf patterns > tests/data/gwaf-patterns.txt
//	go run ./tools/extract ../gwaf inputs   > tests/data/gwaf-inputs.txt
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var regexCalls = map[string]bool{
	"rx.MustNew": true, "rx.New": true, "rx.NewNegated": true,
	"regexp.MustCompile": true, "regexp.Compile": true,
	"seclang.Regex": true, "seclang.RegexNegated": true,
}

func main() {
	root, mode := os.Args[1], os.Args[2]
	patterns := map[string]bool{}
	inputs := map[string]bool{}
	// Package-level string constants, per directory, for folding `a + sep`.
	consts := map[string]map[string]ast.Expr{}
	files := map[string][]*ast.File{}
	fset := token.NewFileSet()
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		switch {
		case strings.HasSuffix(path, ".go"):
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return nil
			}
			dir := filepath.Dir(path)
			files[dir] = append(files[dir], f)
			if consts[dir] == nil {
				consts[dir] = map[string]ast.Expr{}
			}
			for _, decl := range f.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
					continue
				}
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							consts[dir][n.Name] = vs.Values[i]
						}
					}
				}
			}
		case strings.HasSuffix(path, ".json") || strings.HasSuffix(path, ".jsonl"):
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			for _, line := range strings.Split(string(b), "\n") {
				collectJSON(line, inputs)
			}
			var v any
			if json.Unmarshal(b, &v) == nil {
				walkJSON(v, inputs)
			}
		}
		return nil
	})
	for dir, fs := range files {
		eval := func(e ast.Expr) (string, bool) { return fold(e, consts[dir], 0) }
		for _, f := range fs {
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if s, err := strconv.Unquote(x.Value); err == nil {
							addInput(inputs, s)
						}
					}
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok || len(x.Args) == 0 {
						return true
					}
					id, ok := sel.X.(*ast.Ident)
					if !ok || !regexCalls[id.Name+"."+sel.Sel.Name] {
						return true
					}
					if s, ok := eval(x.Args[0]); ok {
						patterns[s] = true
					}
				}
				return true
			})
		}
	}
	set := inputs
	if mode == "patterns" {
		set = patterns
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, k := range keys {
		fmt.Fprintln(w, strconv.Quote(k))
	}
}

func addInput(m map[string]bool, s string) {
	if len(s) > 0 && len(s) <= 8192 {
		m[s] = true
	}
}

func collectJSON(line string, m map[string]bool) {
	var v any
	if json.Unmarshal([]byte(line), &v) == nil {
		walkJSON(v, m)
	}
}

func walkJSON(v any, m map[string]bool) {
	switch x := v.(type) {
	case string:
		addInput(m, x)
	case []any:
		for _, e := range x {
			walkJSON(e, m)
		}
	case map[string]any:
		for _, e := range x {
			walkJSON(e, m)
		}
	}
}

// fold evaluates a string-constant expression: literals, + and package-level
// identifiers.
func fold(e ast.Expr, consts map[string]ast.Expr, depth int) (string, bool) {
	if depth > 32 {
		return "", false
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		v := constant.MakeFromLiteral(x.Value, x.Kind, 0)
		if v.Kind() != constant.String {
			return "", false
		}
		return constant.StringVal(v), true
	case *ast.ParenExpr:
		return fold(x.X, consts, depth+1)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		a, ok1 := fold(x.X, consts, depth+1)
		b, ok2 := fold(x.Y, consts, depth+1)
		return a + b, ok1 && ok2
	case *ast.Ident:
		if v, ok := consts[x.Name]; ok {
			return fold(v, consts, depth+1)
		}
	}
	return "", false
}
