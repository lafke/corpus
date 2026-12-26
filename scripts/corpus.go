// Command corpus runs development checks through the public product CLIs.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func command(args ...string) error {
	cmd := exec.Command("uv", append([]string{"run", "--locked", "corpus"}, args...)...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
func compare(a, b string, skip bool) error {
	files := func(dir string) (map[string][]byte, error) {
		all := map[string][]byte{}
		err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if skip && (d.Name() == "manifest.json" || d.Name() == "timing.json") {
				return nil
			}
			if d.IsDir() {
				all[path+"/"] = nil
				return nil
			}
			all[path], e = os.ReadFile(filepath.Join(dir, path))
			return e
		})
		return all, err
	}
	left, e := files(a)
	if e != nil {
		return e
	}
	right, e := files(b)
	if e != nil {
		return e
	}
	if len(left) != len(right) {
		return errors.New("different inventories")
	}
	for name, data := range left {
		if other, ok := right[name]; !ok || !bytes.Equal(other, data) {
			return fmt.Errorf("different output: %s", name)
		}
	}
	return nil
}
func smoke(dir string) error {
	path := func(n string) string { return filepath.Join(dir, n) }
	a, b, j, k := path("a"), path("b"), path("export-jsonl"), path("export-jsonl-b")
	gen := func(out string, extra ...string) error {
		return command(append([]string{"generate", "--out", out, "--limit", "24", "--shard-units", "8", "--seed", "1", "--quiet"}, extra...)...)
	}
	if e := gen(a); e != nil {
		return e
	}
	if e := gen(b, "--workers", "2"); e != nil {
		return e
	}
	for _, args := range [][]string{{"validate", a}, {"stats", a}, {"manifest", a}, {"export", a, "--out", j}, {"export", a, "--out", path("tree"), "--format", "tree"}, {"validate", j}, {"export", b, "--out", k}} {
		if e := command(args...); e != nil {
			return e
		}
	}
	if e := compare(a, b, true); e != nil {
		return e
	}
	if e := compare(j, k, false); e != nil {
		return e
	}
	var exit *exec.ExitError
	if e := gen(a); !errors.As(e, &exit) || exit.ExitCode() <= 0 {
		return errors.New("expected overwrite rejection")
	}
	if e := gen(path("never"), "--dry-run"); e != nil {
		return e
	}
	if _, e := os.Stat(path("never")); !os.IsNotExist(e) {
		return errors.New("dry run wrote files")
	}
	if e := command("generate", "--suite", "smoke", "--language", "all", "--limit", "4", "--out", path("all"), "--quiet"); e != nil {
		return e
	}
	langs, e := os.ReadDir(path("all"))
	if e != nil || len(langs) == 0 {
		return errors.New("missing language exports")
	}
	for _, lang := range langs {
		if e = command("validate", filepath.Join(path("all"), lang.Name())); e != nil {
			return e
		}
	}
	if e = command("iac", "generate", "--out", path("iac")); e != nil {
		return e
	}
	if e = command("iac", "validate", path("iac")); e != nil {
		return e
	}
	fmt.Println("smoke test passed")
	return nil
}
func samples(dir string) error {
	out := filepath.Join(dir, "corpus")
	if e := command("generate", "--suite", "samples/suite.toml", "--out", out, "--quiet"); e != nil {
		return e
	}
	files, e := os.ReadDir(filepath.Join(out, "shards"))
	if e != nil {
		return e
	}
	var buf bytes.Buffer
	for _, f := range files {
		if ok, _ := filepath.Match("shard-*.jsonl", f.Name()); ok {
			b, e := os.ReadFile(filepath.Join(out, "shards", f.Name()))
			if e != nil {
				return e
			}
			buf.Write(b)
		}
	}
	if buf.Len() == 0 {
		return errors.New("no samples")
	}
	if e = os.WriteFile("samples/cases.jsonl", buf.Bytes(), 0644); e != nil {
		return e
	}
	fmt.Printf("wrote samples/cases.jsonl (%d cases)\n", bytes.Count(buf.Bytes(), []byte("\n")))
	return nil
}
func inspect(binary, path string, timeout int) (any, any, []map[string]any) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "sast", ".", "--format", "json", "--offline", "--no-cache", "--no-progress", "--no-fail")
	cmd.Dir = path
	b, e := cmd.Output()
	findings := []map[string]any{}
	if ctx.Err() != nil {
		return nil, "timeout", findings
	}
	if e != nil && cmd.ProcessState == nil {
		return nil, "launch failed", findings
	}
	code := cmd.ProcessState.ExitCode()
	var report struct {
		Findings []struct {
			ID       any
			Location map[string]any
		}
	}
	if json.Unmarshal(b, &report) != nil {
		return code, "output is not JSON", findings
	}
	for _, f := range report.Findings {
		findings = append(findings, map[string]any{"rule": f.ID, "file": f.Location["file"], "line": f.Location["line"]})
	}
	return code, nil, findings
}
func outside(root, path string) bool {
	// Temporary directory roots can contain aliases such as /var on macOS.
	root, e := filepath.EvalSymlinks(root)
	if e != nil {
		return false
	}
	dest, e := filepath.Abs(path)
	if e != nil {
		return false
	}
	if info, err := os.Lstat(dest); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(dest))
	if e != nil {
		return false
	}
	rel, e := filepath.Rel(root, filepath.Join(parent, filepath.Base(dest)))
	return e == nil && !filepath.IsLocal(rel)
}
func observe(export string, args []string) error {
	flags := flag.NewFlagSet("observe", flag.ExitOnError)
	out := flags.String("out", "", "output JSONL")
	limit := flags.Int("limit", -1, "maximum cases")
	timeout := flags.Int("timeout", 120, "seconds per case")
	bin := flags.String("binary", "lafke", "CLI")
	flags.Parse(args)
	if *out == "" || flags.NArg() > 0 {
		return errors.New("expected --out file")
	}
	root, e := filepath.Abs(export)
	if e != nil {
		return e
	}
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		return e
	}
	if !outside(root, *out) {
		return errors.New("write the observations outside the export")
	}
	binary, e := exec.LookPath(*bin)
	if e != nil {
		return e
	}
	binary, e = filepath.Abs(binary)
	if e != nil {
		return e
	}
	cases := filepath.Join(root, "cases")
	entries, e := os.ReadDir(cases)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, _ := exec.CommandContext(ctx, binary, "--version").Output()
	version, _, _ := strings.Cut(strings.TrimSpace(string(v)), "\n")
	if version == "" {
		version = "unknown"
	}
	f, e := os.Create(*out)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(f)
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() || count == *limit {
			continue
		}
		exit, msg, findings := inspect(binary, filepath.Join(cases, entry.Name()), *timeout)
		if e = enc.Encode(map[string]any{"case": entry.Name(), "exit": exit, "error": msg, "findings": findings, "tool": "lafke sast", "tool_version": version}); e != nil {
			f.Close()
			return e
		}
		count++
	}
	if e = f.Close(); e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"observed": count, "tool_version": version})
}
func run(args []string) error {
	if len(args) > 1 && args[0] == "observe" {
		return observe(args[1], args[2:])
	}
	dir, e := os.MkdirTemp("", "corpus-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	if len(args) == 1 {
		switch args[0] {
		case "smoke":
			return smoke(dir)
		case "samples":
			return samples(dir)
		}
	}
	return errors.New("usage: corpus smoke | samples | observe EXPORT --out FILE")
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		if len(os.Args) > 1 && os.Args[1] == "observe" {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
