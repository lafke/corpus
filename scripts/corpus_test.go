package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEvidence(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if compare(a, b, false) != nil {
		t.Fatal("empty directories")
	}
	if e := os.WriteFile(filepath.Join(a, "timing.json"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	if compare(a, b, false) == nil || compare(a, b, true) != nil {
		t.Fatal("wrong exclusions")
	}
	if outside(a, filepath.Join(a, "out")) || !outside(a, filepath.Join(b, "out")) {
		t.Fatal("output containment")
	}
}

func TestOutputThroughAlias(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	alias := filepath.Join(other, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Skip(err)
	}
	if outside(alias, filepath.Join(root, "output")) || outside(root, filepath.Join(alias, "output")) || !outside(alias, filepath.Join(other, "output")) {
		t.Fatal("incorrect containment through symlink")
	}
}
