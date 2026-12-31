package main

import (
	"context"
	"reflect"
	"testing"
)

func TestIsHelp(t *testing.T) {
	for _, s := range []string{"-h", "--help", "help"} {
		if !isHelp(s) {
			t.Errorf("isHelp(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "version", "--version", "h", "-help"} {
		if isHelp(s) {
			t.Errorf("isHelp(%q) = true, want false", s)
		}
	}
}

func TestIsBoolFlagName(t *testing.T) {
	for _, f := range []string{
		"--dry-run", "--commit", "--auto", "--yes", "--pr-mode", "--push-branch",
		"--resume", "--github-release", "--with-modules", "--draft", "--prerelease",
		"--skip-preflight", "--skip-smoke", "--check-docs", "--list", "--push",
		"--help", "-h",
	} {
		if !isBoolFlagName(f) {
			t.Errorf("isBoolFlagName(%q) = false, want true", f)
		}
	}
	for _, f := range []string{"--bump", "--from", "--mod", "--rev", "--version", "--fuzztime", "--branch"} {
		if isBoolFlagName(f) {
			t.Errorf("isBoolFlagName(%q) = true, want false", f)
		}
	}
}

func TestReorderFlags(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "flags after positional",
			in:   []string{"v0.1.0", "--bump", "patch"},
			want: []string{"--bump", "patch", "v0.1.0"},
		},
		{
			name: "equals flag after positional",
			in:   []string{"v0.1.0", "--bump=minor", "--dry-run"},
			want: []string{"--bump=minor", "--dry-run", "v0.1.0"},
		},
		{
			name: "bool flag before positional",
			in:   []string{"--dry-run", "v0.1.0"},
			want: []string{"--dry-run", "v0.1.0"},
		},
		{
			name: "double dash stops reordering",
			in:   []string{"pos1", "--", "pos2", "--bump", "major"},
			want: []string{"pos1", "--", "pos2", "--bump", "major"},
		},
		{
			name: "value flag before positional",
			in:   []string{"--bump", "patch", "v0.2.0"},
			want: []string{"--bump", "patch", "v0.2.0"},
		},
		{
			name: "empty args",
			in:   nil,
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reorderFlags(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("reorderFlags(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestRun_UsageAndUnknown(t *testing.T) {
	ctx := context.Background()

	for _, args := range [][]string{nil, {"--help"}, {"-h"}, {"help"}} {
		code, err := run(ctx, args)
		if code != 0 || err != nil {
			t.Fatalf("run(%v) = (%d, %v), want (0, nil)", args, code, err)
		}
	}

	code, err := run(ctx, []string{"unknown-group"})
	if code != 2 || err == nil {
		t.Fatalf("run(unknown-group) = (%d, %v), want (2, non-nil)", code, err)
	}
}

func TestRun_GroupHelpAndUnknownSubcommands(t *testing.T) {
	ctx := context.Background()
	groups := []string{"version", "changelog", "tag", "check", "release"}

	for _, g := range groups {
		t.Run(g+"/help", func(t *testing.T) {
			for _, sub := range [][]string{{g}, {g, "--help"}} {
				code, err := run(ctx, sub)
				if code != 0 || err != nil {
					t.Fatalf("run(%v) = (%d, %v), want (0, nil)", sub, code, err)
				}
			}
		})
		t.Run(g+"/unknown-sub", func(t *testing.T) {
			code, err := run(ctx, []string{g, "bogus"})
			if code != 2 || err == nil {
				t.Fatalf("run(%s bogus) = (%d, %v), want (2, non-nil)", g, code, err)
			}
		})
	}
}

func TestRun_ReadOnlyLiveCommands(t *testing.T) {
	ctx := context.Background()
	commands := [][]string{
		{"version", "show"},
		{"version", "next", "--bump", "patch"},
		{"tag", "list"},
		{"check", "changelog"},
		{"check", "fuzz", "--list"},
		{"release", "notes", "--with-modules", "v0.1.0"},
	}
	for _, args := range commands {
		t.Run(args[0]+"/"+args[1], func(t *testing.T) {
			code, err := run(ctx, args)
			if code != 0 || err != nil {
				t.Fatalf("run(%v) = (%d, %v), want (0, nil)", args, code, err)
			}
		})
	}
}
