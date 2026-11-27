package main

import (
	"reflect"
	"testing"
)

func TestSplitFlags(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantFlags []string
		wantPos   []string
	}{
		{"flags first", []string{"--json", "c.pem"}, []string{"--json"}, []string{"c.pem"}},
		{"flags last", []string{"c.pem", "--json"}, []string{"--json"}, []string{"c.pem"}},
		{"value flag last", []string{"c.pem", "--warn-days", "14"}, []string{"--warn-days", "14"}, []string{"c.pem"}},
		{"value flag equals form", []string{"c.pem", "--warn-days=14"}, []string{"--warn-days=14"}, []string{"c.pem"}},
		{"stdin dash is positional", []string{"-", "--json"}, []string{"--json"}, []string{"-"}},
		{"double dash stops parsing", []string{"--json", "--", "--weird"}, []string{"--json"}, []string{"--weird"}},
		{"mixed", []string{"--json", "c.pem", "--warn-days", "7"}, []string{"--json", "--warn-days", "7"}, []string{"c.pem"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			flags, pos := splitFlags(c.args, map[string]bool{"warn-days": true})
			if !reflect.DeepEqual(flags, c.wantFlags) || !reflect.DeepEqual(pos, c.wantPos) {
				t.Fatalf("splitFlags(%v) = %v, %v; want %v, %v", c.args, flags, pos, c.wantFlags, c.wantPos)
			}
		})
	}
}
