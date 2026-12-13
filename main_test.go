package main

import "testing"

func TestProperties(t *testing.T) {
	if parseProperties("A=x\nB=y\n")["B"] != "y" {
		t.Fatal("trailing newline")
	}
}
func TestUserScope(t *testing.T) {
	u := Unit{Active: "active", Properties: map[string]string{"NoNewPrivileges": "no"}}
	for _, f := range assess(u, "user") {
		if f.Code == "PRIVILEGE" {
			t.Fatal(f)
		}
	}
}
func TestRedaction(t *testing.T) {
	u := Unit{Properties: map[string]string{"Environment": "secret"}, Journal: []JournalEntry{{Message: "secret"}}, Processes: []Process{{Command: "secret"}}}
	redact(&u)
	if u.Properties["Environment"] != "[redacted]" || u.Journal[0].Message != "[redacted]" || u.Processes[0].Command != "" {
		t.Fatal(u)
	}
}
func TestDiff(t *testing.T) {
	a := Report{Units: []Unit{{Name: "a.service", Configuration: []ConfigFile{{Path: "old"}}}}}
	b := Report{Units: []Unit{{Name: "a.service", Configuration: []ConfigFile{{Path: "new"}}}}}
	if len(compare(a, b).Changes) != 2 {
		t.Fatal(compare(a, b))
	}
}
