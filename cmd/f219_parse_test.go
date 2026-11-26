// Tests for Feature #219 — parseRegistryAuth (spec "CLI — cli/cmd/harden.go", L2, L3).
//
// Package cmd (not cmd_test) because parseRegistryAuth is unexported.
//
// FAIL before implementation: parseRegistryAuth does not exist (compile error).
package cmd

import (
	"reflect"
	"strings"
	"testing"
)

func TestF219_ParseRegistryAuth_Valid(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []registryAuthEntry
	}{
		{"empty", "", nil},
		{"spaces only", "  \t ", nil},
		{"newlines only", "\n\n", nil},
		{"one", "ghcr.io=me:tok1", []registryAuthEntry{{"ghcr.io", "me", "tok1"}}},
		{"two spaces", "ghcr.io=me:tok1 quay.io=bot+x:a:b=c", []registryAuthEntry{
			{"ghcr.io", "me", "tok1"}, {"quay.io", "bot+x", "a:b=c"}}},
		{"two newlines", "ghcr.io=me:tok1\nquay.io=bot+x:a:b=c", []registryAuthEntry{
			{"ghcr.io", "me", "tok1"}, {"quay.io", "bot+x", "a:b=c"}}},
		{"surrounding blanks", "  ghcr.io=me:tok1 \n\t", []registryAuthEntry{{"ghcr.io", "me", "tok1"}}},
		{"first equals splits host", "ghcr.io=a=b:c", []registryAuthEntry{{"ghcr.io", "a=b", "c"}}},
		{"first colon splits user", "ghcr.io=u:p:q:r", []registryAuthEntry{{"ghcr.io", "u", "p:q:r"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseRegistryAuth(c.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(c.want) == 0 {
				if got != nil {
					t.Errorf("got %#v, want nil", got)
				}
				return
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %#v, want %#v", got, c.want)
			}
		})
	}
}

func TestF219_ParseRegistryAuth_Malformed(t *testing.T) {
	cases := []struct {
		in string
		n  string
	}{
		{"ghcr.io", "1"},
		{"ghcr.io=tok", "1"},
		{"=me:tok", "1"},
		{"ghcr.io=:tok", "1"},
		{"ghcr.io=me:", "1"},
		{"a.io=u:p b.io", "2"},
		{"a.io=u:p b.io=u:p c.io=:x", "3"},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			got, err := parseRegistryAuth(c.in)
			if err == nil {
				t.Fatalf("want error, got %#v", got)
			}
			want := "RIVEX_REGISTRY_AUTH entry " + c.n + " is malformed; expected host=username:secret"
			if err.Error() != want {
				t.Errorf("error = %q, want %q", err.Error(), want)
			}
			if got != nil {
				t.Errorf("want nil entries on error, got %#v", got)
			}
			if strings.Contains(err.Error(), "tok") && c.in != "" && strings.Contains(c.in, "SECRET") {
				t.Error("error leaks the value")
			}
		})
	}
}

func TestF219_RegistryAuthEntryJSONTags(t *testing.T) {
	e := registryAuthEntry{Host: "h", Username: "u", Secret: "s"}
	if e.Host != "h" || e.Username != "u" || e.Secret != "s" {
		t.Fatal("fields not assignable")
	}
	ty := reflect.TypeOf(e)
	for field, tag := range map[string]string{"Host": "host", "Username": "username", "Secret": "secret"} {
		f, ok := ty.FieldByName(field)
		if !ok || f.Tag.Get("json") != tag {
			t.Errorf("field %s json tag = %q, want %q", field, f.Tag.Get("json"), tag)
		}
	}
	rf, ok := reflect.TypeOf(hardenRequest{}).FieldByName("RegistryAuth")
	if !ok || rf.Tag.Get("json") != "registry_auth,omitempty" {
		t.Errorf("hardenRequest.RegistryAuth json tag = %q, want registry_auth,omitempty", rf.Tag.Get("json"))
	}
}
