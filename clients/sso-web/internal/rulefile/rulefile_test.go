package rulefile

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	defs, err := Parse([]byte("\ufeff# Rules\r\n" +
		"\n" +
		"staff    group=staff realm=office max_ttl=12h\r\n" +
		"admins   group=admins realm=office  # admins also\n" +
		"         max_ttl=24h\n" +
		"    # an indented comment is only a comment\n" +
		"\tmanual=yes\n" +
		"vpn-1 group=\"VPN # users\" realm=vpn max_ttl=30d # the quote holds the #\n" +
		"bare\n" +
		"tag group=a#b realm=x\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Def{
		{"staff", "group=staff realm=office max_ttl=12h", 3},
		{"admins", "group=admins realm=office max_ttl=24h manual=yes", 4},
		{"vpn-1", `group="VPN # users" realm=vpn max_ttl=30d`, 8},
		{"bare", "", 9},
		{"tag", "group=a#b realm=x", 10},
	}
	if len(defs) != len(want) {
		t.Fatalf("%+v", defs)
	}
	for i := range want {
		if defs[i] != want[i] {
			t.Errorf("rule %d: %+v, want %+v", i, defs[i], want[i])
		}
	}
	if defs, err := Parse([]byte("# nothing yet\n\n")); err != nil || len(defs) != 0 {
		t.Fatal(defs, err)
	}
}

func TestParseErrors(t *testing.T) {
	for in, want := range map[string]string{
		"  group=staff realm=office":                       "line 1: an indented line continues",
		"staff group=staff\nSTAFF realm=office":            "line 2: rule STAFF is already defined on line 1",
		"IPVALET_SSO_RULE_STAFF=group=staff":               "line 1: a rule starts with its name",
		"group=staff realm=office":                         "line 1: a rule starts with its name",
		"st@ff group=staff":                                `line 1: rule name "st@ff"`,
		"a\nb group=\"VPN users realm=vpn\n  max_ttl=1d\"": "line 2: a quoted value does not end on its line",
		"x group=\xff":                                     "not UTF-8",
		strings.Repeat("#", MaxSize+1):                     "larger than",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: %v, want %q", in, err, want)
		}
	}
	if _, err := Parse([]byte(strings.Repeat("n", 64) + " realm=x")); err != nil {
		t.Errorf("64-character name: %v", err)
	}
	if _, err := Parse([]byte(strings.Repeat("n", 65) + " realm=x")); err == nil {
		t.Error("65-character name accepted")
	}
}
