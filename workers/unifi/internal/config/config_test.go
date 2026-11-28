package config

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const key = "ipv_aaaaaaaaaaaaaaaa_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func load(env map[string]string, files map[string]string) (Config, error) {
	return Load(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}, func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no such file")
	}, func() []string {
		var out []string
		for k, v := range env {
			out = append(out, k+"="+v)
		}
		return out
	}, func() (string, error) { return "host-1", nil })
}

func base() map[string]string {
	return map[string]string{
		"IPVALET_UNIFI_API_URL":        "http://api:8080/",
		"IPVALET_UNIFI_API_KEY":        key,
		"IPVALET_UNIFI_CONTROLLER_URL": "https://192.168.1.1/proxy/network/integration",
		"IPVALET_UNIFI_CONTROLLER_KEY": "unifi-key",
		"IPVALET_UNIFI_RULE_B":         "realm=home family=ipv4 ipv4_list=b4",
		"IPVALET_UNIFI_RULE_A":         "realm=home group=staff ipv4_list=a4 ipv6_list=a6",
	}
}

func TestDefaults(t *testing.T) {
	c, err := load(base(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.APIURL.String() != "http://api:8080" || c.Site != "Default" || !c.VerifyTLS || !c.CreateLists ||
		c.Floor.MinV4 != 24 || c.Floor.MinV6 != 48 || c.SyncInterval != time.Minute || c.Timeout != 15*time.Second ||
		c.DataDir != "/data" || c.HealthAddr != "127.0.0.1:8093" || c.Instance != "host-1" {
		t.Fatalf("%+v", c)
	}
	if len(c.Rules) != 2 || c.Rules[0].Name != "A" || c.Rules[1].Name != "B" {
		t.Fatalf("rules %+v", c.Rules)
	}
}

func TestSecretsFromFiles(t *testing.T) {
	env := base()
	delete(env, "IPVALET_UNIFI_API_KEY")
	delete(env, "IPVALET_UNIFI_CONTROLLER_KEY")
	env["IPVALET_UNIFI_API_KEY_FILE"] = "/run/secrets/worker"
	env["IPVALET_UNIFI_CONTROLLER_KEY_FILE"] = "/run/secrets/unifi"
	c, err := load(env, map[string]string{"/run/secrets/worker": key + "\n", "/run/secrets/unifi": "k\n"})
	if err != nil || c.APIKey != key || c.ControllerKey != "k" {
		t.Fatalf("%q %q %v", c.APIKey, c.ControllerKey, err)
	}
}

func TestInvalid(t *testing.T) {
	for name, tc := range map[string]struct {
		set  map[string]string
		drop []string
		want string
	}{
		"no api url":   {drop: []string{"IPVALET_UNIFI_API_URL"}, want: "IPVALET_UNIFI_API_URL: required"},
		"bad key":      {set: map[string]string{"IPVALET_UNIFI_API_KEY": "nope"}, want: "worker key"},
		"no unifi key": {drop: []string{"IPVALET_UNIFI_CONTROLLER_KEY"}, want: "IPVALET_UNIFI_CONTROLLER_KEY: required"},
		"no rules":     {drop: []string{"IPVALET_UNIFI_RULE_A", "IPVALET_UNIFI_RULE_B"}, want: "at least one rule"},
		"bad rule":     {set: map[string]string{"IPVALET_UNIFI_RULE_C": "realm=*"}, want: "IPVALET_UNIFI_RULE_C"},
		"cloud no verify": {set: map[string]string{"IPVALET_UNIFI_CONTROLLER_URL": "https://api.ui.com/v1/connector/consoles/x/proxy/network/integration",
			"IPVALET_UNIFI_VERIFY_TLS": "false"}, want: "cloud connector"},
		"floor":          {set: map[string]string{"IPVALET_UNIFI_MIN_PREFIX_V4": "33"}, want: "IPVALET_UNIFI_MIN_PREFIX_V4"},
		"interval":       {set: map[string]string{"IPVALET_UNIFI_SYNC_INTERVAL": "1s"}, want: "at least 5s"},
		"health address": {set: map[string]string{"IPVALET_UNIFI_HEALTH_ADDR": "8093"}, want: "IPVALET_UNIFI_HEALTH_ADDR"},
	} {
		t.Run(name, func(t *testing.T) {
			env := base()
			for k, v := range tc.set {
				env[k] = v
			}
			for _, k := range tc.drop {
				delete(env, k)
			}
			if _, err := load(env, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
		})
	}
	// A local console with a self-signed certificate may skip verification.
	env := base()
	env["IPVALET_UNIFI_VERIFY_TLS"] = "false"
	if c, err := load(env, nil); err != nil || c.VerifyTLS {
		t.Fatalf("local console without TLS checks: %v", err)
	}
}

func TestRulesFile(t *testing.T) {
	const path = "/config/rules.conf"
	file := "# Lists\n" +
		"lab realm=home group=lab family=ipv4 addresses=private\n" +
		"    ipv4_list=lab4  # its own list\n" +
		"vpn realm=vpn group=\"VPN users\" ipv4_list=v4 ipv6_list=v6\n"
	env := base() // IPVALET_UNIFI_RULE_A and _B
	env["IPVALET_UNIFI_RULES_FILE"] = path
	c, err := load(env, map[string]string{path: file})
	if err != nil {
		t.Fatal(err)
	}
	if c.RulesFile != path || len(c.Rules) != 4 {
		t.Fatalf("%q %+v", c.RulesFile, c.Rules)
	}
	// Variables and the file together, sorted by name whatever the case.
	for i, want := range []struct{ name, source string }{
		{"A", "IPVALET_UNIFI_RULE_A"}, {"B", "IPVALET_UNIFI_RULE_B"}, {"lab", path + " line 2"}, {"vpn", path + " line 4"},
	} {
		if r := c.Rules[i]; r.Name != want.name || r.Source != want.source {
			t.Errorf("rule %d: %s from %s, want %s from %s", i, r.Name, r.Source, want.name, want.source)
		}
	}
	if r := c.Rules[2]; r.IPv4List != "lab4" || r.Addresses != "private" || r.Label() != "lab ("+path+" line 2)" {
		t.Fatalf("%+v", r)
	}
	if c.Rules[3].Group != "VPN users" || c.Rules[0].Label() != "A" {
		t.Fatalf("%+v", c.Rules)
	}

	// The file alone is enough.
	env = base()
	delete(env, "IPVALET_UNIFI_RULE_A")
	delete(env, "IPVALET_UNIFI_RULE_B")
	env["IPVALET_UNIFI_RULES_FILE"] = path
	if c, err := load(env, map[string]string{path: file}); err != nil || len(c.Rules) != 2 {
		t.Fatal(c.Rules, err)
	}

	for name, tc := range map[string]struct{ file, want string }{
		"syntax":     {"  realm=home", "IPVALET_UNIFI_RULES_FILE: " + path + ": line 1: an indented line"},
		"rule":       {"\nguests realm=home", "IPVALET_UNIFI_RULES_FILE: " + path + " line 2 (rule guests): ipv4_list is required"},
		"same name":  {"a realm=home family=ipv4 ipv4_list=x", "(rule a): has the same name as the rule in IPVALET_UNIFI_RULE_A"},
		"unreadable": {"", "IPVALET_UNIFI_RULES_FILE: no such file"},
	} {
		env := base()
		env["IPVALET_UNIFI_RULES_FILE"] = path
		files := map[string]string{path: tc.file}
		if name == "unreadable" {
			files = nil
		}
		if _, err := load(env, files); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	env = base()
	delete(env, "IPVALET_UNIFI_RULE_A")
	delete(env, "IPVALET_UNIFI_RULE_B")
	env["IPVALET_UNIFI_RULES_FILE"] = path
	if _, err := load(env, map[string]string{path: "# nothing yet\n"}); err == nil ||
		!strings.Contains(err.Error(), "at least one rule is required, in a variable or in IPVALET_UNIFI_RULES_FILE") {
		t.Errorf("no rules: %v", err)
	}
}

// The example rules file in deploy/ stays valid.
func TestExampleRulesFile(t *testing.T) {
	data, err := os.ReadFile("../../../../deploy/unifi-rules.example.conf")
	if err != nil {
		t.Fatal(err)
	}
	env := base()
	delete(env, "IPVALET_UNIFI_RULE_A")
	delete(env, "IPVALET_UNIFI_RULE_B")
	env["IPVALET_UNIFI_RULES_FILE"] = "/config/rules.conf"
	c, err := load(env, map[string]string{"/config/rules.conf": string(data)})
	if err != nil || len(c.Rules) != 3 {
		t.Fatal(c.Rules, err)
	}
}
