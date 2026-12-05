package web

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

var devNow = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

func devWhen(t time.Time) string { return t.Format("Jan 2 15:04") }

// at is a registration made ago before devNow that lasts for ttl (none
// when ttl is 0).
func at(where, state string, ago, ttl time.Duration) placeView {
	p := placeView{ID: where + "-" + state, Where: where, State: state, updated: devNow.Add(-ago)}
	if ttl > 0 {
		end := p.updated.Add(ttl)
		p.expires = &end
	}
	return p
}

func reg(prefix string, places ...placeView) addressView {
	return addressView{Prefix: prefix, prefix: netip.MustParsePrefix(prefix).Masked(), Places: places}
}

func addrs(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

const (
	day  = 24 * time.Hour
	week = 7 * day
)

func TestDeviceStatus(t *testing.T) {
	v4, v6 := "203.0.113.7", "2001:db8:5::7"
	for _, c := range []struct {
		name                     string
		regs                     []addressView
		device                   []netip.Addr
		state, title, line, butn string
	}{
		{"registered, one address", []addressView{
			reg("203.0.113.7/32", at("office", "active", day, week), at("vpn", "active", day, week)),
		}, addrs(v4), "registered", "Registered", "Active in office and vpn until Mar 16 12:00.", "Renew my address"},
		{"registered, both addresses, a /64 covering", []addressView{
			reg("203.0.113.7/32", at("vpn", "active", day, week)),
			reg("2001:db8:5::/64", at("vpn", "active", day, week)),
		}, addrs(v4, v6), "registered", "Registered", "Active in vpn until Mar 16 12:00.", "Renew my addresses"},
		{"registered with no time limit", []addressView{
			reg("203.0.113.7/32", at("office", "active", day, 0)),
		}, addrs(v4), "registered", "Registered", "Active in office, with no time limit.", "Renew my address"},
		{"registered until different times", []addressView{
			reg("203.0.113.7/32", at("office", "active", day, week), at("vpn", "active", day, 30*day)),
		}, addrs(v4), "registered", "Registered", "Active in office and vpn.", "Renew my address"},
		{"one address of two", []addressView{
			reg("203.0.113.7/32", at("vpn", "active", day, week)),
		}, addrs(v4, v6), "partly", "Partly registered",
			"IPv6 is not registered, so sites you reach over IPv6 may not let you in.", "Register IPv6 and renew IPv4"},
		{"refused in one place", []addressView{
			reg("203.0.113.7/32", at("office", "active", day, week), at("vpn", "rejected", day, week)),
		}, addrs(v4), "partly", "Partly registered", "IPv4 is not active in vpn.", "Renew my address"},
		{"partly applied in one place", []addressView{
			reg("203.0.113.7/32", at("office", "active", day, week), at("vpn", "partial", day, week)),
		}, addrs(v4), "partly", "Partly registered", "IPv4 is only partly applied in vpn.", "Renew my address"},
		{"being applied", []addressView{
			reg("203.0.113.7/32", at("office", "active", day, week), at("vpn", "pending", 0, week)),
		}, addrs(v4, v6), "pending", "Being applied", "This usually takes a few seconds.", "Register IPv6 and renew IPv4"},
		{"refused everywhere", []addressView{
			reg("203.0.113.7/32", at("office", "rejected", day, week), at("vpn", "unrouted", day, week)),
		}, addrs(v4), "refused", "Not accepted", "IPv4 was refused in office and vpn.", "Register my addresses"},
		{"not registered", []addressView{
			reg("198.51.100.1/32", at("vpn", "active", day, week)),
		}, addrs(v4), "none", "Not registered", "You have not registered its address.", "Register my addresses"},
		{"neither address registered", nil, addrs(v4, v6), "none", "Not registered",
			"You have not registered either of its addresses.", "Register my addresses"},
		{"no address detected", nil, []netip.Addr{{}, {}}, "none", "Not registered",
			"No address of this device was detected.", "Register my addresses"},
		{"a week-long registration in its last day", []addressView{
			reg("203.0.113.7/32", at("office", "active", week-2*time.Hour, week)),
		}, addrs(v4), "expiring", "Expires in 2 hours", "Active in office. Renew below to keep it.", "Renew my address"},
		{"one of two places ending soon", []addressView{
			reg("203.0.113.7/32", at("office", "active", week-2*time.Hour, week), at("vpn", "active", day, week)),
		}, addrs(v4), "expiring", "Expires in 2 hours",
			"Active in office and vpn. The registration in office ends first; renew below to keep it.", "Renew my address"},
		{"a day-long registration with ten hours left", []addressView{
			reg("203.0.113.7/32", at("office", "active", 14*time.Hour, day)),
		}, addrs(v4), "registered", "Registered", "Active in office until Mar 10 22:00.", "Renew my address"},
		{"a day-long registration in its last quarter", []addressView{
			reg("203.0.113.7/32", at("office", "active", 19*time.Hour, day)),
		}, addrs(v4), "expiring", "Expires in 5 hours", "Active in office. Renew below to keep it.", "Renew my address"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := deviceStatus(c.regs, c.device, devNow, devWhen)
			if d.State != c.state || d.Title != c.title || d.Line != c.line || d.Button != c.butn {
				t.Errorf("got  %q %q %q %q\nwant %q %q %q %q", d.State, d.Title, d.Line, d.Button, c.state, c.title, c.line, c.butn)
			}
		})
	}
}

// Every registration that contains an address covers it, and each place
// shows the most useful of them.
func TestCovering(t *testing.T) {
	regs := []addressView{
		reg("203.0.113.0/24", at("office", "rejected", day, week), at("vpn", "active", day, 30*day)),
		reg("203.0.113.7/32", at("office", "active", day, week), at("vpn", "active", day, week)),
		reg("203.0.113.8/32", at("office", "active", day, week)),
		reg("2001:db8:5::/64", at("vpn", "pending", 0, week)),
	}
	places, prefixes := covering(regs, netip.MustParseAddr("203.0.113.7"))
	if !slices.Equal(prefixes, []string{"203.0.113.0/24", "203.0.113.7/32"}) {
		t.Fatalf("prefixes %v", prefixes)
	}
	if len(places) != 2 || places[0].Where != "office" || places[0].State != "active" ||
		places[1].Where != "vpn" || !places[1].expires.Equal(devNow.Add(29*day)) {
		t.Fatalf("places %+v", places)
	}
	if places, prefixes := covering(regs, netip.MustParseAddr("2001:db8:5:0:aa::1")); len(places) != 1 ||
		places[0].State != "pending" || !slices.Equal(prefixes, []string{"2001:db8:5::/64"}) {
		t.Fatalf("IPv6: %+v %v", places, prefixes)
	}
	if places, prefixes := covering(regs, netip.MustParseAddr("2001:db8:6::1")); len(places) != 0 || len(prefixes) != 0 {
		t.Fatalf("another network: %+v %v", places, prefixes)
	}
	// No time limit outlasts any.
	a, b := at("vpn", "active", day, week), at("vpn", "active", day, 0)
	if !better(b, a) || better(a, b) {
		t.Fatal("no time limit should be better")
	}
}

func TestInWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second:  "in under a minute",
		time.Minute:       "in 1 minute",
		59 * time.Minute:  "in 59 minutes",
		61 * time.Minute:  "in 1 hour",
		90 * time.Minute:  "in 2 hours",
		47 * time.Hour:    "in 47 hours",
		3*day + time.Hour: "in 3 days",
	} {
		if got := inWords(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}

func TestMarkDevice(t *testing.T) {
	list := []addressView{
		reg("198.51.100.1/32", at("vpn", "active", day, week)),
		reg("2001:db8:5::/64", at("vpn", "active", day, week)),
		reg("198.51.100.2/32", at("vpn", "active", day, week)),
		reg("203.0.113.7/32", at("vpn", "active", day, week)),
	}
	d := deviceStatus(list, addrs("203.0.113.7", "2001:db8:5::7"), devNow, devWhen)
	markDevice(list, d)
	var order []string
	for _, a := range list {
		mark := ""
		if a.ThisDevice {
			mark = "*"
		}
		order = append(order, a.Prefix+mark)
	}
	if want := []string{"2001:db8:5::/64*", "203.0.113.7/32*", "198.51.100.1/32", "198.51.100.2/32"}; !slices.Equal(order, want) {
		t.Fatalf("%v, want %v", order, want)
	}
}
