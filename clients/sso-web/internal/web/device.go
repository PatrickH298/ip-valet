package web

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// The device panel: whether the person's own registrations cover the
// addresses of the device they are using, and where. A registration covers
// an address when its prefix contains it, so a /64 covers every address of
// the device's IPv6 network. Other people's registrations are never
// considered: saying that someone else's lets this device in would tell the
// person that someone registered from here.

type deviceView struct {
	// registered, expiring, partly, pending, refused, none or unknown
	State    string         `json:"state"`
	Title    string         `json:"title"`
	Line     string         `json:"line"`
	Button   string         `json:"button"`
	Families []familyStatus `json:"families"`
	// Checking: the page's script is still to detect another address, so
	// the page says it is checking, and shows this only without scripts.
	Checking bool `json:"-"`
}

// familyStatus is one detected address of the device.
type familyStatus struct {
	Family   string      `json:"family"` // ipv4 or ipv6
	Label    string      `json:"-"`      // IPv4 or IPv6
	Level    string      `json:"level"`  // none, pending, active or refused
	Places   []placeView `json:"places"` // where it is registered, one per realm and group
	Prefixes []string    `json:"prefixes"`
}

// deviceUnknown is the panel while the registrations cannot be read.
var deviceUnknown = deviceView{State: "unknown", Title: "Status unavailable",
	Line: "Your registrations cannot be checked right now.", Button: "Register my addresses"}

// deviceStatus works out the panel for the device's addresses (invalid ones
// are skipped) from the person's registrations. when formats a time.
func deviceStatus(addrs []addressView, device []netip.Addr, now time.Time, when func(time.Time) string) deviceView {
	var fams []familyStatus
	for _, a := range device {
		if !a.IsValid() {
			continue
		}
		f := familyStatus{Family: family(a), Label: "IPv4", Places: []placeView{}, Prefixes: []string{}}
		if a.Is6() {
			f.Label = "IPv6"
		}
		f.Places, f.Prefixes = covering(addrs, a)
		f.Level = level(f.Places)
		fams = append(fams, f)
	}
	slices.SortFunc(fams, func(x, y familyStatus) int { return cmp.Compare(x.Family, y.Family) })
	d := deviceView{Families: fams, Button: button(fams)}
	if len(fams) == 0 {
		d.State, d.Title, d.Line = "none", "Not registered", "No address of this device was detected."
		return d
	}

	var active, refused []familyStatus
	pending := false
	for _, f := range fams {
		switch f.Level {
		case "active":
			active = append(active, f)
		case "pending":
			pending = true
		case "refused":
			refused = append(refused, f)
		}
	}
	live := activePlaces(fams)
	where := wheres(live)
	switch {
	case pending:
		d.State, d.Title, d.Line = "pending", "Being applied", "This usually takes a few seconds."
	case len(active) == 0 && len(refused) > 0:
		d.State, d.Title, d.Line = "refused", "Not accepted", problems(fams)
	case len(active) == 0:
		d.State, d.Title = "none", "Not registered"
		d.Line = "You have not registered its address."
		if len(fams) > 1 {
			d.Line = "You have not registered either of its addresses."
		}
	case len(active) < len(fams) || len(live) < placeCount(fams):
		d.State, d.Title, d.Line = "partly", "Partly registered", problems(fams)
	default:
		first := earliest(live)
		if first != nil && expiringSoon(*first, now) {
			d.State, d.Title = "expiring", "Expires "+inWords(first.expires.Sub(now))
			d.Line = "Active in " + where + ". Renew below to keep it."
			if until(live, when) == "" {
				d.Line = "Active in " + where + ". The registration in " + first.Where + " ends first; renew below to keep it."
			}
			break
		}
		d.State, d.Title = "registered", "Registered"
		d.Line = "Active in " + where + until(live, when) + "."
	}
	return d
}

// covering lists where the person's registrations that contain a put it,
// one place per realm and group (the best, when several prefixes contain
// a), and those registrations' prefixes.
func covering(addrs []addressView, a netip.Addr) ([]placeView, []string) {
	places, prefixes := []placeView{}, []string{}
	at := map[string]int{}
	for _, av := range addrs {
		if !av.prefix.IsValid() || !av.prefix.Contains(a) {
			continue
		}
		prefixes = append(prefixes, av.Prefix)
		for _, p := range av.Places {
			i, seen := at[p.Where]
			switch {
			case !seen:
				at[p.Where] = len(places)
				places = append(places, p)
			case better(p, places[i]):
				places[i] = p
			}
		}
	}
	slices.SortFunc(places, func(x, y placeView) int { return cmp.Compare(x.Where, y.Where) })
	return places, prefixes
}

// rank orders states from most to least useful to the person.
func rank(state string) int {
	switch state {
	case "active":
		return 0
	case "partial":
		return 1
	case "pending":
		return 2
	case "unrouted":
		return 3
	case "rejected":
		return 4
	}
	return 5
}

// better reports whether p is a more useful registration than q for the
// same place: a better state, or the same state for longer.
func better(p, q placeView) bool {
	if rank(p.State) != rank(q.State) {
		return rank(p.State) < rank(q.State)
	}
	switch {
	case q.expires == nil:
		return false
	case p.expires == nil:
		return true
	}
	return p.expires.After(*q.expires)
}

// level sums up one address: none (not registered), pending (somewhere
// still being applied), active (in force somewhere) or refused.
func level(places []placeView) string {
	if len(places) == 0 {
		return "none"
	}
	for _, p := range places {
		if p.State == "pending" {
			return "pending"
		}
	}
	for _, p := range places {
		if p.State == "active" || p.State == "partial" {
			return "active"
		}
	}
	return "refused"
}

func activePlaces(fams []familyStatus) []placeView {
	var out []placeView
	for _, f := range fams {
		for _, p := range f.Places {
			if p.State == "active" {
				out = append(out, p)
			}
		}
	}
	return out
}

func placeCount(fams []familyStatus) int {
	n := 0
	for _, f := range fams {
		n += len(f.Places)
	}
	return n
}

// wheres names the places, each once, in order.
func wheres(places []placeView) string {
	var names []string
	for _, p := range places {
		if !slices.Contains(names, p.Where) {
			names = append(names, p.Where)
		}
	}
	slices.Sort(names)
	return joinAnd(names)
}

// problems says what keeps the device from being registered everywhere.
func problems(fams []familyStatus) string {
	var out []string
	for _, f := range fams {
		switch f.Level {
		case "none":
			out = append(out, fmt.Sprintf("%s is not registered, so sites you reach over %[1]s may not let you in.", f.Label))
		case "refused":
			out = append(out, f.Label+" was refused in "+wheres(f.Places)+".")
		case "active":
			var partly, off []placeView
			for _, p := range f.Places {
				switch p.State {
				case "active":
				case "partial":
					partly = append(partly, p)
				default:
					off = append(off, p)
				}
			}
			if len(partly) > 0 {
				out = append(out, f.Label+" is only partly applied in "+wheres(partly)+".")
			}
			if len(off) > 0 {
				out = append(out, f.Label+" is not active in "+wheres(off)+".")
			}
		}
	}
	return strings.Join(out, " ")
}

// earliest returns the place whose registration ends first, or nil when
// none has a time limit.
func earliest(places []placeView) *placeView {
	var first *placeView
	for i, p := range places {
		if p.expires != nil && (first == nil || p.expires.Before(*first.expires)) {
			first = &places[i]
		}
	}
	return first
}

// expiringSoon reports whether a registration is in its last day and its
// last quarter: a week-long one in its final day, a day-long one in its
// final six hours.
func expiringSoon(p placeView, now time.Time) bool {
	left := p.expires.Sub(now)
	return left <= 24*time.Hour && left <= p.expires.Sub(p.updated)/4
}

// until says when the places' registrations end, when they all end at once.
func until(places []placeView, when func(time.Time) string) string {
	if len(places) == 0 {
		return ""
	}
	first := places[0].expires
	for _, p := range places[1:] {
		switch {
		case (p.expires == nil) != (first == nil):
			return ""
		case first != nil && p.expires.Sub(*first).Abs() >= time.Minute:
			return ""
		}
	}
	if first == nil {
		return ", with no time limit"
	}
	return " until " + when(*first)
}

// inWords says a short duration the way people do.
func inWords(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "in 1 " + unit
		}
		return fmt.Sprintf("in %d %ss", n, unit)
	}
	switch {
	case d < time.Minute:
		return "in under a minute"
	case d < time.Hour:
		return plural(int(d.Round(time.Minute)/time.Minute), "minute")
	case d < 48*time.Hour:
		return plural(int(d.Round(time.Hour)/time.Hour), "hour")
	}
	return plural(int(d.Round(24*time.Hour)/(24*time.Hour)), "day")
}

// button says what the register button will do: register the addresses
// not registered yet, renew those that are.
func button(fams []familyStatus) string {
	var fresh, renew []string
	for _, f := range fams {
		if f.Level == "active" || f.Level == "pending" {
			renew = append(renew, f.Label)
		} else {
			fresh = append(fresh, f.Label)
		}
	}
	switch {
	case len(renew) == 0:
		return "Register my addresses"
	case len(fresh) == 0 && len(renew) == 1:
		return "Renew my address"
	case len(fresh) == 0:
		return "Renew my addresses"
	}
	return "Register " + joinAnd(fresh) + " and renew " + joinAnd(renew)
}

// markDevice flags the registrations that cover one of the device's
// addresses and lists them first.
func markDevice(addrs []addressView, d deviceView) {
	for i := range addrs {
		for _, f := range d.Families {
			if slices.Contains(f.Prefixes, addrs[i].Prefix) {
				addrs[i].ThisDevice = true
			}
		}
	}
	slices.SortStableFunc(addrs, func(x, y addressView) int {
		switch {
		case x.ThisDevice == y.ThisDevice:
			return 0
		case x.ThisDevice:
			return -1
		}
		return 1
	})
}
