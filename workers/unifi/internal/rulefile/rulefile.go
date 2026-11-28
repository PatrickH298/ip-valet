// Package rulefile reads a rules file. Each rule is its name followed by the
// same key=value pairs as a rule variable, so a rule moves between the two by
// copy and paste:
//
//	# Staff get 12 hours in the office.
//	staff    group=staff realm=office max_ttl=12h
//
//	admins   group=admins realm=office max_ttl=24h  # a comment
//	         manual=yes
//
// A line that starts with a space or a tab continues the rule above it. A #
// at the start of a line, or after a space or a tab, starts a comment, except
// inside a double-quoted value. Rule names are letters, digits, '_', '.' and
// '-', at most 64, and are unique regardless of case.
//
// The same package is copied into each component that has rules.
package rulefile

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxSize is the largest rules file read, in bytes.
const MaxSize = 1 << 20

// Def is one rule as written.
type Def struct {
	Name  string
	Pairs string // its key=value pairs, continuation lines joined with spaces
	Line  int    // the line its name is on, from 1
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Parse reads the rules in data, in the order written. It checks the layout
// and the names; the caller parses each rule's pairs.
func Parse(data []byte) ([]Def, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("larger than %d bytes", MaxSize)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8 text")
	}
	text := strings.TrimPrefix(string(data), "\ufeff")
	var defs []Def
	seen := map[string]int{}
	for i, line := range strings.Split(text, "\n") {
		n := i + 1
		line, open := stripComment(line)
		if open {
			return nil, fmt.Errorf("line %d: a quoted value does not end on its line", n)
		}
		line = strings.TrimRightFunc(line, unicode.IsSpace)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(defs) == 0 {
				return nil, fmt.Errorf("line %d: an indented line continues the rule above it, and there is none", n)
			}
			d := &defs[len(defs)-1]
			d.Pairs = strings.TrimSpace(d.Pairs + " " + strings.TrimSpace(line))
			continue
		}
		name, rest := line, ""
		if j := strings.IndexFunc(line, unicode.IsSpace); j >= 0 {
			name, rest = line[:j], line[j:]
		}
		if !namePattern.MatchString(name) {
			if strings.Contains(name, "=") {
				return nil, fmt.Errorf("line %d: a rule starts with its name, then its key=value pairs "+
					"(for example: staff group=staff realm=office)", n)
			}
			return nil, fmt.Errorf("line %d: rule name %q must be 1 to 64 letters, digits, '_', '.' or '-', "+
				"starting with a letter or digit", n, name)
		}
		key := strings.ToUpper(name)
		if prev, dup := seen[key]; dup {
			return nil, fmt.Errorf("line %d: rule %s is already defined on line %d", n, name, prev)
		}
		seen[key] = n
		defs = append(defs, Def{Name: name, Pairs: strings.TrimSpace(rest), Line: n})
	}
	return defs, nil
}

// stripComment cuts line at a # that starts it or follows a space or a tab,
// outside a double-quoted value. A quoted value starts right after '=', as in
// the pairs' own syntax. open reports a quoted value still open at the end.
func stripComment(line string) (out string, open bool) {
	quoted := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quoted {
			switch c {
			case '\\':
				i++
			case '"':
				quoted = false
			}
			continue
		}
		switch {
		case c == '"' && i > 0 && line[i-1] == '=':
			quoted = true
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i], false
		}
	}
	return line, quoted
}
