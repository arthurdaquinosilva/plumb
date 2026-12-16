// Package clean makes text from the network safe to draw. Names, TXT
// records, certificates and headers are written by strangers: they may hold
// terminal escapes, line breaks and characters that reorder what surrounds
// them.
//
// Text follows harbor's sanitize; it belongs in tuikit once both can use it
// from there.
package clean

import (
	"reflect"
	"strings"
	"unicode/utf8"
)

// MaxText is the longest string All leaves whole, in bytes.
const MaxText = 1024

// Text drops terminal escapes and control characters from s, expands tabs
// and marks line breaks with ⏎, so it can be drawn on one line.
func Text(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unsafe) {
		return s
	}
	const (
		text = iota
		esc  // after ESC
		csi  // ESC [ … final byte
		osc  // ESC ] … BEL or ESC \
	)
	var b strings.Builder
	state := text
	for i, r := range s {
		switch state {
		case esc:
			switch r {
			case '[':
				state = csi
			case ']', 'P', '_', '^', 'X': // strings that end at BEL or ESC \
				state = osc
			default:
				state = text // a two-character sequence: ESC and r
			}
			continue
		case csi:
			if r >= 0x40 && r <= 0x7e {
				state = text
			}
			continue
		case osc:
			if r == 0x07 || (r == '\\' && i > 0 && s[i-1] == 0x1b) {
				state = text
			}
			continue
		}
		switch {
		case r == 0x1b:
			state = esc
		case r == 0x9b: // the one-character CSI
			state = csi
		case r == '\t':
			b.WriteString("    ")
		case r == '\n':
			b.WriteString(" ⏎ ")
		case unsafe(r):
		default:
			b.WriteRune(r) // an invalid byte becomes U+FFFD
		}
	}
	return b.String()
}

// unsafe reports whether r would act on the terminal or on the text around
// it instead of showing: controls, bidirectional overrides and isolates
// (as in "Trojan Source"), and characters without a width of their own.
func unsafe(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
		(r >= 0x200b && r <= 0x200f) || (r >= 0x2028 && r <= 0x202e) ||
		(r >= 0x2060 && r <= 0x2069) || r == 0xfeff
}

// Limited is Text, cut to at most n bytes with an ellipsis.
func Limited(s string, n int) string {
	if len(s) > n { // before, so that huge text costs little
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "…"
	}
	return Text(s)
}

// All cleans every string that v, a pointer, leads to: one call protects
// whatever is drawn from it later, and a field added tomorrow. Strings that
// are map keys or inside interfaces are not reached; report has neither.
// v must not be shared with anyone: All changes it in place.
func All(v any) { walk(reflect.ValueOf(v)) }

func walk(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			walk(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				walk(v.Field(i))
			}
		}
	case reflect.Slice, reflect.Array:
		switch v.Type().Elem().Kind() {
		case reflect.Pointer, reflect.Struct, reflect.Slice, reflect.Array, reflect.String:
			for i := range v.Len() {
				walk(v.Index(i))
			}
		}
	case reflect.String:
		if v.CanSet() {
			if s := v.String(); len(s) > MaxText || Text(s) != s {
				v.SetString(Limited(s, MaxText))
			}
		}
	}
}
