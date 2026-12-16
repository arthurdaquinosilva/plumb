//go:build linux

package probe

import "testing"

func FuzzParseKernel(f *testing.F) {
	f.Add(make([]byte, 40))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseSockErr(b)
		parseRoute(b)
	})
}
