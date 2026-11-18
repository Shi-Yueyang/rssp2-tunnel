// Package mac derives the RSSP-2 session key (KS) and computes/validates the
// MASL MAC. Step 3 fills in the algorithms; key parsing lives here so the CLI
// and the engine agree on the accepted key format.
package mac

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// ParseKey reads hex text for the given SaF. Spaces, tabs, newlines, colons,
// dashes and commas are ignored. SM4 (SaF=2) needs 16 bytes, 3DES (SaF=1)
// needs 24.
func ParseKey(s string, saf int) ([]byte, error) {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\n', ':', '-', ',':
			continue
		}
		b.WriteRune(r)
	}
	clean := b.String()
	if len(clean)%2 != 0 {
		return nil, fmt.Errorf("key has an odd number of hex digits")
	}
	key, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("key is not hex: %w", err)
	}
	want := 0
	switch saf {
	case 1:
		want = 24
	case 2:
		want = 16
	default:
		return nil, fmt.Errorf("SaF must be 1 (3DES) or 2 (SM4)")
	}
	if len(key) != want {
		return nil, fmt.Errorf("key for SaF=%d must be %d bytes, got %d", saf, want, len(key))
	}
	return key, nil
}
