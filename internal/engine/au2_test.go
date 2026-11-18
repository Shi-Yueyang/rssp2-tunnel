package engine

import (
	"errors"
	"strings"
	"testing"

	"rssp2d/internal/codec"
	"rssp2d/internal/mac"
)

// TestAU2IssuesAllMatching checks that a matching AU2 produces no warnings.
func TestAU2IssuesAllMatching(t *testing.T) {
	cfg := Config{LocalID: 0x010203, RemoteID: 0x040506, RemoteIDType: 0, SAF: 2}
	pkt := &codec.ALEPKT{LocalID: 0x00040506}
	sp := &codec.SAPDU{
		Type:   codec.SAPDUTypeAU2,
		IDType: 0,
		SA:     0x040506,
		SAF:    2,
		MAC:    make([]byte, mac.MacSize(2)),
	}
	if got := au2Issues(pkt, sp, nil, cfg); len(got) != 0 {
		t.Fatalf("matching AU2 produced warnings: %q", got)
	}
}

// TestAU2IssuesAreOnlyWarnings checks that every mismatch is reported and
// none of them is turned into an error: the handshake continues, and the
// peer's AU3 check plus the local AR check remain the gates.
func TestAU2IssuesAreOnlyWarnings(t *testing.T) {
	cfg := Config{LocalID: 0x010203, RemoteID: 0x040506, RemoteIDType: 0, SAF: 2}
	pkt := &codec.ALEPKT{LocalID: 0x07040507} // wrong ID and wrong full type
	sp := &codec.SAPDU{
		Type:   codec.SAPDUTypeAU2,
		IDType: 1,
		SA:     0x040507,
		SAF:    1,
		MAC:    nil,
	}
	issues := au2Issues(pkt, sp, errors.New("AU2 SAPDU truncated"), cfg)
	joined := strings.Join(issues, "\n")
	for _, want := range []string{
		"local ID 040507 does not match configured remote ID 040506",
		"CTCS-ID type 7 does not match configured 0",
		"AU2 SAPDU truncated",
		"SAPDU CTCS-ID type 1 does not match configured 0",
		"SaF 1 does not match configured 2",
		"SA 040507 does not match configured remote ID 040506",
		"MAC is 0 bytes, want 16",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing warning %q in:\n%s", want, joined)
		}
	}
}

// TestAU2IssuesStopAtWrongSAPDULayout checks that field checks that would
// read AU2 offsets are skipped when the SAPDU declares another type.
func TestAU2IssuesStopAtWrongSAPDULayout(t *testing.T) {
	cfg := Config{LocalID: 0x010203, RemoteID: 0x040506, SAF: 2}
	pkt := &codec.ALEPKT{LocalID: 0x00040506}
	sp := &codec.SAPDU{Type: codec.SAPDUTypeDT, SA: 0x999999, SAF: 1}
	issues := au2Issues(pkt, sp, nil, cfg)
	if len(issues) != 1 || !strings.Contains(issues[0], "expected AU2") {
		t.Fatalf("issues = %q, want only the SAPDU type warning", issues)
	}
}
