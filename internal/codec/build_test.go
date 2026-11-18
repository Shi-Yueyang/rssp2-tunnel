package codec

import (
	"encoding/binary"
	"testing"
)

// The CTCS-ID type is carried in the high byte of each 4-byte ALE CTCS-ID
// field and in the top three bits of the SAPDU first byte. Parsing and
// re-marshalling must preserve both byte-identically.
func TestBuildAU1IDType(t *testing.T) {
	hdr := HeaderFields{Version: 0, AppType: 0x10, NR: 1, ServiceClass: 3}
	for i := 0; i <= 0xFF; i++ {
		typ := uint8(i)
		p, err := BuildAU1(0x010203, 0x040506, typ, typ, 2, make([]byte, 8), hdr)
		if err != nil {
			t.Fatalf("type %d: %v", typ, err)
		}
		if len(p.Raw) != AU1TotalLen {
			t.Fatalf("type %d: AU1 is %d bytes, want %d", typ, len(p.Raw), AU1TotalLen)
		}
		if want := typ<<5 | 0x02; p.SAPDU[0] != want {
			t.Fatalf("type %d: first SAPDU byte = %#02x, want %#02x", typ, p.SAPDU[0], want)
		}
		wantCaller := uint32(typ)<<24 | 0x010203
		wantCallee := uint32(typ)<<24 | 0x040506
		if p.CallerID != wantCaller || p.CalleeID != wantCallee {
			t.Fatalf("type %d: IDs = %08x/%08x, want %08x/%08x", typ, p.CallerID, p.CalleeID, wantCaller, wantCallee)
		}
		if got := binary.BigEndian.Uint32(p.Raw[10:14]); got != wantCaller {
			t.Fatalf("type %d: caller on wire = %08x, want %08x", typ, got, wantCaller)
		}
		if got := binary.BigEndian.Uint32(p.Raw[14:18]); got != wantCallee {
			t.Fatalf("type %d: callee on wire = %08x, want %08x", typ, got, wantCallee)
		}
		if p.Raw[2] != hdr.Version || p.Raw[3] != hdr.AppType || p.Raw[6] != hdr.NR || p.Raw[18] != hdr.ServiceClass {
			t.Fatalf("type %d: header bytes = %02x %02x %02x %02x", typ, p.Raw[2], p.Raw[3], p.Raw[6], p.Raw[18])
		}
		sp, err := ParseSAPDU(p.SAPDU, 0)
		if err != nil {
			t.Fatalf("type %d: parse: %v", typ, err)
		}
		if want := typ & SAPDUIDTypeMask; sp.IDType != want {
			t.Fatalf("type %d: parsed SAPDU type = %d, want %d", typ, sp.IDType, want)
		}
		if got := string(sp.Marshal()); got != string(p.SAPDU) {
			t.Fatalf("type %d: SAPDU round-trip differs", typ)
		}
		parsed, err := ParseALEPKT(p.Raw)
		if err != nil {
			t.Fatalf("type %d: packet parse: %v", typ, err)
		}
		if parsed.CallerID != wantCaller || parsed.CalleeID != wantCallee {
			t.Fatalf("type %d: parsed IDs = %08x/%08x", typ, parsed.CallerID, parsed.CalleeID)
		}
	}
}

func TestBuildAU1DistinctIDTypes(t *testing.T) {
	p, err := BuildAU1(0x010203, 0x040506, 1, 2, 2, make([]byte, 8), HeaderFields{})
	if err != nil {
		t.Fatal(err)
	}
	if p.SAPDU[0] != 1<<5|0x02 {
		t.Fatalf("SAPDU first byte = %#02x", p.SAPDU[0])
	}
	if got := binary.BigEndian.Uint32(p.Raw[10:14]); got != 0x01010203 {
		t.Fatalf("caller = %08x, want 01010203", got)
	}
	if got := binary.BigEndian.Uint32(p.Raw[14:18]); got != 0x02040506 {
		t.Fatalf("callee = %08x, want 02040506", got)
	}
}

// The configurable header values are never used to reject an inbound packet:
// whatever the peer chose must parse.
func TestParseAcceptsForeignHeaderValues(t *testing.T) {
	hdr := HeaderFields{Version: 0x7f, AppType: 0x55, NR: 0, ServiceClass: 0x09}
	p, err := BuildAU1(0x010203, 0x040506, 1, 2, 2, make([]byte, 8), hdr)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseALEPKT(p.Raw)
	if err != nil {
		t.Fatalf("parse rejected version %d app %d: %v", hdr.Version, hdr.AppType, err)
	}
	if got.Version != hdr.Version || got.AppType != hdr.AppType || got.NR != hdr.NR || got.ServiceClass != hdr.ServiceClass {
		t.Fatalf("parsed header = %02x %02x %02x %02x", got.Version, got.AppType, got.NR, got.ServiceClass)
	}
	if string(got.Marshal()) != string(p.Raw) {
		t.Fatal("re-encode differs")
	}
}

// A type above 7 keeps its full byte in the 4-byte CTCS-ID fields and is
// truncated to three bits in the SAPDU, matching the reference stack.
func TestBuildAU1HighIDTypeTruncatesSAPDU(t *testing.T) {
	p, err := BuildAU1(0x010203, 0x040506, 8, 9, 2, make([]byte, 8), HeaderFields{})
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(p.Raw[10:14]); got != 0x08010203 {
		t.Fatalf("caller on wire = %08x, want 08010203", got)
	}
	if got := binary.BigEndian.Uint32(p.Raw[14:18]); got != 0x09040506 {
		t.Fatalf("callee on wire = %08x, want 09040506", got)
	}
	if p.SAPDU[0] != 0x02 { // local type 8 truncates to 0 in ETY
		t.Fatalf("SAPDU first byte = %#02x, want 0x02", p.SAPDU[0])
	}
	sp, err := ParseSAPDU(p.SAPDU, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sp.IDType != 0 {
		t.Fatalf("parsed SAPDU type = %d, want 0", sp.IDType)
	}
	if p.CallerID != 0x08010203 || p.CalleeID != 0x09040506 {
		t.Fatalf("IDs = %08x/%08x", p.CallerID, p.CalleeID)
	}
}
