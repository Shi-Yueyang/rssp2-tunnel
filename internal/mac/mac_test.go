package mac

import (
	"encoding/hex"
	"testing"
)

// The vectors come from the golden captures in testdata/captures, produced by
// the reference stack with the keys in testdata/keys. They pin the SM4 and
// 3DES session-key derivation and MAC input encodings to real traffic.
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInputAU2IDType(t *testing.T) {
	ra := make([]byte, 8)
	rb := make([]byte, 8)
	for typ := uint8(0); typ <= 7; typ++ {
		in := InputAU2(0x010203, 0x040506, typ, 2, ra, rb)
		if len(in) != 29 {
			t.Fatalf("type %d: length %d, want 29", typ, len(in))
		}
		if want := typ<<5 | 0x05; in[5] != want {
			t.Fatalf("type %d: SAPDU byte = %#02x, want %#02x", typ, in[5], want)
		}
	}
}

func TestHandshakeMACsAgainstCaptures(t *testing.T) {
	rb := unhex(t, "0000002900004823")
	ra := unhex(t, "0000002900004823")

	tests := []struct {
		name      string
		saf       int
		key       string
		au2MAC    string
		au3MAC    string
		arMAC     string
		dtSrvMAC  string // server → client (payload HELLO-FROM-SERVER)
		dtClntMAC string // client → server (payload HELLO-FROM-CLIENT)
	}{
		{
			name:      "sm4",
			saf:       2,
			key:       "00112233445566778899aabbccddeeff",
			au2MAC:    "f71d5b42824e0f48c8e27848cccbdd75",
			au3MAC:    "c04fda61eec8adf2dadff12490d21ec4",
			arMAC:     "191c93b01749d7f2367b2a21f3fcd328",
			dtSrvMAC:  "80ce24f044f656e86182d5d0f4e89556",
			dtClntMAC: "fcafafe827f40814a0d3113f4a3266b6",
		},
		{
			name:      "3des",
			saf:       1,
			key:       "00112233445566778899aabbccddeeff0011223344556677",
			au2MAC:    "41cad891d9fc15df",
			au3MAC:    "94f3a9c0513094e8",
			arMAC:     "d7b8112b805d1342",
			dtSrvMAC:  "615cf02081dba398",
			dtClntMAC: "9866af8d14d89a0e",
		},
	}

	const (
		localID  = 0x010203
		remoteID = 0x040506
	)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key := unhex(t, tc.key)
			ks, err := DeriveKS(tc.saf, key, rb, ra)
			if err != nil {
				t.Fatalf("DeriveKS: %v", err)
			}
			check := func(label, want string, in []byte) {
				got, err := MAC(ks, tc.saf, in)
				if err != nil {
					t.Fatalf("%s MAC: %v", label, err)
				}
				if hex.EncodeToString(got) != want {
					t.Fatalf("%s MAC = %x, want %s", label, got, want)
				}
			}
			check("AU2", tc.au2MAC, InputAU2(localID, remoteID, 0, tc.saf, ra, rb))
			check("AU3", tc.au3MAC, InputAU3(remoteID, rb, ra))
			check("AR", tc.arMAC, InputAR(localID))
			// DTs: the receiver is DA; the SAPDU byte carries the direction
			// bit (server → client 0x0b, client → server 0x0a).
			check("DT server→client", tc.dtSrvMAC, InputDT(localID, 0x0b, []byte("HELLO-FROM-SERVER")))
			check("DT client→server", tc.dtClntMAC, InputDT(remoteID, 0x0a, []byte("HELLO-FROM-CLIENT")))
		})
	}
}
