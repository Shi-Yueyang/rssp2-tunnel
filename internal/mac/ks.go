package mac

import (
	"crypto/des"
	"fmt"
)

// Key sizes and MAC lengths for the two safety algorithms.
const (
	SAF3DES = 1 // 24-byte key, 8-byte MAC
	SAFSM4  = 2 // 16-byte key, 16-byte MAC
)

// MacSize returns the MAC length for a SaF value, or 0 if it is unknown.
func MacSize(saf int) int {
	switch saf {
	case SAF3DES:
		return 8
	case SAFSM4:
		return 16
	}
	return 0
}

// KeySize returns the master-key length for a SaF value, or 0 if unknown.
func KeySize(saf int) int {
	switch saf {
	case SAF3DES:
		return 24
	case SAFSM4:
		return 16
	}
	return 0
}

// DeriveKS computes the session key from the master key and the two nonces.
//
//	SM4  (SaF=2): KS = SM4_encrypt(K_AB, RA || RB)
//	3DES (SaF=1): rABLeft  = RA[0:4] || RB[0:4]
//	              rABRight = RA[4:8] || RB[4:8]
//	              KS[0:8]  = EDE(K1,K2,K3)(rABLeft)
//	              KS[8:16] = EDE(K1,K2,K3)(rABRight)
//	              KS[16:]  = EDE(K3,K2,K1)(rABLeft)
//
// Ported from GM_RSSP2_SFM_MASL_MAC.c: Create_3DES_KS / Create_SM4_KS.
func DeriveKS(saf int, key, rb, ra []byte) ([]byte, error) {
	if len(rb) != 8 || len(ra) != 8 {
		return nil, fmt.Errorf("RB and RA must both be 8 bytes")
	}
	switch saf {
	case SAFSM4:
		if len(key) != 16 {
			return nil, fmt.Errorf("SM4 key must be 16 bytes, got %d", len(key))
		}
		in := make([]byte, 16)
		copy(in[0:8], ra)
		copy(in[8:16], rb)
		rk := sm4KeySchedule(key)
		out := make([]byte, 16)
		sm4EncryptBlock(&rk, out, in)
		return out, nil
	case SAF3DES:
		if len(key) != 24 {
			return nil, fmt.Errorf("3DES key must be 24 bytes, got %d", len(key))
		}
		left := make([]byte, 8)
		right := make([]byte, 8)
		copy(left[0:4], ra[0:4])
		copy(left[4:8], rb[0:4])
		copy(right[0:4], ra[4:8])
		copy(right[4:8], rb[4:8])

		forward, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, err
		}
		reverse, err := des.NewTripleDESCipher([]byte{
			key[16], key[17], key[18], key[19], key[20], key[21], key[22], key[23],
			key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
			key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
		})
		if err != nil {
			return nil, err
		}
		ks := make([]byte, 24)
		forward.Encrypt(ks[0:8], left)
		forward.Encrypt(ks[8:16], right)
		reverse.Encrypt(ks[16:24], left)
		return ks, nil
	}
	return nil, fmt.Errorf("SaF must be 1 (3DES) or 2 (SM4)")
}

// MAC computes the MASL message authentication code over data with the
// session key. Both algorithms iterate over 8/16-byte blocks, XOR the block
// into a running state and encrypt the state; 3DES then unwinds with the
// second and third session-key segments. Short final blocks are zero-padded.
func MAC(ks []byte, saf int, data []byte) ([]byte, error) {
	switch saf {
	case SAF3DES:
		if len(ks) < 24 {
			return nil, fmt.Errorf("3DES session key must be 24 bytes, got %d", len(ks))
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("MAC input is empty")
		}
		k0, err := des.NewCipher(ks[0:8])
		if err != nil {
			return nil, err
		}
		k1, err := des.NewCipher(ks[8:16])
		if err != nil {
			return nil, err
		}
		k2, err := des.NewCipher(ks[16:24])
		if err != nil {
			return nil, err
		}
		var state [8]byte
		for i := 0; i < len(data); i += 8 {
			end := i + 8
			if end > len(data) {
				end = len(data)
			}
			for j := i; j < end; j++ {
				state[j-i] ^= data[j]
			}
			k0.Encrypt(state[:], state[:])
		}
		k1.Decrypt(state[:], state[:])
		k2.Encrypt(state[:], state[:])
		return state[:], nil
	case SAFSM4:
		if len(ks) != 16 {
			return nil, fmt.Errorf("SM4 session key must be 16 bytes, got %d", len(ks))
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("MAC input is empty")
		}
		rk := sm4KeySchedule(ks)
		state := make([]byte, 16)
		for i := 0; i < len(data); i += 16 {
			end := i + 16
			if end > len(data) {
				end = len(data)
			}
			for j := i; j < end; j++ {
				state[j-i] ^= data[j]
			}
			sm4EncryptBlock(&rk, state, state)
		}
		return state, nil
	}
	return nil, fmt.Errorf("SaF must be 1 (3DES) or 2 (SM4)")
}

// Verify recomputes the MAC over data and compares it to want in constant
// time relative to the expected length.
func Verify(ks []byte, saf int, data, want []byte) bool {
	got, err := MAC(ks, saf, data)
	if err != nil || len(got) != len(want) {
		return false
	}
	var diff byte
	for i := range got {
		diff |= got[i] ^ want[i]
	}
	return diff == 0
}
