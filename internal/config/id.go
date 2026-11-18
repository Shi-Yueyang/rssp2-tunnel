package config

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseID accepts a full 4-byte CTCS-ID value written as 0x01010203,
// 01:01:02:03 or decimal, and returns it as uint32. The high byte is the
// CTCS-ID type; the low 24 bits are the ID. A value narrower than 32 bits is
// accepted and has a type of 0.
func ParseID(s string) (uint32, error) {
	orig := s
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "-", "")
	var v uint64
	var err error
	if len(orig) > 2 && (strings.HasPrefix(orig, "0x") || strings.HasPrefix(orig, "0X")) {
		v, err = strconv.ParseUint(s, 16, 32)
	} else if strings.ContainsAny(orig, "abcdefABCDEF") || strings.Contains(orig, ":") {
		v, err = strconv.ParseUint(s, 16, 32)
	} else {
		v, err = strconv.ParseUint(s, 10, 32)
	}
	if err != nil {
		return 0, fmt.Errorf("invalid ID %q", orig)
	}
	return uint32(v), nil
}
