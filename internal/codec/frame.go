package codec

import (
	"errors"
	"fmt"
)

// Frame is one packet found while scanning a byte stream, together with its
// position and any validation error.
type Frame struct {
	Offset int
	Total  int
	Packet *ALEPKT
	SAPDU  *SAPDU
	Valid  bool
	Err    string
}

// ScanResult is the outcome of scanning a byte stream for ALE packets.
type ScanResult struct {
	Frames      []Frame
	Skipped     int // bytes that were not part of any recognised packet
	Invalid     int // frames whose header was plausible but failed validation
	SAFSessions int // final SaF context (0 when never seen)
}

// Scan walks b and extracts ALE packets, resynchronising on malformed input.
//
// A candidate is accepted when its length field is plausible (10..4096),
// its type is known and its CRC matches. When the length and type are
// plausible but the CRC (or SAPDU) is not, the whole announced frame is
// skipped and recorded as invalid, so a single corrupted byte cannot cause
// the rest of the stream to be misparsed. Anything else advances one byte and
// counts as skipped. Version and application type are not checked.
func Scan(b []byte, safHint int) ScanResult {
	var res ScanResult
	saf := safHint
	i := 0
	for i < len(b) {
		total, ok := PeekLength(b[i:])
		if !ok || i+total > len(b) {
			i++
			res.Skipped++
			continue
		}
		pkt, err := ParseALEPKT(b[i : i+total])
		if err == nil {
			sp, sperr := ParseSAPDU(pkt.SAPDU, MacLen(saf))
			if sp != nil && sp.SAF != 0 {
				saf = sp.SAF
			}
			f := Frame{
				Offset: i,
				Total:  total,
				Packet: pkt,
				SAPDU:  sp,
				Valid:  sperr == nil,
			}
			if sperr != nil {
				f.Err = sperr.Error()
				res.Invalid++
			}
			res.Frames = append(res.Frames, f)
			i += total
			continue
		}

		var se *StructuralError
		if errors.As(err, &se) || errors.Is(err, ErrCRC) {
			// The frame boundary is trustworthy enough: skip the whole frame
			// and report it, rather than scanning its payload byte by byte.
			f := Frame{Offset: i, Total: total, Packet: pkt, Valid: false, Err: err.Error()}
			res.Frames = append(res.Frames, f)
			res.Invalid++
			i += total
			continue
		}

		i++
		res.Skipped++
	}
	res.SAFSessions = saf
	return res
}

// Reencode rebuilds every valid frame in scan order.
func Reencode(frames []Frame) []byte {
	var out []byte
	for _, f := range frames {
		if f.Valid && f.Packet != nil {
			out = append(out, f.Packet.Marshal()...)
		}
	}
	return out
}

// ExtractStream returns the bytes covered by the frames, in order.
func ExtractStream(frames []Frame) []byte {
	var out []byte
	for _, f := range frames {
		if f.Packet != nil && f.Packet.Raw != nil {
			out = append(out, f.Packet.Raw...)
		}
	}
	return out
}

var _ = fmt.Sprintf
