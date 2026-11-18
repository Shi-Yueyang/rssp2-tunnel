// Package transport owns the TCP socket and turns the byte stream into ALE
// packets. The reference stack scans the receive buffer for a valid header
// (length + version + type + CRC) and skips bytes that do not form one; this
// splitter does the same incrementally.
package transport

import (
	"io"

	"rssp2d/internal/codec"
)

// Splitter accumulates bytes and yields complete, validated ALE packets.
type Splitter struct {
	buf []byte
}

// Feed appends freshly received bytes.
func (s *Splitter) Feed(b []byte) { s.buf = append(s.buf, b...) }

// Buffered reports how many bytes are waiting for more input.
func (s *Splitter) Buffered() int { return len(s.buf) }

// Next returns the next complete packet, or nil when more bytes are needed.
// Bytes that cannot start a valid packet are skipped one at a time; a frame
// with a plausible boundary but a bad CRC is dropped whole.
func (s *Splitter) Next() *codec.ALEPKT {
	for len(s.buf) >= codec.ALEHeaderLen {
		total, ok := codec.PeekLength(s.buf)
		if ok && total > len(s.buf) {
			return nil // wait for the rest of this frame
		}
		if ok {
			pkt, err := codec.ParseALEPKT(s.buf[:total])
			if err == nil {
				s.buf = s.buf[total:]
				return pkt
			}
			if _, structural := err.(*codec.StructuralError); structural || err == codec.ErrCRC {
				s.buf = s.buf[total:]
				continue
			}
		}
		s.buf = s.buf[1:]
	}
	return nil
}

// ReadPacket reads until one packet is available.
func ReadPacket(r io.Reader, s *Splitter) (*codec.ALEPKT, error) {
	tmp := make([]byte, 4096)
	for {
		if pkt := s.Next(); pkt != nil {
			return pkt, nil
		}
		n, err := r.Read(tmp)
		if n > 0 {
			s.Feed(tmp[:n])
			if pkt := s.Next(); pkt != nil {
				return pkt, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}
