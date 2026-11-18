package codec

import (
	"encoding/hex"
	"fmt"
	"unicode/utf8"
)

// Report is the JSON document emitted by the capture inspector.
type Report struct {
	Source  string         `json:"source"`
	Format  string         `json:"format"`
	SAFHint int            `json:"saf_hint,omitempty"`
	Stats   ReportStats    `json:"stats"`
	Packets []ReportPacket `json:"packets"`
}

// ReportStats summarises a scan.
type ReportStats struct {
	Packets      int `json:"packets"`
	Valid        int `json:"valid"`
	Invalid      int `json:"invalid"`
	SkippedBytes int `json:"skipped_bytes"`
}

// ReportPacket is one packet in the report.
type ReportPacket struct {
	Index       int          `json:"i"`
	Offset      int          `json:"offset"`
	Total       int          `json:"total"`
	LenField    int          `json:"len_field"`
	Version     int          `json:"version"`
	AppType     int          `json:"app_type"`
	SN          int          `json:"sn"`
	NR          int          `json:"nr"`
	ALEType     int          `json:"ale_type"`
	ALETypeName string       `json:"ale_type_name"`
	CRC         string       `json:"crc"`
	Valid       bool         `json:"valid"`
	Error       string       `json:"error,omitempty"`
	AU1         *ReportAU1   `json:"au1,omitempty"`
	AU2         *ReportAU2   `json:"au2,omitempty"`
	SAPDU       *ReportSAPDU `json:"sapdu,omitempty"`
}

// ReportAU1 carries AU1-specific fields.
type ReportAU1 struct {
	Caller       string `json:"caller"`
	Callee       string `json:"callee"`
	ServiceClass int    `json:"service_class"`
}

// ReportAU2 carries AU2-specific fields.
type ReportAU2 struct {
	LocalID string `json:"local_id"`
}

// ReportSAPDU carries parsed SAPDU fields.
type ReportSAPDU struct {
	Type        int    `json:"type"`
	Name        string `json:"name"`
	Direction   int    `json:"direction"`
	SAF         int    `json:"saf,omitempty"`
	SA          string `json:"sa,omitempty"`
	RB          string `json:"rb,omitempty"` // AU1 only: client nonce
	RA          string `json:"ra,omitempty"` // AU2 only: server nonce
	MAC         string `json:"mac,omitempty"`
	PayloadHex  string `json:"payload_hex,omitempty"`
	PayloadText string `json:"payload_text,omitempty"`
	Reason      *int   `json:"reason,omitempty"`
	SubReason   *int   `json:"sub_reason,omitempty"`
	ExtraHex    string `json:"extra_hex,omitempty"`
}

// BuildReport converts a scan into the JSON document form.
func BuildReport(source, kind string, safHint int, res ScanResult) *Report {
	r := &Report{
		Source:  source,
		Format:  kind,
		SAFHint: safHint,
		Stats: ReportStats{
			Packets:      len(res.Frames),
			Invalid:      res.Invalid,
			SkippedBytes: res.Skipped,
		},
	}
	for _, f := range res.Frames {
		if f.Valid {
			r.Stats.Valid++
		}
		rp := ReportPacket{Offset: f.Offset, Total: f.Total, Valid: f.Valid, Error: f.Err}
		if f.Packet != nil {
			p := f.Packet
			rp.Index = len(r.Packets)
			rp.LenField = int(p.LenField)
			rp.Version = int(p.Version)
			rp.AppType = int(p.AppType)
			rp.SN = int(p.SN)
			rp.NR = int(p.NR)
			rp.ALEType = int(p.Type)
			rp.ALETypeName = p.TypeName()
			rp.CRC = fmt.Sprintf("%04x", p.CRC)
			if p.HasIDs {
				rp.AU1 = &ReportAU1{
					Caller:       fmt.Sprintf("%08x", p.CallerID),
					Callee:       fmt.Sprintf("%08x", p.CalleeID),
					ServiceClass: int(p.ServiceClass),
				}
			}
			if p.HasLocalID {
				rp.AU2 = &ReportAU2{LocalID: fmt.Sprintf("%08x", p.LocalID)}
			}
		}
		if f.SAPDU != nil {
			rp.SAPDU = reportSAPDU(f.SAPDU)
		}
		r.Packets = append(r.Packets, rp)
	}
	return r
}

func reportSAPDU(s *SAPDU) *ReportSAPDU {
	rs := &ReportSAPDU{
		Type:      int(s.Type),
		Name:      s.Name(),
		Direction: int(s.Direction),
		SAF:       s.SAF,
	}
	if s.SA != 0 {
		rs.SA = fmt.Sprintf("%06x", s.SA)
	}
	switch s.Type {
	case SAPDUTypeAU1:
		rs.RB = hex.EncodeToString(s.Random)
	case SAPDUTypeAU2:
		rs.RA = hex.EncodeToString(s.Random)
	}
	rs.MAC = hex.EncodeToString(s.MAC)
	rs.PayloadHex = hex.EncodeToString(s.Payload)
	if utf8.Valid(s.Payload) && len(s.Payload) > 0 && printable(s.Payload) {
		rs.PayloadText = string(s.Payload)
	}
	if s.Type == SAPDUTypeDI {
		reason, sub := int(s.Reason), int(s.SubReason)
		rs.Reason, rs.SubReason = &reason, &sub
	}
	rs.ExtraHex = hex.EncodeToString(s.Extra)
	return rs
}

func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
