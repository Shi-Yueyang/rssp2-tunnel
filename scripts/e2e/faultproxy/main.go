// faultproxy: a small TCP relay used by the RSSP-2 end-to-end tests.
//
// It sits between the tool and the reference peer so that traffic can be
// observed, captured, and (in later modes) damaged in a controlled way.
//
// Build:
//   go build -o faultproxy.exe .
// Run:
//   faultproxy --listen 127.0.0.1:4121 --target 127.0.0.1:4120 \
//              --log relay.log --pcap capture.pcap
//
// The pcap output is a plain libpcap file (LINKTYPE_RAW, IPv4/TCP with
// loopback addresses) so Wireshark can open it directly.
// Every relayed chunk becomes one TCP segment; TCP sequence numbers are
// synthetic but continuous, which is all a reassembling reader needs.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:4121", "address to listen on")
	target := flag.String("target", "127.0.0.1:4120", "address to forward to")
	logPath := flag.String("log", "", "file to write chunk log to (default stderr)")
	pcapPath := flag.String("pcap", "", "file to write a libpcap capture to")
	quiet := flag.Bool("quiet", false, "do not dump payload hex")
	fdir := flag.String("fault-dir", "both", "direction faults apply to: c2s, s2c or both")
	delayMs := flag.Int("delay", 0, "delay every forwarded chunk by this many ms")
	dropAfter := flag.Int("drop-after", 0, "close the connection after this many chunks in fault-dir")
	pauseAfter := flag.Int("pause-after", 0, "pause forwarding after this many chunks in fault-dir")
	pauseMs := flag.Int("pause-ms", 0, "pause length in ms (used with --pause-after)")
	truncAfter := flag.Int("truncate-after", 0, "truncate this chunk in fault-dir")
	truncBytes := flag.Int("truncate-bytes", 0, "keep only this many bytes of the truncated chunk")
	flipAfter := flag.Int("flip-after", 0, "flip one bit in this chunk in fault-dir")
	flipOffset := flag.Int("flip-offset", 0, "byte offset to flip (default 0)")
	dupAfter := flag.Int("duplicate-after", 0, "forward this chunk in fault-dir twice")
	flag.Parse()

	fault := &faults{
		dir:          *fdir,
		delayMs:      *delayMs,
		dropAfter:    *dropAfter,
		pauseAfter:   *pauseAfter,
		pauseMs:      *pauseMs,
		truncAfter:   *truncAfter,
		truncBytes:   *truncBytes,
		flipAfter:    *flipAfter,
		flipOffset:   *flipOffset,
		duplicateAfter: *dupAfter,
	}

	logOut := io.Writer(os.Stderr)
	if *logPath != "" {
		f, err := os.Create(*logPath)
		if err != nil {
			log.Fatalf("create log: %v", err)
		}
		defer f.Close()
		logOut = f
	}
	logger := log.New(logOut, "", log.Lmicroseconds)

	var capw *pcapWriter
	if *pcapPath != "" {
		var err error
		capw, err = newPcapWriter(*pcapPath)
		if err != nil {
			log.Fatalf("create pcap: %v", err)
		}
		defer capw.Close()
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	logger.Printf("relay %s -> %s", *listen, *target)

	for {
		conn, err := ln.Accept()
		if err != nil {
			logger.Printf("accept: %v", err)
			return
		}
		go handle(conn, *target, logger, !*quiet, capw, fault)
	}
}

func handle(client net.Conn, target string, logger *log.Logger, dump bool, capw *pcapWriter, fault *faults) {
	defer client.Close()

	server, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		logger.Printf("dial %s: %v", target, err)
		return
	}
	defer server.Close()
	logger.Printf("connected %s <-> %s", client.RemoteAddr(), server.RemoteAddr())

	var sess *pcapSession
	if capw != nil {
		cp := client.RemoteAddr().(*net.TCPAddr).Port
		sp := server.RemoteAddr().(*net.TCPAddr).Port
		sess = capw.NewSession(uint16(cp), uint16(sp))
	}

	var wg sync.WaitGroup
	wg.Add(2)
	st := &faultState{}
	go pump("c->s", client, server, logger, dump, capw, sess, fault, st, &wg)
	go pump("s->c", server, client, logger, dump, capw, sess, fault, st, &wg)
	wg.Wait()
	logger.Printf("closed %s", client.RemoteAddr())
}

// faults describes the deliberate damage a run may apply. Zero values mean
// "do nothing", so a plain relay uses none of them.
type faults struct {
	dir            string
	delayMs        int
	dropAfter      int
	pauseAfter     int
	pauseMs        int
	truncAfter     int
	truncBytes     int
	flipAfter      int
	flipOffset     int
	duplicateAfter int
}

type faultState struct {
	mu    sync.Mutex
	count int
}

// applies reports whether the fault set targets this direction.
func (f *faults) applies(dir string) bool {
	return f.dir == "both" || (f.dir == "c2s" && dir == "c->s") || (f.dir == "s2c" && dir == "s->c")
}

func pump(dir string, src, dst net.Conn, logger *log.Logger, dump bool,
	capw *pcapWriter, sess *pcapSession, fault *faults, st *faultState, wg *sync.WaitGroup) {
	defer wg.Done()
	defer dst.Close()

	buf := make([]byte, 4096)
	var total int
	for {
		n, err := src.Read(buf)
		if n > 0 {
			total += n
			payload := buf[:n]

			count := 0
			if fault.applies(dir) {
				st.mu.Lock()
				st.count++
				count = st.count
				st.mu.Unlock()
			}

			if fault.delayMs > 0 {
				time.Sleep(time.Duration(fault.delayMs) * time.Millisecond)
			}
			if count != 0 && count == fault.pauseAfter && fault.pauseMs > 0 {
				logger.Printf("%s paused %d ms", dir, fault.pauseMs)
				time.Sleep(time.Duration(fault.pauseMs) * time.Millisecond)
			}
			if count != 0 && count == fault.dropAfter {
				logger.Printf("%s dropped connection after chunk %d", dir, count)
				src.Close()
				return
			}
			if count != 0 && count == fault.truncAfter && fault.truncBytes >= 0 && fault.truncBytes < n {
				logger.Printf("%s truncated chunk %d from %d to %d bytes", dir, count, n, fault.truncBytes)
				payload = payload[:fault.truncBytes]
			}
			if count != 0 && count == fault.flipAfter {
				off := fault.flipOffset
				if off >= 0 && off < len(payload) {
					mod := append([]byte(nil), payload...)
					mod[off] ^= 0x01
					logger.Printf("%s flipped bit at offset %d of chunk %d", dir, off, count)
					payload = mod
				}
			}

			if dump {
				logger.Printf("%s %d bytes (total %d): %s", dir, len(payload), total, hex.EncodeToString(payload))
			} else {
				logger.Printf("%s %d bytes (total %d)", dir, len(payload), total)
			}
			if capw != nil && sess != nil {
				capw.WriteChunk(sess, dir, payload)
			}
			if _, werr := dst.Write(payload); werr != nil {
				logger.Printf("%s write: %v", dir, werr)
				return
			}
			if count != 0 && count == fault.duplicateAfter {
				logger.Printf("%s duplicated chunk %d", dir, count)
				dst.Write(payload)
			}
		}
		if err != nil {
			if err != io.EOF {
				logger.Printf("%s read: %v", dir, err)
			}
			return
		}
	}
}

// --- libpcap writer -------------------------------------------------------

const linkTypeRaw = 101

type pcapWriter struct {
	mu sync.Mutex
	f  *os.File
	ip uint16
}

type pcapSession struct {
	clientPort, serverPort uint16
	clientSeq, serverSeq   uint32
}

func newPcapWriter(path string) (*pcapWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	w := &pcapWriter{f: f, ip: 1}
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4) // magic
	binary.LittleEndian.PutUint16(hdr[4:], 2)          // major
	binary.LittleEndian.PutUint16(hdr[6:], 4)          // minor
	binary.LittleEndian.PutUint32(hdr[8:], 0)          // thiszone
	binary.LittleEndian.PutUint32(hdr[12:], 0)         // sigfigs
	binary.LittleEndian.PutUint32(hdr[16:], 65535)     // snaplen
	binary.LittleEndian.PutUint32(hdr[20:], linkTypeRaw)
	if _, err := f.Write(hdr); err != nil {
		f.Close()
		return nil, err
	}
	return w, nil
}

func (w *pcapWriter) Close() error { return w.f.Close() }

func (w *pcapWriter) NewSession(clientPort, serverPort uint16) *pcapSession {
	return &pcapSession{
		clientPort: clientPort,
		serverPort: serverPort,
		clientSeq:  1000,
		serverSeq:  500000,
	}
}

// WriteChunk records one TCP segment carrying payload in the given direction.
func (w *pcapWriter) WriteChunk(s *pcapSession, dir string, payload []byte) {
	srcPort, dstPort := s.clientPort, s.serverPort
	var seq uint32
	if dir == "c->s" {
		seq = s.clientSeq
		s.clientSeq += uint32(len(payload))
	} else {
		seq = s.serverSeq
		s.serverSeq += uint32(len(payload))
		srcPort, dstPort = s.serverPort, s.clientPort
	}

	pkt := buildIPv4TCP(srcPort, dstPort, seq, payload, w.ip)
	w.ip++

	rec := make([]byte, 16)
	now := time.Now()
	binary.LittleEndian.PutUint32(rec[0:], uint32(now.Unix()))
	binary.LittleEndian.PutUint32(rec[4:], uint32(now.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(pkt)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(pkt)))

	w.mu.Lock()
	defer w.mu.Unlock()
	w.f.Write(rec)
	w.f.Write(pkt)
}

func buildIPv4TCP(srcPort, dstPort uint16, seq uint32, payload []byte, id uint16) []byte {
	const ipHdrLen, tcpHdrLen = 20, 20
	total := ipHdrLen + tcpHdrLen + len(payload)
	b := make([]byte, total)

	// IPv4 header
	b[0] = 0x45
	b[1] = 0
	binary.BigEndian.PutUint16(b[2:], uint16(total))
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], 0x4000) // DF
	b[8] = 64
	b[9] = 6 // TCP
	copy(b[12:16], []byte{127, 0, 0, 1})
	copy(b[16:20], []byte{127, 0, 0, 1})
	binary.BigEndian.PutUint16(b[10:], checksum(b[:ipHdrLen], 0))

	// TCP header
	t := b[ipHdrLen:]
	binary.BigEndian.PutUint16(t[0:], srcPort)
	binary.BigEndian.PutUint16(t[2:], dstPort)
	binary.BigEndian.PutUint32(t[4:], seq)
	binary.BigEndian.PutUint32(t[8:], 0) // ack
	t[12] = 5 << 4                        // data offset
	t[13] = 0x18                          // PSH|ACK
	binary.BigEndian.PutUint16(t[14:], 65535)
	copy(b[ipHdrLen+tcpHdrLen:], payload)

	// TCP checksum over pseudo-header + segment
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], []byte{127, 0, 0, 1})
	copy(pseudo[4:8], []byte{127, 0, 0, 1})
	pseudo[8] = 0
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:], uint16(tcpHdrLen+len(payload)))
	csum := checksum(append(pseudo, t[:tcpHdrLen+len(payload)]...), 0)
	binary.BigEndian.PutUint16(t[16:], csum)

	return b
}

func checksum(data []byte, initial uint16) uint16 {
	var sum uint32
	sum = uint32(initial)
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

var _ = fmt.Sprintf
