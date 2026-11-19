// stream - deterministic byte-stream sender and receiver for rssp2d E2E tests.
//
// Build:
//
//	go build -o stream.exe .
//
// Usage:
//
//	stream gen     --pattern 10485760 --out payload.bin
//	stream send    --listen 127.0.0.1:9501 --file payload.bin
//	stream send    --listen 127.0.0.1:9501 --records 30000 --record-size 64
//	stream send    --listen 127.0.0.1:9501 --pattern 1048576 --rate 262144
//	stream send    --connect 127.0.0.1:9501 --file payload.bin
//	stream receive --listen 127.0.0.1:9501 --out recv.bin [--expect-sha HEX]
//	stream echo    --listen 127.0.0.1:9501
//	stream echo    --connect 127.0.0.1:9501 --file payload.bin
//	stream udpsend     --listen 127.0.0.1:5353 --connect 127.0.0.1:9501 --file payload.bin [--dgram 1200] [--gap 1ms]
//	stream udpreceive  --listen 127.0.0.1:5353 --out recv.bin --expect-size 70000
//
// The udp modes act as the local app of a local.type udp tunnel: --listen
// is the app's bound address (the tunnel's local.remote), --connect its
// tunnel endpoint. Datagram boundaries do not cross the tunnel, so the
// hashes compare over the reassembled byte stream.
//
// A send reports the SHA-256 of what it wrote; a receive reports the SHA-256
// of what it read, so the two can be compared directly. gen writes the same
// deterministic payload to a file for tools that need one (the reference
// peer sends from a file).
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

func main() {
	args := os.Args[1:]
	if len(args) < 1 || len(args[0]) == 0 || args[0][0] == '-' {
		log.Fatalf("usage: stream gen|send|receive|echo|udpsend|udpreceive [flags]")
	}
	mode := args[0]

	var (
		listen   = flag.String("listen", "", "address to listen on")
		connect  = flag.String("connect", "", "address to connect to instead of listening")
		file     = flag.String("file", "", "payload file (send mode)")
		records  = flag.Int("records", 0, "number of records to generate (send mode)")
		recSize  = flag.Int("record-size", 64, "record size in bytes")
		pattern  = flag.Int("pattern", 0, "generate this many bytes of a deterministic pattern")
		rate     = flag.Int("rate", 0, "maximum write rate in bytes per second (0 = unlimited)")
		out      = flag.String("out", "", "output file (receive mode)")
		expect   = flag.String("expect-sha", "", "expected SHA-256 of the received stream")
		expectN  = flag.Int("expect-size", 0, "stop after this many bytes (receive mode)")
		timeout  = flag.Duration("timeout", 120*time.Second, "overall timeout")
		progress = flag.Bool("progress", false, "print progress once per second")
		dgram    = flag.Int("dgram", 1200, "datagram payload size in bytes (udpsend)")
		gap      = flag.Duration("gap", time.Millisecond, "pause between datagrams (udpsend)")
	)
	flag.CommandLine.Parse(args[1:])

	if mode == "udpsend" || mode == "udpreceive" {
		runUDP(mode, *listen, *connect, *file, *records, *recSize, *pattern, *dgram, *gap, *out, *expect, *expectN, *timeout)
		return
	}

	if mode == "gen" {
		payload, err := buildPayload(*file, *records, *recSize, *pattern)
		if err != nil {
			log.Fatalf("payload: %v", err)
		}
		if *out == "" {
			log.Fatalf("gen needs --out")
		}
		if err := os.WriteFile(*out, payload, 0o644); err != nil {
			log.Fatalf("write: %v", err)
		}
		sum := sha256.Sum256(payload)
		fmt.Printf("wrote %d bytes sha256=%s\n", len(payload), hex.EncodeToString(sum[:]))
		return
	}

	addr := *listen
	if *connect != "" {
		addr = *connect
	}
	if addr == "" {
		log.Fatalf("either --listen or --connect is required")
	}

	var conn net.Conn
	var err error
	if *connect != "" {
		conn, err = net.DialTimeout("tcp", addr, 10*time.Second)
	} else {
		ln, lerr := net.Listen("tcp", addr)
		if lerr != nil {
			log.Fatalf("listen %s: %v", addr, lerr)
		}
		fmt.Printf("listening on %s\n", ln.Addr())
		conn, err = ln.Accept()
	}
	if err != nil {
		log.Fatalf("connection: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(*timeout))

	switch mode {
	case "send":
		payload, err := buildPayload(*file, *records, *recSize, *pattern)
		if err != nil {
			log.Fatalf("payload: %v", err)
		}
		n, sum, err := send(conn, payload, *rate, *progress)
		fmt.Printf("sent %d bytes sha256=%s\n", n, sum)
		if err != nil {
			log.Fatalf("send: %v", err)
		}
	case "receive":
		n, sum, err := receive(conn, *out, *progress, *expectN)
		fmt.Printf("received %d bytes sha256=%s\n", n, sum)
		if err != nil {
			log.Fatalf("receive: %v", err)
		}
		if *expect != "" && *expect != sum {
			log.Fatalf("sha256 mismatch: want %s got %s", *expect, sum)
		}
		if *expectN > 0 && n != *expectN {
			log.Fatalf("size mismatch: want %d got %d", *expectN, n)
		}
	case "echo":
		if *file != "" {
			// Full-duplex check: send the payload while reading the same
			// number of bytes back, and compare. Write from a separate
			// goroutine so a full-duplex peer cannot deadlock both directions.
			payload, err := os.ReadFile(*file)
			if err != nil {
				log.Fatalf("payload: %v", err)
			}
			errc := make(chan error, 1)
			go func() {
				_, werr := io.Copy(conn, bytes.NewReader(payload))
				closeWrite(conn)
				errc <- werr
			}()
			h := sha256.New()
			n, rerr := io.CopyN(h, conn, int64(len(payload)))
			werr := <-errc
			got := hex.EncodeToString(h.Sum(nil))
			want := sha256.Sum256(payload)
			wantHex := hex.EncodeToString(want[:])
			match := n == int64(len(payload)) && got == wantHex
			fmt.Printf("echo sent=%d recv=%d match=%v sha256=%s\n", len(payload), n, match, got)
			if rerr != nil {
				log.Fatalf("echo read: %v", rerr)
			}
			if werr != nil {
				log.Fatalf("echo write: %v", werr)
			}
			if !match {
				log.Fatalf("echo mismatch: want %s got %s", wantHex, got)
			}
			return
		}
		n, err := io.Copy(conn, conn)
		fmt.Printf("echoed %d bytes\n", n)
		if err != nil {
			log.Fatalf("echo: %v", err)
		}
	default:
		log.Fatalf("unknown mode %q (want send|receive|echo)", mode)
	}
}

func buildPayload(file string, records, recSize, pattern int) ([]byte, error) {
	if file != "" {
		return os.ReadFile(file)
	}
	if records > 0 {
		buf := make([]byte, records*recSize)
		for i := 0; i < records; i++ {
			rec := buf[i*recSize : (i+1)*recSize]
			binary.BigEndian.PutUint64(rec, uint64(i))
			for j := 8; j < len(rec); j++ {
				rec[j] = byte((i*131 + j*7) & 0xff)
			}
		}
		return buf, nil
	}
	if pattern > 0 {
		buf := make([]byte, pattern)
		for i := range buf {
			buf[i] = byte(i % 251)
		}
		return buf, nil
	}
	return nil, fmt.Errorf("nothing to send: give --file, --records or --pattern")
}

func send(conn net.Conn, payload []byte, rate int, progress bool) (int, string, error) {
	h := sha256.New()
	written := 0
	start := time.Now()
	lastReport := start
	for written < len(payload) {
		chunk := len(payload) - written
		if chunk > 4096 {
			chunk = 4096
		}
		if rate > 0 {
			// Do not run ahead of the configured rate.
			want := time.Duration(float64(written) / float64(rate) * float64(time.Second))
			if wait := want - time.Since(start); wait > 0 {
				time.Sleep(wait)
			}
		}
		n, err := conn.Write(payload[written : written+chunk])
		h.Write(payload[written : written+n])
		written += n
		if err != nil {
			closeWrite(conn)
			return written, hex.EncodeToString(h.Sum(nil)), err
		}
		if progress && time.Since(lastReport) >= time.Second {
			lastReport = time.Now()
			fmt.Printf("progress %d/%d bytes\n", written, len(payload))
		}
	}
	closeWrite(conn)
	return written, hex.EncodeToString(h.Sum(nil)), nil
}

func receive(conn net.Conn, out string, progress bool, limit int) (int, string, error) {
	var sink io.Writer = io.Discard
	var f *os.File
	if out != "" {
		var err error
		f, err = os.Create(out)
		if err != nil {
			return 0, "", err
		}
		defer f.Close()
		sink = f
	}
	h := sha256.New()
	buf := make([]byte, 4096)
	total := 0
	lastReport := time.Now()
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			sink.Write(buf[:n])
			total += n
			if progress && time.Since(lastReport) >= time.Second {
				lastReport = time.Now()
				fmt.Printf("progress %d bytes\n", total)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return total, hex.EncodeToString(h.Sum(nil)), err
		}
		if limit > 0 && total >= limit {
			break
		}
	}
	return total, hex.EncodeToString(h.Sum(nil)), nil
}

// runUDP implements the udpsend and udpreceive modes: one bound socket
// standing in for the local app of a udp tunnel.
func runUDP(mode, listen, connect, file string, records, recSize, pattern, dgram int, gap time.Duration, out, expect string, expectN int, timeout time.Duration) {
	if listen == "" {
		log.Fatalf("%s needs --listen (the app address)", mode)
	}
	ua, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		log.Fatalf("resolve %s: %v", listen, err)
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		log.Fatalf("bind %s: %v", listen, err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(timeout))

	if mode == "udpsend" {
		if connect == "" {
			log.Fatalf("udpsend needs --connect (the tunnel's listen address)")
		}
		dst, err := net.ResolveUDPAddr("udp", connect)
		if err != nil {
			log.Fatalf("resolve %s: %v", connect, err)
		}
		payload, err := buildPayload(file, records, recSize, pattern)
		if err != nil {
			log.Fatalf("payload: %v", err)
		}
		h := sha256.New()
		for off := 0; off < len(payload); off += dgram {
			end := off + dgram
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := pc.WriteToUDP(payload[off:end], dst); err != nil {
				log.Fatalf("sendto: %v", err)
			}
			h.Write(payload[off:end])
			if end < len(payload) && gap > 0 {
				time.Sleep(gap)
			}
		}
		fmt.Printf("udpsent %d bytes sha256=%s\n", len(payload), hex.EncodeToString(h.Sum(nil)))
		return
	}

	// udpreceive
	var sink io.Writer = io.Discard
	if out != "" {
		f, err := os.Create(out)
		if err != nil {
			log.Fatalf("create %s: %v", out, err)
		}
		defer f.Close()
		sink = f
	}
	h := sha256.New()
	buf := make([]byte, 65536)
	total := 0
	for expectN <= 0 || total < expectN {
		n, _, err := pc.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("udpreceive after %d bytes: %v", total, err)
		}
		h.Write(buf[:n])
		if _, err := sink.Write(buf[:n]); err != nil {
			log.Fatalf("write: %v", err)
		}
		total += n
	}
	sum := hex.EncodeToString(h.Sum(nil))
	fmt.Printf("udpreceived %d bytes sha256=%s\n", total, sum)
	if expect != "" && expect != sum {
		log.Fatalf("sha256 mismatch: want %s got %s", expect, sum)
	}
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

var _ = bytes.Equal
