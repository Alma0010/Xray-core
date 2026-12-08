package tls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lingulingo/tlsprint/hello"
	"github.com/lingulingo/tlsprint/ja4"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

type probeRecordingConn struct {
	net.Conn
	read bytes.Buffer
}

func (c *probeRecordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	_, _ = c.read.Write(p[:n])
	return n, err
}

func TestProbeHelloOptInAndConnectionIsolation(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.DNSNames("test.invalid"))
	pem, key := certificate.ToPEM()
	pair, err := tls.X509KeyPair(pem, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("failed to trust test certificate")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	var callbackCount atomic.Int32
	serverConfig := &tls.Config{Certificates: []tls.Certificate{pair}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		callbackCount.Add(1)
		return nil, nil
	}}
	type result struct {
		hello       ProbeHello
		ok          bool
		fingerprint string
		wireJA4     string
		err         error
	}
	run := func() result {
		results := make(chan result, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				results <- result{err: err}
				return
			}
			recorded := &probeRecordingConn{Conn: conn}
			wrapped := Server(recorded, serverConfig).(*Conn)
			defer wrapped.Close()
			err = wrapped.Handshake()
			metadata, ok := wrapped.ProbeHello()
			fingerprint, _ := wrapped.ProbeJA4()
			var wireJA4 string
			if ch, _, parseErr := hello.ParseRecord(recorded.read.Bytes()); parseErr == nil {
				if f, computeErr := ja4.Compute(ch); computeErr == nil {
					wireJA4 = f.String()
				}
			}
			results <- result{hello: metadata, ok: ok, fingerprint: fingerprint, wireJA4: wireJA4, err: err}
		}()
		client, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", listener.Addr().String(),
			&tls.Config{RootCAs: pool, ServerName: "test.invalid"})
		if err != nil {
			t.Fatal(err)
		}
		_ = client.Close()
		return <-results
	}
	if got := run(); got.err != nil || got.ok {
		t.Fatalf("disabled capture: %+v", got)
	}
	releaseA := AcquireProbeHelloPort(port)
	releaseB := AcquireProbeHelloPort(port)
	releaseA()
	first := run()
	second := run()
	if first.err != nil || second.err != nil || !first.ok || !second.ok || first.hello.Truncated || second.hello.Truncated ||
		len(first.hello.ConnectionID) != 32 || first.hello.ConnectionID == second.hello.ConnectionID ||
		len(first.hello.Fingerprint) != 64 || first.hello.Fingerprint != second.hello.Fingerprint ||
		first.wireJA4 == "" || first.fingerprint != first.wireJA4 ||
		second.wireJA4 == "" || second.fingerprint != second.wireJA4 {
		t.Fatalf("opt-in connection capture: %+v %+v", first, second)
	}
	releaseB()
	releaseB()
	if got := run(); got.err != nil || got.ok {
		t.Fatalf("released capture: %+v", got)
	}
	if callbackCount.Load() != 4 {
		t.Fatalf("existing callback was not preserved: %d", callbackCount.Load())
	}
}

func TestProbeHelloBoundsUntrustedFields(t *testing.T) {
	info := &tls.ClientHelloInfo{CipherSuites: make([]uint16, 65), SupportedProtos: []string{"abcdefghijklmnopqrstuvwxyz0123456789"}}
	capture := newProbeHelloCapture()
	capture.record(info)
	result, ok := capture.snapshot()
	if !ok || !result.Truncated || len(result.Fingerprint) != 64 {
		t.Fatalf("unexpected bounded metadata: %+v", result)
	}
}

func TestProbeJA4MatchesSpecificationVectorAndRejectsTruncation(t *testing.T) {
	info := &tls.ClientHelloInfo{
		CipherSuites: []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d,
			0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		SupportedVersions: []uint16{0x0304, 0x0303}, SupportedProtos: []string{"h2"},
		SignatureSchemes: []tls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
	capture := newProbeHelloCapture()
	capture.record(info)
	got, ok := capture.ja4Fingerprint()
	if !ok || got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("unexpected JA4 %q, available=%v", got, ok)
	}
	info.Extensions = append(info.Extensions, make([]uint16, 65)...)
	capture.record(info)
	if _, ok := capture.ja4Fingerprint(); ok {
		t.Fatal("truncated ClientHello must not produce a JA4 match")
	}
}
