package tls

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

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
		hello ProbeHello
		ok    bool
		err   error
	}
	run := func() result {
		results := make(chan result, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				results <- result{err: err}
				return
			}
			wrapped := Server(conn, serverConfig).(*Conn)
			defer wrapped.Close()
			err = wrapped.Handshake()
			hello, ok := wrapped.ProbeHello()
			results <- result{hello: hello, ok: ok, err: err}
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
		len(first.hello.Fingerprint) != 64 || first.hello.Fingerprint != second.hello.Fingerprint {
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
