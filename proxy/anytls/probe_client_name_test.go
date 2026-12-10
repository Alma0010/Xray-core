package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"testing"

	sessionctx "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestProbeClientNameIsScopedToEnabledListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	connection, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	base := sessionctx.ContextWithContent(context.Background(), &sessionctx.Content{})
	s := &session{conn: connection, handshakeDone: true}
	content := sessionctx.ContentFromContext(s.dispatchContext(base, &stream{}))
	if content.Attribute("probe_anytls_client_name") != "" {
		t.Fatal("disabled capture exposed metadata")
	}
	release := tls.AcquireProbeHelloPort(uint16(listener.Addr().(*net.TCPAddr).Port))
	defer release()
	content = sessionctx.ContentFromContext(s.dispatchContext(base, &stream{}))
	if content.Attribute("probe_anytls_client_name") != "absent" {
		t.Fatal("missing client name was not captured")
	}
	s.clientNamePresent = true
	s.clientNameDigest = probeClientDigest("sing-anytls/0.0.12")
	content = sessionctx.ContentFromContext(s.dispatchContext(base, &stream{}))
	if content.Attribute("probe_anytls_client_name") != "present" {
		t.Fatal("declared client name was not captured")
	}
	want := sha256.Sum256([]byte("sing-anytls/0.0.12"))
	if content.Attribute("probe_anytls_client_digest") != hex.EncodeToString(want[:]) {
		t.Fatal("bounded digest was not attached to the authenticated stream")
	}
	s.clientNameMatch = true
	content = sessionctx.ContentFromContext(s.dispatchContext(base, &stream{}))
	if content.Attribute("probe_anytls_client_0011") != "match" {
		t.Fatal("exact client name match was not attached to the stream")
	}
}

func TestProbeClientDigestRejectsUnboundedAndNonPrintableNames(t *testing.T) {
	for _, name := range []string{"", strings.Repeat("a", 129), "name\nother", "名字"} {
		if probeClientDigest(name) != "" {
			t.Fatalf("accepted invalid client name %q", name)
		}
	}
	if len(probeClientDigest("sing-anytls/0.0.11")) != 64 {
		t.Fatal("valid client name did not produce a digest")
	}
}
