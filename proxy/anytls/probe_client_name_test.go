package anytls

import (
	"context"
	"net"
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
	content = sessionctx.ContentFromContext(s.dispatchContext(base, &stream{}))
	if content.Attribute("probe_anytls_client_name") != "present" {
		t.Fatal("declared client name was not captured")
	}
	s.clientNameMatch = true
	content = sessionctx.ContentFromContext(s.dispatchContext(base, &stream{}))
	if content.Attribute("probe_anytls_client_0011") != "match" {
		t.Fatal("exact client name match was not attached to the stream")
	}
}
