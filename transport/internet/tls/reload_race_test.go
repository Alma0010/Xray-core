package tls_test

import (
	gotls "crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
	. "github.com/xtls/xray-core/transport/internet/tls"
)

func TestCertificateReloadConcurrentHandshake(t *testing.T) {
	makePair := func(name string) ([]byte, []byte) {
		t.Helper()
		c, _ := cert.MustGenerate(nil, cert.CommonName(name), cert.DNSNames(name))
		return c.ToPEM()
	}
	oldCert, oldKey := makePair("old.example")
	newCert, newKey := makePair("new.example")
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, oldCert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0600); err != nil {
		t.Fatal(err)
	}
	config := (&Config{Certificate: []*Certificate{{
		Certificate: oldCert, Key: oldKey, CertificatePath: certPath, KeyPath: keyPath,
		OcspStapling: 1,
	}}}).GetTLSConfig()
	hello := &gotls.ClientHelloInfo{ServerName: "old.example"}
	before, err := config.GetCertificate(hello)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 8; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, err := config.GetCertificate(hello)
				if err != nil || got.Leaf == nil {
					t.Errorf("certificate unavailable: %v", err)
					return
				}
				_ = got.Leaf.Subject.CommonName
				_ = got.OCSPStaple
			}
		}()
	}
	defer func() { close(stop); readers.Wait() }()
	if err := os.WriteFile(certPath, newCert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, newKey, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		current, err := config.GetCertificate(hello)
		if err == nil && current.Leaf.Subject.CommonName == "new.example" {
			parsed, err := x509.ParseCertificate(before.Certificate[0])
			if err != nil || parsed.Subject.CommonName != "old.example" || before.Leaf.Subject.CommonName != "old.example" {
				t.Fatal("previously returned certificate was mutated")
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("certificate was not reloaded")
}
