package tls

import (
	"crypto/rand"
	"crypto/sha256"
	gotls "crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"sync"

	"github.com/lingulingo/tlsprint/hello"
	"github.com/lingulingo/tlsprint/iana"
	"github.com/lingulingo/tlsprint/ja4"
)

// ProbeHello is bounded metadata for an opt-in TLS connection. The digest is
// based on fields exposed by Go's ClientHelloInfo; it is not JA3/JA4 and does
// not identify the originating implementation.
type ProbeHello struct {
	ConnectionID string
	Fingerprint  string
	Truncated    bool
}

var probePorts = struct {
	sync.RWMutex
	refs map[uint16]int
}{refs: make(map[uint16]int)}

// AcquireProbeHelloPort enables ephemeral capture for a listener port. The
// caller must release it when the opt-in listener stops.
func AcquireProbeHelloPort(port uint16) func() {
	if port == 0 {
		return func() {}
	}
	probePorts.Lock()
	probePorts.refs[port]++
	probePorts.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			probePorts.Lock()
			defer probePorts.Unlock()
			if probePorts.refs[port] <= 1 {
				delete(probePorts.refs, port)
			} else {
				probePorts.refs[port]--
			}
		})
	}
}

// ProbeHelloEnabled reports whether this listener port has opt-in capture.
func ProbeHelloEnabled(addr net.Addr) bool {
	a, ok := addr.(*net.TCPAddr)
	if !ok || a.Port < 1 || a.Port > 65535 {
		return false
	}
	probePorts.RLock()
	enabled := probePorts.refs[uint16(a.Port)] > 0
	probePorts.RUnlock()
	return enabled
}

type probeHelloCapture struct {
	sync.Mutex
	shape      probeHelloShape
	extensions []uint16
	truncated  bool
	value      ProbeHello
	ja4        string
	ready      bool
}

type probeHelloShape struct {
	Version       string
	HasServerName bool
	Versions      []uint16
	Ciphers       []uint16
	Curves        []gotls.CurveID
	Signatures    []gotls.SignatureScheme
	Points        []uint8
	Protocols     []string
}

func newProbeHelloCapture() *probeHelloCapture { return &probeHelloCapture{} }

func (p *probeHelloCapture) record(h *gotls.ClientHelloInfo) {
	if h == nil {
		return
	}
	const limit = 64
	truncated := false
	capValues := func(n int) int {
		if n > limit {
			truncated = true
			return limit
		}
		return n
	}
	versions := append([]uint16(nil), h.SupportedVersions[:capValues(len(h.SupportedVersions))]...)
	ciphers := append([]uint16(nil), h.CipherSuites[:capValues(len(h.CipherSuites))]...)
	curves := append([]gotls.CurveID(nil), h.SupportedCurves[:capValues(len(h.SupportedCurves))]...)
	signatures := append([]gotls.SignatureScheme(nil), h.SignatureSchemes[:capValues(len(h.SignatureSchemes))]...)
	points := append([]uint8(nil), h.SupportedPoints[:capValues(len(h.SupportedPoints))]...)
	protocols := append([]string(nil), h.SupportedProtos[:capValues(len(h.SupportedProtos))]...)
	extensions := append([]uint16(nil), h.Extensions[:capValues(len(h.Extensions))]...)
	for i, proto := range protocols {
		if len(proto) > 32 {
			protocols[i] = proto[:32]
			truncated = true
		}
	}
	p.Lock()
	p.shape = probeHelloShape{"client-hello-v1", h.ServerName != "", versions, ciphers, curves, signatures, points, protocols}
	p.extensions = extensions
	p.truncated = truncated
	p.value.Fingerprint = ""
	p.ja4 = ""
	p.ready = true
	p.Unlock()
}

// ja4Fingerprint is computed on demand after authentication. Incomplete
// ClientHello metadata is deliberately not matched against a JA4 signature.
func (p *probeHelloCapture) ja4Fingerprint() (string, bool) {
	p.Lock()
	defer p.Unlock()
	if !p.ready || p.truncated {
		return "", false
	}
	if p.ja4 != "" {
		return p.ja4, true
	}
	ch := &hello.ClientHello{CipherSuites: p.shape.Ciphers}
	for _, v := range p.shape.Versions {
		if !iana.IsGrease(v) && v > ch.LegacyVersion {
			ch.LegacyVersion = v
		}
	}
	signatures := make([]uint16, len(p.shape.Signatures))
	for i, value := range p.shape.Signatures {
		signatures[i] = uint16(value)
	}
	for _, typ := range p.extensions {
		ext := hello.Extension{Type: typ}
		switch typ {
		case iana.ExtSupportedVersions:
			ext.Data = hello.EncodeSupportedVersions(p.shape.Versions)
		case iana.ExtALPN:
			ext.Data = hello.EncodeALPN(p.shape.Protocols)
		case iana.ExtSignatureAlgorithms:
			ext.Data = hello.EncodeSignatureAlgorithms(signatures)
		}
		ch.Extensions = append(ch.Extensions, ext)
	}
	fingerprint, err := ja4.Compute(ch)
	if err != nil {
		return "", false
	}
	p.ja4 = fingerprint.String()
	return p.ja4, true
}

func (p *probeHelloCapture) snapshot() (ProbeHello, bool) {
	p.Lock()
	defer p.Unlock()
	if !p.ready {
		return ProbeHello{}, false
	}
	// Only authenticated selected-target streams ask for a fingerprint. Avoid
	// generating IDs or hashing arbitrary unauthenticated handshakes.
	if p.value.Fingerprint == "" {
		if p.value.ConnectionID == "" {
			var id [16]byte
			if _, err := rand.Read(id[:]); err != nil {
				return ProbeHello{}, false
			}
			p.value.ConnectionID = hex.EncodeToString(id[:])
		}
		encoded, err := json.Marshal(p.shape)
		if err != nil {
			return ProbeHello{}, false
		}
		sum := sha256.Sum256(encoded)
		p.value.Fingerprint, p.value.Truncated = hex.EncodeToString(sum[:]), p.truncated
	}
	return p.value, true
}
