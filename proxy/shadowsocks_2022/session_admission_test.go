package shadowsocks_2022

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthenticatedSessionAdmission(t *testing.T) {
	m := NewUDPSessionManager(time.Minute)
	m.capacity = 1
	packet := DecodedUDPPacket{SessionID: 1, PacketID: 2}
	key := []byte("fixture")
	var accepted atomic.Int32
	var workers sync.WaitGroup
	for i := 0; i < 16; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if _, err := m.accept(packet, nil, key, nil); err == nil {
				accepted.Add(1)
			}
		}()
	}
	workers.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("admitted %d copies", accepted.Load())
	}
	s := m.lookup(1)
	s.LastActive.Store(123)
	if _, err := m.accept(packet, nil, key, nil); err == nil || s.LastActive.Load() != 123 {
		t.Fatal("duplicate refreshed session")
	}
	if _, err := m.accept(DecodedUDPPacket{SessionID: 2}, nil, key, nil); err == nil || m.lookup(2) != nil {
		t.Fatal("capacity exceeded")
	}
	m.retire(s)
	next := m.lookup(1)
	if next == s || next.udpReplyState != s.udpReplyState {
		t.Fatal("reply identity changed on link retirement")
	}
	if _, err := m.accept(packet, nil, key, nil); err == nil {
		t.Fatal("retirement lost replay history")
	}
	packet.PacketID = 1
	if _, err := m.accept(packet, nil, []byte("other"), nil); err == nil {
		t.Fatal("owner changed")
	}
	if _, err := m.accept(packet, nil, key, nil); err != nil {
		t.Fatalf("out-of-order packet: %v", err)
	}
	m.retire(s)
	if m.lookup(1) != next {
		t.Fatal("stale callback changed session")
	}
}

func TestInvalidAESDoesNotAllocateOrRefresh(t *testing.T) {
	method, err := GetCipherMethod("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	m := NewUDPSessionManager(time.Minute)
	header := make([]byte, 16)
	key := make([]byte, 16)
	if _, err := m.decodeAES(method, key, nil, 1, 1, header, nil); err == nil || m.lookup(1) != nil {
		t.Fatal("invalid record allocated a session")
	}
	packet, err := m.accept(DecodedUDPPacket{SessionID: 1}, nil, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	packet.session.LastActive.Store(123)
	if _, err := m.decodeAES(method, key, nil, 1, 1, header, nil); err == nil || packet.session.LastActive.Load() != 123 {
		t.Fatal("invalid record refreshed a session")
	}
}
