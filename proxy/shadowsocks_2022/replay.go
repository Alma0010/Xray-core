package shadowsocks_2022

import (
	"bytes"
	"crypto/cipher"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport"
)

const (
	swBlockBitLog = 6                                // 1<<6 == 64 bits
	swBlockBits   = 1 << swBlockBitLog               // 64
	swRingBlocks  = 1 << 7                           // 128
	swBlockMask   = swRingBlocks - 1                 // 127
	swBitMask     = swBlockBits - 1                  // 63
	swSize        = (swRingBlocks - 1) * swBlockBits // 8128
)

type SlidingWindow struct {
	last uint64
	ring [swRingBlocks]uint64
}

func (f *SlidingWindow) Reset() {
	*f = SlidingWindow{}
}

func (f *SlidingWindow) Check(counter uint64) bool {
	switch {
	case counter > f.last:
		return true
	case f.last-counter > swSize:
		return false
	}

	blockIndex := (counter >> swBlockBitLog) & swBlockMask
	bitIndex := counter & swBitMask
	return (f.ring[blockIndex]>>bitIndex)&1 == 0
}

func (f *SlidingWindow) Add(counter uint64) {
	blockIndex := counter >> swBlockBitLog

	if counter > f.last {
		lastBlockIndex := f.last >> swBlockBitLog
		diff := blockIndex - lastBlockIndex
		if diff > swRingBlocks {
			diff = swRingBlocks
		}

		for i := 0; i < int(diff); i++ {
			lastBlockIndex = (lastBlockIndex + 1) & swBlockMask
			f.ring[lastBlockIndex] = 0
		}

		f.last = counter
	}

	blockIndex &= swBlockMask
	bitIndex := counter & swBitMask
	f.ring[blockIndex] |= 1 << bitIndex
}

func (f *SlidingWindow) CheckAndAdd(counter uint64) bool {
	if !f.Check(counter) {
		return false
	}
	f.Add(counter)
	return true
}

type ServerUDPSession struct {
	sync.Mutex
	SessionID  uint64
	Window     *SlidingWindow
	User       *protocol.MemoryUser
	UserPSK    []byte
	LastActive atomic.Int64 // Unix timestamp in seconds

	clientBodyCipher cipher.AEAD

	*udpReplyState

	manager     *UDPSessionManager
	link        atomic.Pointer[transport.Link]
	timer       atomic.Pointer[signal.ActivityTimer]
	currentConn atomic.Value // stores stat.Connection
}

type udpReplyState struct {
	mu                sync.Mutex
	ServerSessionID   uint64
	ServerPacketID    atomic.Uint64
	serverBodyCipher  cipher.AEAD
	serverHeaderBlock cipher.Block
	serverChaCha      cipher.AEAD
}

const maxUDPSessions = 65536

type UDPSessionManager struct {
	mu        sync.Mutex
	sessions  map[uint64]*ServerUDPSession
	timeout   time.Duration
	lastClean int64
	capacity  int
}

func NewUDPSessionManager(timeout time.Duration) *UDPSessionManager {
	if timeout <= 0 {
		timeout = time.Minute
	}
	return &UDPSessionManager{sessions: make(map[uint64]*ServerUDPSession), timeout: timeout, capacity: maxUDPSessions}
}

// Lookup does not allocate a session or extend its lifetime.
func (m *UDPSessionManager) lookup(id uint64) *ServerUDPSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

// Called under m.mu after authentication, or after route selection for a relay.
func (m *UDPSessionManager) create(s *ServerUDPSession, now int64) bool {
	if now-m.lastClean >= 30 {
		m.lastClean = now
		var expired []*ServerUDPSession
		for id, other := range m.sessions {
			if now-other.LastActive.Load() > int64(m.timeout/time.Second) {
				delete(m.sessions, id)
				expired = append(expired, other)
			}
		}
		if len(expired) != 0 {
			go func() {
				for _, old := range expired {
					old.Close()
				}
			}()
		}
	}
	if len(m.sessions) >= m.capacity {
		return false
	}
	m.sessions[s.SessionID] = s
	return true
}

func (m *UDPSessionManager) GetOrCreate(id uint64) *ServerUDPSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().Unix()
	s := m.sessions[id]
	if s == nil {
		s = &ServerUDPSession{SessionID: id, manager: m, udpReplyState: new(udpReplyState)}
		if !m.create(s, now) {
			return nil
		}
	}
	s.LastActive.Store(now)
	return s
}

// Only fully verified packets can commit state. Admission, replay checks, and
// ownership are serialized across all network paths for a client session.
func (m *UDPSessionManager) accept(p DecodedUDPPacket, user *protocol.MemoryUser, key []byte, aead cipher.AEAD) (DecodedUDPPacket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[p.SessionID]
	now := time.Now().Unix()
	if s == nil {
		s = &ServerUDPSession{SessionID: p.SessionID, manager: m, Window: new(SlidingWindow), udpReplyState: new(udpReplyState), User: user, UserPSK: key, clientBodyCipher: aead}
		if !m.create(s, now) {
			return DecodedUDPPacket{}, errors.New("UDP session limit reached")
		}
	}
	if s.User != user && (s.User == nil || user == nil || s.User.Email != user.Email || s.User.Level != user.Level) {
		return DecodedUDPPacket{}, errors.New("UDP session owner changed")
	}
	if s.Window == nil || !bytes.Equal(s.UserPSK, key) || !s.Window.CheckAndAdd(p.PacketID) {
		return DecodedUDPPacket{}, ErrPacketIdNotUnique
	}
	s.LastActive.Store(now)
	p.session = s
	return p, nil
}

// Closing a link must preserve the replay window for the session lifetime.
// A late callback from an old link cannot remove the current generation.
func (m *UDPSessionManager) retire(s *ServerUDPSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[s.SessionID] != s {
		return
	}
	if s.Window == nil {
		delete(m.sessions, s.SessionID)
		return
	}
	next := &ServerUDPSession{SessionID: s.SessionID, manager: m, Window: s.Window, udpReplyState: s.udpReplyState, User: s.User, UserPSK: s.UserPSK, clientBodyCipher: s.clientBodyCipher}
	next.LastActive.Store(s.LastActive.Load())
	m.sessions[s.SessionID] = next
}

func (m *UDPSessionManager) Delete(id uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
}

func (m *UDPSessionManager) EncodeServerPacket(method *CipherMethod, psk []byte, clientSessionID uint64, dest net.Destination, payload []byte) ([]byte, error) {
	sessionItem := m.lookup(clientSessionID)
	if sessionItem == nil {
		return nil, errors.New("unknown UDP session")
	}
	return sessionItem.encodeReply(method, psk, dest, payload)
}

func (sessionItem *ServerUDPSession) encodeReply(method *CipherMethod, psk []byte, dest net.Destination, payload []byte) ([]byte, error) {
	if err := sessionItem.EnsureServerState(method, psk); err != nil {
		return nil, err
	}
	sessionItem.LastActive.Store(time.Now().Unix())
	return sessionItem.EncodeServerPacket(method, sessionItem.SessionID, dest, payload)
}
