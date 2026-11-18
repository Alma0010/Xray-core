package shadowsocks

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestInboundSaltScopedByKey(t *testing.T) {
	v := new(Validator)
	account := &MemoryAccount{Key: []byte("sample account key"), CipherType: CipherType_AES_128_GCM}
	salt := []byte("sample salt")
	var granted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v.acceptSalt(account, salt) {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 1 {
		t.Fatalf("accepted %d copies", granted.Load())
	}
	other := *account
	other.Key = []byte("different account")
	if !v.acceptSalt(&other, salt) || !v.acceptSalt(account, []byte("new salt")) {
		t.Fatal("unrelated salt rejected")
	}
}
