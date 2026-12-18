package crypto

import (
	"testing"
	"time"
)

func TestSealOpenAndRejections(t *testing.T) {
	secret := "test-super-secret-key"
	guard := NewReplayGuard()
	now := time.Now().UTC()

	env, err := SealAt(secret, []byte(`{"hello":"remotecat"}`), now)
	if err != nil {
		t.Fatalf("SealAt failed: %v", err)
	}
	pt, err := OpenAt(secret, env, guard, now)
	if err != nil {
		t.Fatalf("OpenAt failed: %v", err)
	}
	if string(pt) != `{"hello":"remotecat"}` {
		t.Fatalf("unexpected plaintext: %s", pt)
	}

	// Replay must fail
	if _, err := OpenAt(secret, env, guard, now); err == nil {
		t.Fatalf("expected replay error")
	}

	// Tampered ciphertext must fail HMAC
	env2, _ := SealAt(secret, []byte(`{"ok":true}`), now)
	env2.Ciphertext = env2.Ciphertext + "A"
	if _, err := OpenAt(secret, env2, guard, now); err == nil {
		t.Fatalf("expected tamper error")
	}

	// Wrong secret must fail
	env3, _ := SealAt(secret, []byte(`{"ok":true}`), now)
	if _, err := OpenAt("wrong-secret", env3, guard, now); err == nil {
		t.Fatalf("expected wrong secret error")
	}

	// Expired timestamp must fail
	oldEnv, _ := SealAt(secret, []byte(`{"old":1}`), now.Add(-10*time.Minute))
	if _, err := OpenAt(secret, oldEnv, guard, now); err == nil {
		t.Fatalf("expected skew window error")
	}
}
