package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	EnvelopeVersion = "rc-v1"
	MaxSkew         = 5 * time.Minute
)

// Envelope wraps an AES-256-GCM ciphertext with an outer HMAC-SHA256 signature and anti-replay nonce.
type Envelope struct {
	Version    string `json:"version"`
	Timestamp  int64  `json:"timestamp"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	HMAC       string `json:"hmac"`
}

// Keys holds derived encryption and MAC keys from a shared secret.
type Keys struct {
	EncKey []byte
	MacKey []byte
}

// DeriveKeys deterministically derives separate 32-byte AES-256 and HMAC-SHA256 keys from a secret.
func DeriveKeys(secret string) Keys {
	enc := sha256.Sum256([]byte("remotecat:enc:v1:" + secret))
	mac := sha256.Sum256([]byte("remotecat:mac:v1:" + secret))
	return Keys{EncKey: enc[:], MacKey: mac[:]}
}

func computeMAC(macKey []byte, version string, ts int64, nonce, ct string) string {
	m := hmac.New(sha256.New, macKey)
	fmt.Fprintf(m, "%s|%d|%s|%s", version, ts, nonce, ct)
	return hex.EncodeToString(m.Sum(nil))
}

// Seal encrypts plaintext JSON (or bytes) with AES-256-GCM and signs the envelope with HMAC-SHA256.
func Seal(secret string, plaintext []byte) (Envelope, error) {
	return SealAt(secret, plaintext, time.Now().UTC())
}

// SealAt encrypts plaintext with an explicit timestamp (useful for tests).
func SealAt(secret string, plaintext []byte, now time.Time) (Envelope, error) {
	if secret == "" {
		return Envelope{}, errors.New("empty webhook secret")
	}
	keys := DeriveKeys(secret)
	block, err := aes.NewCipher(keys.EncKey)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Envelope{}, err
	}
	ts := now.Unix()
	nonceHex := hex.EncodeToString(nonce)
	aad := []byte(fmt.Sprintf("%s|%d|%s", EnvelopeVersion, ts, nonceHex))
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	ctB64 := base64.StdEncoding.EncodeToString(ct)
	sig := computeMAC(keys.MacKey, EnvelopeVersion, ts, nonceHex, ctB64)
	return Envelope{
		Version:    EnvelopeVersion,
		Timestamp:  ts,
		Nonce:      nonceHex,
		Ciphertext: ctB64,
		HMAC:       sig,
	}, nil
}

// ReplayGuard prevents replay attacks by tracking seen nonces within MaxSkew.
type ReplayGuard struct {
	mu   sync.Mutex
	seen map[string]int64
}

func NewReplayGuard() *ReplayGuard {
	return &ReplayGuard{seen: make(map[string]int64)}
}

func (g *ReplayGuard) CheckAndRemember(nonce string, ts int64, now time.Time) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	cutoff := now.Unix() - int64(MaxSkew.Seconds()) - 60
	for k, seenTs := range g.seen {
		if seenTs < cutoff {
			delete(g.seen, k)
		}
	}
	if _, exists := g.seen[nonce]; exists {
		return errors.New("replayed nonce rejected")
	}
	g.seen[nonce] = ts
	return nil
}

// Open verifies HMAC-SHA256, checks timestamp skew & replay guard, and decrypts AES-256-GCM.
func Open(secret string, env Envelope, guard *ReplayGuard) ([]byte, error) {
	return OpenAt(secret, env, guard, time.Now().UTC())
}

// OpenAt verifies and decrypts with an explicit reference clock.
func OpenAt(secret string, env Envelope, guard *ReplayGuard, now time.Time) ([]byte, error) {
	if secret == "" {
		return nil, errors.New("empty webhook secret")
	}
	if env.Version != EnvelopeVersion {
		return nil, fmt.Errorf("unsupported envelope version: %q", env.Version)
	}
	diff := now.Unix() - env.Timestamp
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > MaxSkew {
		return nil, errors.New("envelope timestamp outside allowed skew window")
	}
	keys := DeriveKeys(secret)
	expectedMAC := computeMAC(keys.MacKey, env.Version, env.Timestamp, env.Nonce, env.Ciphertext)
	if !hmac.Equal([]byte(expectedMAC), []byte(env.HMAC)) {
		return nil, errors.New("invalid envelope HMAC")
	}
	nonce, err := hex.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce hex: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid ciphertext b64: %w", err)
	}
	if err := guard.CheckAndRemember(env.Nonce, env.Timestamp, now); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(keys.EncKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce length")
	}
	aad := []byte(fmt.Sprintf("%s|%d|%s", env.Version, env.Timestamp, env.Nonce))
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm open failed: %w", err)
	}
	return pt, nil
}

// SealJSON marshals v and encrypts it into an Envelope.
func SealJSON(secret string, v any) (Envelope, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return Envelope{}, err
	}
	return Seal(secret, raw)
}

// OpenJSON decrypts an Envelope and unmarshals JSON into dst.
func OpenJSON(secret string, env Envelope, guard *ReplayGuard, dst any) error {
	raw, err := Open(secret, env, guard)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}
