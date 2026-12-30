package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func newRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signingJWK describes a key the way a well-behaved client would publish it.
func signingJWK(kid string, key any) jose.JSONWebKey {
	return jose.JSONWebKey{KeyID: kid, Key: key, Use: "sig", Algorithm: "PS256"}
}

func clientEntry(id string, keys ...jose.JSONWebKey) map[string]any {
	return map[string]any{"client_id": id, "jwks": jose.JSONWebKeySet{Keys: keys}}
}

// writeRegistry writes a clients file in a temporary directory and returns its path.
func writeRegistry(t *testing.T, entries ...map[string]any) string {
	t.Helper()
	content, err := json.Marshal(map[string]any{"clients": entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "clients.json")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileRegistry(t *testing.T) {
	first, second, other := newRSAKey(t, 2048), newRSAKey(t, 2048), newRSAKey(t, 2048)

	// Both clients have a "key-1": a kid only has meaning inside its own client.
	registry, err := LoadFileRegistry(writeRegistry(t,
		clientEntry("app-gestao", signingJWK("key-1", &first.PublicKey), signingJWK("key-2", &second.PublicKey)),
		clientEntry("app-credito", signingJWK("key-1", &other.PublicKey)),
	))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		clientID string
		kid      string
		want     *rsa.PublicKey // nil when the client has no such key
	}{
		{"app-gestao", "key-1", &first.PublicKey},
		{"app-gestao", "key-2", &second.PublicKey},
		{"app-gestao", "key-3", nil},
		{"app-credito", "key-1", &other.PublicKey},
		{"app-credito", "key-2", nil},
	}

	for _, tt := range tests {
		t.Run(tt.clientID+"/"+tt.kid, func(t *testing.T) {
			client, err := registry.FindClient(context.Background(), tt.clientID)
			if err != nil {
				t.Fatal(err)
			}
			if client.ID != tt.clientID {
				t.Errorf("ID = %q, want %q", client.ID, tt.clientID)
			}

			key, ok := client.Key(tt.kid)
			if ok != (tt.want != nil) {
				t.Fatalf("key found = %v, want %v", ok, tt.want != nil)
			}
			if ok && !key.Equal(tt.want) {
				t.Error("got the wrong key")
			}
		})
	}

	if _, err := registry.FindClient(context.Background(), "app-desconhecido"); !errors.Is(err, ErrUnknownClient) {
		t.Errorf("unknown client: err = %v, want ErrUnknownClient", err)
	}
}

func TestLoadFileRegistryRejects(t *testing.T) {
	private := newRSAKey(t, 2048)
	weak := newRSAKey(t, 1024)
	elliptical, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	good := signingJWK("key-1", &private.PublicKey)
	forEncryption := good
	forEncryption.Use = "enc"
	forRS256 := good
	forRS256.Algorithm = "RS256"

	tests := []struct {
		name    string
		entries []map[string]any
		wantErr string
	}{
		{"private key", []map[string]any{clientEntry("app", signingJWK("key-1", private))}, "not an RSA public key"},
		{"elliptic curve key", []map[string]any{clientEntry("app", signingJWK("key-1", &elliptical.PublicKey))}, "not an RSA public key"},
		{"weak key", []map[string]any{clientEntry("app", signingJWK("key-1", &weak.PublicKey))}, "1024 bits"},
		{"key for encryption", []map[string]any{clientEntry("app", forEncryption)}, `want use "sig"`},
		{"key for another algorithm", []map[string]any{clientEntry("app", forRS256)}, `alg "PS256"`},
		{"missing kid", []map[string]any{clientEntry("app", signingJWK("", &private.PublicKey))}, "missing kid"},
		{"repeated kid", []map[string]any{clientEntry("app", good, good)}, "repeated kid"},
		{"no keys", []map[string]any{clientEntry("app")}, "no keys"},
		{"missing client_id", []map[string]any{clientEntry("", good)}, "missing client_id"},
		{"repeated client_id", []map[string]any{clientEntry("app", good), clientEntry("app", good)}, "repeated client_id"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadFileRegistry(writeRegistry(t, tt.entries...))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want it to mention %q", err, tt.wantErr)
			}
		})
	}
}
