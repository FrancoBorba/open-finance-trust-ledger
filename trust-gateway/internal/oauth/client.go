// Package oauth is the bank's side of OAuth 2.0: it recognizes the client
// applications that ask for access tokens.
package oauth

import (
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

// minRSAKeyBits comes from FAPI 1.0 Baseline, section 5.2.2.
const minRSAKeyBits = 2048

// ErrUnknownClient means that no application is registered with that client_id.
var ErrUnknownClient = errors.New("unknown client")

// Client is an application registered with the bank.
type Client struct {
	ID   string
	keys map[string]*rsa.PublicKey // indexed by kid
}

// Key returns the client's public key labeled with kid.
func (c Client) Key(kid string) (*rsa.PublicKey, bool) {
	key, ok := c.keys[kid]
	return key, ok
}

// newClient checks every key up front, so a Client never holds a key that the
// bank should not use.
func newClient(id string, jwks jose.JSONWebKeySet) (Client, error) {
	if id == "" {
		return Client{}, errors.New("missing client_id")
	}
	if len(jwks.Keys) == 0 {
		return Client{}, errors.New("jwks has no keys")
	}

	keys := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, jwk := range jwks.Keys {
		key, err := signingKey(jwk)
		if err != nil {
			return Client{}, fmt.Errorf("key %q: %w", jwk.KeyID, err)
		}
		if _, repeated := keys[jwk.KeyID]; repeated {
			return Client{}, fmt.Errorf("key %q: repeated kid", jwk.KeyID)
		}
		keys[jwk.KeyID] = key
	}

	return Client{ID: id, keys: keys}, nil
}

// signingKey extracts the RSA public key from a JWK, or explains why the bank
// must not verify signatures with it.
func signingKey(jwk jose.JSONWebKey) (*rsa.PublicKey, error) {
	if jwk.KeyID == "" {
		return nil, errors.New("missing kid")
	}
	if jwk.Use != "sig" || jwk.Algorithm != string(jose.PS256) {
		return nil, errors.New(`want use "sig" and alg "PS256"`)
	}

	// A private key pasted here by mistake has another type and stops here too.
	key, ok := jwk.Key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	if bits := key.N.BitLen(); bits < minRSAKeyBits {
		return nil, fmt.Errorf("RSA key has %d bits, want at least %d", bits, minRSAKeyBits)
	}

	return key, nil
}
