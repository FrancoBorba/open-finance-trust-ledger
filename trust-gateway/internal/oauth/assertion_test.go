package oauth

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const testAudience = "https://localhost:8443/token"

type header = map[jose.HeaderKey]any

func goodClaims() map[string]any {
	return map[string]any{
		"iss": "app-gestao",
		"sub": "app-gestao",
		"aud": testAudience,
		"exp": time.Now().Add(time.Minute).Unix(),
		"jti": "id-1",
	}
}

// signAssertion plays the role of the client application.
func signAssertion(t *testing.T, alg jose.SignatureAlgorithm, key any, h header, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, &jose.SignerOptions{ExtraHeaders: h})
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return assertion
}

// replacePart swaps one of the three parts of a JWT and leaves the others alone.
func replacePart(assertion string, index int, content string) string {
	parts := strings.Split(assertion, ".")
	parts[index] = base64.RawURLEncoding.EncodeToString([]byte(content))
	return strings.Join(parts, ".")
}

func TestOpenAssertion(t *testing.T) {
	app, attacker := newRSAKey(t, 2048), newRSAKey(t, 2048)
	registry, err := LoadFileRegistry(writeRegistry(t, clientEntry("app-gestao", signingJWK("key-1", &app.PublicKey))))
	if err != nil {
		t.Fatal(err)
	}

	good := signAssertion(t, jose.PS256, app, header{"kid": "key-1"}, goodClaims())

	unknownClient := goodClaims()
	unknownClient["iss"] = "app-desconhecido"

	// The public key is no secret, so an HMAC made with it proves nothing.
	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&app.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		assertion string
		wantErr   string // empty when the assertion must be opened
	}{
		{"good", good, ""},
		{"exp changed after signing",
			replacePart(good, 1, `{"iss":"app-gestao","sub":"app-gestao","aud":"`+testAudience+`","exp":4102444800,"jti":"id-1"}`),
			"bad signature"},
		{"signed with another key",
			signAssertion(t, jose.PS256, attacker, header{"kid": "key-1"}, goodClaims()),
			"bad signature"},
		{"attacker's key in the header",
			signAssertion(t, jose.PS256, attacker, header{
				"kid": "key-1",
				"jwk": signingJWK("key-1", &attacker.PublicKey),
				"jku": "https://attacker.example/jwks",
				"x5u": "https://attacker.example/cert",
			}, goodClaims()),
			"bad signature"},
		{"unknown kid",
			signAssertion(t, jose.PS256, app, header{"kid": "key-9"}, goodClaims()),
			`unknown kid "key-9"`},
		{"missing kid",
			signAssertion(t, jose.PS256, app, nil, goodClaims()),
			`unknown kid ""`},
		{"unknown client",
			signAssertion(t, jose.PS256, app, header{"kid": "key-1"}, unknownClient),
			ErrUnknownClient.Error()},
		{"RS256",
			signAssertion(t, jose.RS256, app, header{"kid": "key-1"}, goodClaims()),
			"unexpected signature algorithm"},
		{"HS256 with the public key as secret",
			signAssertion(t, jose.HS256, publicKeyBytes, header{"kid": "key-1"}, goodClaims()),
			"unexpected signature algorithm"},
		{"none",
			replacePart(replacePart(good, 0, `{"alg":"none","kid":"key-1"}`), 2, ""),
			"unexpected signature algorithm"},
		{"two assertions", good + " " + good, "malformed assertion"},
		{"empty", "", "malformed assertion"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, claims, err := openAssertion(context.Background(), registry, tt.assertion)

			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if client.ID != "app-gestao" || claims.ID != "id-1" {
					t.Errorf("client = %q, jti = %q, want app-gestao and id-1", client.ID, claims.ID)
				}
				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want it to mention %q", err, tt.wantErr)
			}
			if client.ID != "" {
				t.Errorf("refused, but still returned client %q", client.ID)
			}
		})
	}
}
