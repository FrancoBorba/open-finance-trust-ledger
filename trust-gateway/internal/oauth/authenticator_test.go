package oauth

import (
	"bytes"
	"context"
	"crypto/rsa"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// newTestAuthenticator returns a bank where only app-gestao is registered, and
// the log it writes to.
func newTestAuthenticator(t *testing.T, app *rsa.PrivateKey) (*Authenticator, *bytes.Buffer) {
	t.Helper()
	registry, err := LoadFileRegistry(writeRegistry(t, clientEntry("app-gestao", signingJWK("key-1", &app.PublicKey))))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	return NewAuthenticator(slog.New(slog.NewTextHandler(&logs, nil)), registry, testAudience), &logs
}

func TestAuthenticate(t *testing.T) {
	app := newRSAKey(t, 2048)

	fromNow := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }

	tests := []struct {
		name       string
		change     func(claims map[string]any)
		wantReason string // what the log must say; empty when the client must be accepted
	}{
		{"good", func(map[string]any) {}, ""},

		{"sub different from iss", func(c map[string]any) { c["sub"] = "app-credito" }, "sub is"},
		{"missing sub", func(c map[string]any) { delete(c, "sub") }, "sub is"},

		{"aud of another bank", func(c map[string]any) { c["aud"] = "https://another-bank.example/token" }, "aud is"},
		{"missing aud", func(c map[string]any) { delete(c, "aud") }, "aud is"},
		{"this bank in a list of aud", func(c map[string]any) {
			c["aud"] = []string{"https://another-bank.example/token", testAudience}
		}, ""},

		{"missing jti", func(c map[string]any) { delete(c, "jti") }, "missing jti"},

		{"missing exp", func(c map[string]any) { delete(c, "exp") }, "missing exp"},
		{"expired within the tolerance", func(c map[string]any) { c["exp"] = fromNow(-clockSkew + time.Second) }, ""},
		{"expired", func(c map[string]any) { c["exp"] = fromNow(-clockSkew) }, "expired at"},
		{"longest exp allowed", func(c map[string]any) { c["exp"] = fromNow(maxLifetime + clockSkew) }, ""},
		{"exp too far ahead", func(c map[string]any) { c["exp"] = fromNow(maxLifetime + clockSkew + time.Second) }, "too far ahead"},

		{"nbf in the past", func(c map[string]any) { c["nbf"] = fromNow(-time.Minute) }, ""},
		{"nbf in the future", func(c map[string]any) { c["nbf"] = fromNow(clockSkew + time.Second) }, "not valid before"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The fake clock stands still, so the time limits can be tested exactly.
			synctest.Test(t, func(t *testing.T) {
				authenticator, logs := newTestAuthenticator(t, app)
				claims := goodClaims()
				tt.change(claims)
				assertion := signAssertion(t, jose.PS256, app, header{"kid": "key-1"}, claims)

				client, err := authenticator.Authenticate(context.Background(), jwtBearerType, assertion)

				if tt.wantReason == "" {
					if err != nil || client.ID != "app-gestao" {
						t.Fatalf("client = %q, err = %v, log: %s", client.ID, err, logs)
					}
					return
				}
				checkRefusal(t, client, err, logs.String(), tt.wantReason, assertion)
			})
		})
	}
}

// checkRefusal makes sure that the caller learns nothing, that the log has the
// real reason, and that the assertion itself did not end up there.
func checkRefusal(t *testing.T, client Client, err error, logs, wantReason, assertion string) {
	t.Helper()
	if err != ErrInvalidClient {
		t.Errorf("err = %v, want exactly ErrInvalidClient", err)
	}
	if client.ID != "" {
		t.Errorf("refused, but still returned client %q", client.ID)
	}
	if !strings.Contains(logs, wantReason) {
		t.Errorf("log %q does not mention %q", logs, wantReason)
	}
	for _, part := range strings.Split(assertion, ".") {
		if part != "" && strings.Contains(logs, part) {
			t.Errorf("log contains a part of the assertion: %s", logs)
		}
	}
}

func TestAuthenticateRefusesBeforeReadingClaims(t *testing.T) {
	app, attacker := newRSAKey(t, 2048), newRSAKey(t, 2048)
	good := signAssertion(t, jose.PS256, app, header{"kid": "key-1"}, goodClaims())
	forged := signAssertion(t, jose.PS256, attacker, header{"kid": "key-1"}, goodClaims())

	tests := []struct {
		name          string
		assertionType string
		assertion     string
		wantReason    string
	}{
		{"wrong assertion type", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer", good, "unsupported client_assertion_type"},
		{"missing assertion type", "", good, "unsupported client_assertion_type"},
		{"forged", jwtBearerType, forged, "bad signature"},
		{"not a JWT", jwtBearerType, "not-a-jwt", "malformed assertion"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authenticator, logs := newTestAuthenticator(t, app)
			client, err := authenticator.Authenticate(context.Background(), tt.assertionType, tt.assertion)
			checkRefusal(t, client, err, logs.String(), tt.wantReason, tt.assertion)
		})
	}
}

func TestAuthenticateAcceptsEachAssertionOnce(t *testing.T) {
	app, attacker := newRSAKey(t, 2048), newRSAKey(t, 2048)
	authenticator, logs := newTestAuthenticator(t, app)

	// Neither of these may use up the jti that the good assertion also has.
	forAnotherBank := goodClaims()
	forAnotherBank["aud"] = "https://another-bank.example/token"
	for _, refused := range []string{
		signAssertion(t, jose.PS256, attacker, header{"kid": "key-1"}, goodClaims()),
		signAssertion(t, jose.PS256, app, header{"kid": "key-1"}, forAnotherBank),
	} {
		if _, err := authenticator.Authenticate(context.Background(), jwtBearerType, refused); err == nil {
			t.Fatal("accepted an assertion that should be refused")
		}
	}

	good := signAssertion(t, jose.PS256, app, header{"kid": "key-1"}, goodClaims())
	if _, err := authenticator.Authenticate(context.Background(), jwtBearerType, good); err != nil {
		t.Fatalf("first use was refused, log: %s", logs)
	}

	logs.Reset()
	client, err := authenticator.Authenticate(context.Background(), jwtBearerType, good)
	checkRefusal(t, client, err, logs.String(), "already used", good)
}

func TestAuthenticateSimultaneously(t *testing.T) {
	app := newRSAKey(t, 2048)
	authenticator, _ := newTestAuthenticator(t, app)
	good := signAssertion(t, jose.PS256, app, header{"kid": "key-1"}, goodClaims())

	var accepted atomic.Int32
	var requests sync.WaitGroup
	for range 50 {
		requests.Go(func() {
			if _, err := authenticator.Authenticate(context.Background(), jwtBearerType, good); err == nil {
				accepted.Add(1)
			}
		})
	}
	requests.Wait()

	if n := accepted.Load(); n != 1 {
		t.Errorf("%d requests were accepted, want exactly 1", n)
	}
}
