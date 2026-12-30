package oauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

// jwtBearerType is the only client_assertion_type accepted (RFC 7523, 2.2).
const jwtBearerType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// These two limits are our own choice. The specifications allow them but do not
// set a value.
const (
	// clockSkew tolerates small differences between the two clocks.
	clockSkew = 10 * time.Second
	// maxLifetime limits how long a stolen assertion is useful and how long its
	// jti has to be remembered.
	maxLifetime = 5 * time.Minute
)

// ErrInvalidClient is the only refusal callers ever see. Its text is the error
// code of RFC 6749, 5.2.
var ErrInvalidClient = errors.New("invalid_client")

// Authenticator recognizes client applications by their private_key_jwt.
type Authenticator struct {
	logger   *slog.Logger
	clients  ClientFinder
	audience string // identifies this bank in the aud claim
	used     *UsedIDs
}

// NewAuthenticator returns an Authenticator for the bank identified by
// audience, which should be the URL of its token endpoint (OIDC Core, 9).
func NewAuthenticator(logger *slog.Logger, clients ClientFinder, audience string) *Authenticator {
	return &Authenticator{logger: logger, clients: clients, audience: audience, used: NewUsedIDs()}
}

// Authenticate takes the client_assertion_type and client_assertion parameters
// of a request and returns the client that sent it. The reason of a refusal
// goes only to the log: telling it to the caller would help an attacker.
func (a *Authenticator) Authenticate(ctx context.Context, assertionType, assertion string) (Client, error) {
	client, err := a.authenticate(ctx, assertionType, assertion)
	if err != nil {
		a.logger.WarnContext(ctx, "client authentication refused", "reason", err)
		return Client{}, ErrInvalidClient
	}
	return client, nil
}

func (a *Authenticator) authenticate(ctx context.Context, assertionType, assertion string) (Client, error) {
	if assertionType != jwtBearerType {
		return Client{}, fmt.Errorf("unsupported client_assertion_type %q", assertionType)
	}

	client, claims, err := openAssertion(ctx, a.clients, assertion)
	if err != nil {
		return Client{}, err
	}
	if err := checkClaims(claims, client.ID, a.audience, time.Now()); err != nil {
		return Client{}, fmt.Errorf("client %q: %w", client.ID, err)
	}

	// Last of all, so that a refused assertion never uses up the jti of a good one.
	if !a.used.MarkUsed(client.ID, claims.ID, claims.Expiry.Time().Add(clockSkew)) {
		return Client{}, fmt.Errorf("client %q: jti %q already used", client.ID, claims.ID)
	}

	return client, nil
}

// checkClaims decides whether an assertion signed by clientID is acceptable now.
// The Validate method of the jwt package is not enough: it accepts an assertion
// without exp or jti. There is no check for iss because it was used to find the
// client, so it already equals clientID.
func checkClaims(claims jwt.Claims, clientID, audience string, now time.Time) error {
	if claims.Subject != clientID {
		return fmt.Errorf("sub is %q, want the same as iss", claims.Subject)
	}
	if !claims.Audience.Contains(audience) {
		return fmt.Errorf("aud is %q, want %q", claims.Audience, audience)
	}
	if claims.ID == "" {
		return errors.New("missing jti")
	}

	if claims.Expiry == nil {
		return errors.New("missing exp")
	}
	expiry := claims.Expiry.Time()
	if !now.Before(expiry.Add(clockSkew)) {
		return fmt.Errorf("expired at %s", expiry.UTC())
	}
	if expiry.After(now.Add(maxLifetime + clockSkew)) {
		return fmt.Errorf("exp is too far ahead: %s", expiry.UTC())
	}

	// nbf is optional, but must be respected when present (RFC 7523, 3).
	if claims.NotBefore != nil && now.Add(clockSkew).Before(claims.NotBefore.Time()) {
		return fmt.Errorf("not valid before %s", claims.NotBefore.Time().UTC())
	}

	return nil
}
