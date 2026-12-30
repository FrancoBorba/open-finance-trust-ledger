package oauth

import (
	"context"
	"fmt"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// ClientFinder is all that this file knows about the registry, so the clients
// can move from a JSON file to a database without any change here.
type ClientFinder interface {
	FindClient(ctx context.Context, clientID string) (Client, error)
}

// openAssertion finds out which registered client signed the assertion. The
// claims it returns were written by that client, but nobody has checked yet
// whether they are acceptable.
func openAssertion(ctx context.Context, clients ClientFinder, assertion string) (Client, jwt.Claims, error) {
	// The bank decides the algorithm, whatever the header says (RFC 8725, 3.1).
	token, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		return Client{}, jwt.Claims{}, fmt.Errorf("malformed assertion: %w", err)
	}

	// Anyone can write any iss. It only says which registration to look up.
	var unverified jwt.Claims
	if err := token.UnsafeClaimsWithoutVerification(&unverified); err != nil {
		return Client{}, jwt.Claims{}, fmt.Errorf("malformed claims: %w", err)
	}
	client, err := clients.FindClient(ctx, unverified.Issuer)
	if err != nil {
		return Client{}, jwt.Claims{}, fmt.Errorf("iss %q: %w", unverified.Issuer, err)
	}

	// The key always comes from the registry. From the header the bank takes
	// only the label, never a key or an address (jwk, jku, x5c, x5u).
	kid := token.Headers[0].KeyID
	key, ok := client.Key(kid)
	if !ok {
		return Client{}, jwt.Claims{}, fmt.Errorf("client %q: unknown kid %q", client.ID, kid)
	}

	var claims jwt.Claims
	if err := token.Claims(key, &claims); err != nil {
		return Client{}, jwt.Claims{}, fmt.Errorf("client %q: bad signature: %w", client.ID, err)
	}

	return client, claims, nil
}
