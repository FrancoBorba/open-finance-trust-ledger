package mtls

import (
	"context"
	"net/http"

	apierror "github.com/FrancoBorba/open-finance-trust-ledger/trust-gateway/internal/apierror"
)

type contextKey string

const clientIdentityKey contextKey = "ofb_client_identity"

func Middleware(next http.Handler) http.Handler {

	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {

			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				apierror.Write(w, http.StatusUnauthorized, "UNAUTHORIZED", "mTLS Required",
					"A client certificate is required.")
				return
			}

			leafCert := r.TLS.PeerCertificates[0]
			identity := ExtractClientIdentity(leafCert)

			ctx := context.WithValue(r.Context(), clientIdentityKey, identity)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
}

// IdentityFromContext returns the client identity stored by Middleware in the request context.
func IdentityFromContext(ctx context.Context) (ClientIdentity, bool) {
	id, ok := ctx.Value(clientIdentityKey).(ClientIdentity)
	return id, ok
}
