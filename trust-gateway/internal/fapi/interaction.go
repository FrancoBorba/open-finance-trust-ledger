package fapi

import (
	"log/slog"
	"net/http"
	"regexp"

	"github.com/FrancoBorba/open-finance-trust-ledger/trust-gateway/internal/apierror"
	"github.com/google/uuid"
)

const interactionIDHeader = "x-fapi-interaction-id"

// The UUID regex validates the strict RFC 4122 format required by Open Finance Brasil.
var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func InteractionID(logger *slog.Logger, next http.Handler) http.Handler {

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		id := r.Header.Get(interactionIDHeader)

		valid := uuidRegex.MatchString(id)
		if !valid {
			id = uuid.NewString()
		}

		w.Header().Set(interactionIDHeader, id)

		logger.Info("request received",
			"interaction_id", id,
			"from_client", valid,
			"method", r.Method,
			"path", r.URL.Path)

		if !valid {
			apierror.Write(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid Interaction ID",
				"The x-fapi-interaction-id header is mandatory and must be a valid UUID (RFC4122).")
			return
		}

		next.ServeHTTP(w, r)

	})

}
