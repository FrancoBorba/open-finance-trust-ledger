package mtls

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMiddlewareRejects(t *testing.T) {

	const validID = "c770aef3-6784-41f7-8e0e-ff5f97bddb3a"

	tests := []struct {
		name       string
		sentID     string
		wantStatus int
	}{
		{"missing interaction id", "", http.StatusBadRequest},
		{"invalid interaction id", "abc", http.StatusBadRequest},
		{"no client certificate", validID, http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("x-fapi-interaction-id", tt.sentID)

			Middleware(http.NotFoundHandler()).ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q", got)
			}

			gotID := rec.Header().Get("x-fapi-interaction-id")
			if !uuidRegex.MatchString(gotID) {
				t.Errorf("interaction id = %q, want a UUID", gotID)
			}
			if tt.sentID == validID && gotID != validID {
				t.Errorf("interaction id = %q, want %q", gotID, validID)
			}
		})
	}
}
