package fapi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInteractionID(t *testing.T) {
	const validID = "c770aef3-6784-41f7-8e0e-ff5f97bddb3a"

	tests := []struct {
		name       string
		sentID     string
		wantStatus int
	}{
		{"valid id", validID, http.StatusOK},
		{"missing id", "", http.StatusBadRequest},
		{"not a uuid", "abc", http.StatusBadRequest},
		{"uuid without hyphens", "c770aef3678441f78e0eff5f97bddb3a", http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))

			called := false
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				called = true
			})

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("x-fapi-interaction-id", tt.sentID)
			rec := httptest.NewRecorder()

			InteractionID(logger, next).ServeHTTP(rec, req)

			accepted := tt.wantStatus == http.StatusOK
			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if called != accepted {
				t.Errorf("next handler called = %v, want %v", called, accepted)
			}
			if got := rec.Header().Get("Content-Type"); !accepted && got != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q", got)
			}

			gotID := rec.Header().Get("x-fapi-interaction-id")
			if !uuidRegex.MatchString(gotID) {
				t.Fatalf("response id = %q, want a UUID", gotID)
			}
			if accepted && gotID != tt.sentID {
				t.Errorf("response id = %q, want %q", gotID, tt.sentID)
			}
			if !strings.Contains(logs.String(), "interaction_id="+gotID) {
				t.Errorf("log %q does not have the interaction id %q", logs.String(), gotID)
			}
		})
	}
}
