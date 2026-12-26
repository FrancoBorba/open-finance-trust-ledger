package apierror

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	rec := httptest.NewRecorder()

	Write(rec, http.StatusBadRequest, "BAD_REQUEST", "Title", "Detail")

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}

	body := rec.Body.String()
	if !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("invalid JSON: %s", body)
	}
	for _, want := range []string{`"code":"BAD_REQUEST"`, `"requestDateTime":`} {
		if !strings.Contains(body, want) {
			t.Errorf("body %s is missing %s", body, want)
		}
	}
}
