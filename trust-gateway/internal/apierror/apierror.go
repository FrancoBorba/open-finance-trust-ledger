// Package apierror writes the error responses of the Open Finance APIs.
package apierror

import (
	"encoding/json"
	"net/http"
	"time"
)

type item struct {
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

type meta struct {
	RequestDateTime string `json:"requestDateTime"`
}

type response struct {
	Errors []item `json:"errors"`
	Meta   meta   `json:"meta"`
}

// Write sends an error in the format defined by Open Finance Brasil.
func Write(w http.ResponseWriter, status int, code, title, detail string) {
	body := response{
		Errors: []item{{Code: code, Title: title, Detail: detail}},
		Meta:   meta{RequestDateTime: time.Now().UTC().Format("2006-01-02T15:04:05Z")},
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
