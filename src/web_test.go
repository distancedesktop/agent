package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFingerprintEndpointReturnsCurrentHashAsPlaintext(t *testing.T) {
	current := bytes.Repeat([]byte{1}, sha256.Size)
	srv := httptest.NewServer(fingerprintHTTPHandler(func() []byte { return current }))
	defer srv.Close()

	get := func() (string, string, int) {
		t.Helper()
		rsp, err := srv.Client().Get(srv.URL + "/fingerprint")
		if err != nil {
			t.Fatal(err)
		}
		defer rsp.Body.Close()
		body, err := io.ReadAll(rsp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body), rsp.Header.Get("Content-Type"), rsp.StatusCode
	}

	body, contentType, status := get()
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if body != "0101010101010101010101010101010101010101010101010101010101010101" {
		t.Fatalf("fingerprint body %q", body)
	}
	if contentType != "text/plain; charset=utf-8" {
		t.Fatalf("content type %q", contentType)
	}

	current = bytes.Repeat([]byte{2}, sha256.Size)
	body, _, _ = get()
	if body != "0202020202020202020202020202020202020202020202020202020202020202" {
		t.Fatalf("rotated fingerprint body %q", body)
	}

	rsp, err := srv.Client().Get(srv.URL + "/pair/v1/start")
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if rsp.StatusCode != http.StatusNotFound {
		t.Fatalf("unrelated path status %d, want 404", rsp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/fingerprint", nil)
	if err != nil {
		t.Fatal(err)
	}
	rsp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if rsp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status %d, want 405", rsp.StatusCode)
	}
}
