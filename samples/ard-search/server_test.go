//go:build !js

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abcubed3/ard/samples/internal/demo"
)

func TestAppServerRoutesAndADKChat(t *testing.T) {
	t.Parallel()
	studio, err := NewARDSearchStudio(demo.NewEventBus(64))
	if err != nil {
		t.Fatalf("NewARDSearchStudio: %v", err)
	}
	ag, err := newSearchAgent(context.Background(), studio, "", true)
	if err != nil {
		t.Fatalf("newSearchAgent: %v", err)
	}
	handler, err := newAppServer(studio, ag, demo.DefaultAllowedOrigins)
	if err != nil {
		t.Fatalf("newAppServer: %v", err)
	}

	// GET /healthz
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ard-search"`) {
		t.Fatalf("GET /healthz unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/chat through real ADK-Go runner with deterministic mock LLM.
	body, _ := json.Marshal(chatRequest{SessionID: "test-sess", Message: "Crawl & Verify 3 Domains"})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/chat", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/chat status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp ChatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode chat response: %v", err)
	}
	if !strings.Contains(resp.Reply, "veloce.example") || resp.State.CorpusCount == 0 {
		t.Fatalf("unexpected ADK chat response: %+v", resp)
	}

	// POST /api/policy
	polBody := []byte(`{"federation":"none","require_soc2":true}`)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/policy", bytes.NewReader(polBody)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"federation":"none"`) {
		t.Fatalf("POST /api/policy unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/preflight
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/preflight", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"readiness_score"`) {
		t.Fatalf("POST /api/preflight unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/validate (valid canonical manifest)
	validDoc := `{"entries":[{"displayName":"Test Tool","identifier":"urn:air:example.com:tool:test","representativeQueries":["Find the test tool","Run a test query"],"type":"application/mcp-server-card+json","url":"https://example.com/mcp"}],"specVersion":"1.0"}`
	valBody, _ := json.Marshal(validateRequest{Manifest: validDoc})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/validate", bytes.NewReader(valBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/validate valid status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var validRes ValidateManifestResult
	if err := json.Unmarshal(rec.Body.Bytes(), &validRes); err != nil {
		t.Fatalf("decode valid validate response: %v", err)
	}
	if !validRes.Report.Valid || validRes.SHA256Digest == "" || validRes.CanonicalJSON == "" {
		t.Fatalf("expected valid report with JCS digest, got: %+v", validRes)
	}

	// POST /api/validate (invalid manifest: mutually exclusive url + data)
	invalidDoc := `{"entries":[{"data":{"name":"Inline"},"displayName":"Conflict","identifier":"urn:air:example.com:mcp:conflict","representativeQueries":["Run entry","Test conflict"],"type":"application/mcp-server-card+json","url":"https://example.com/mcp"}],"specVersion":"1.0"}`
	invalidBody, _ := json.Marshal(validateRequest{Manifest: invalidDoc})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/validate", bytes.NewReader(invalidBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/validate invalid status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var invalidRes ValidateManifestResult
	if err := json.Unmarshal(rec.Body.Bytes(), &invalidRes); err != nil {
		t.Fatalf("decode invalid validate response: %v", err)
	}
	if invalidRes.Report.Valid || invalidRes.Report.ErrorCount == 0 {
		t.Fatalf("expected invalid report with errors, got: %+v", invalidRes)
	}

	// POST /api/validate (empty manifest -> 400)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/validate", bytes.NewReader([]byte(`{"manifest":"   "}`))))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/validate empty status = %d, want 400", rec.Code)
	}

	// POST /api/reset
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/reset", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"corpus_count":0`) {
		t.Fatalf("POST /api/reset unexpected: %d %s", rec.Code, rec.Body.String())
	}
}
