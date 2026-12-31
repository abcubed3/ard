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

	// POST /api/reset
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/reset", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"corpus_count":0`) {
		t.Fatalf("POST /api/reset unexpected: %d %s", rec.Code, rec.Body.String())
	}
}
