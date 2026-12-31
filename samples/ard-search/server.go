//go:build !js

package main

import (
	"context"
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"ard.abcubed3.dev"
	"github.com/abcubed3/ard/samples/internal/demo"
	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/genai"
)

//go:embed web/*
var webFS embed.FS

type appServer struct {
	studio *ARDSearchStudio
	agent  *searchAgent
	mux    *http.ServeMux
}

func newAppServer(studio *ARDSearchStudio, ag *searchAgent, allowedOrigins []string) (http.Handler, error) {
	s := &appServer{
		studio: studio,
		agent:  ag,
		mux:    http.NewServeMux(),
	}

	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		demo.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok", "sample": "ard-search", "llm_mode": ag.mode})
	})
	s.mux.HandleFunc("GET /api/state", s.handleState)
	s.mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		s.studio.bus.ServeSSE(w, r)
	})
	s.mux.HandleFunc("POST /api/chat", s.handleChat)
	s.mux.HandleFunc("POST /api/policy", s.handlePolicy)
	s.mux.HandleFunc("POST /api/crawl", s.handleCrawl)
	s.mux.HandleFunc("POST /api/preflight", s.handlePreflight)
	s.mux.HandleFunc("POST /api/validate", s.handleValidate)
	s.mux.HandleFunc("POST /api/reset", s.handleReset)

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("/", http.FileServer(http.FS(sub)))
	return demo.WithCORS(allowedOrigins, s.mux), nil
}

func (s *appServer) handleState(w http.ResponseWriter, _ *http.Request) {
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}

type chatRequest struct {
	SessionID string `json:"session_id"`
	Message   string `json:"message"`
}

func (s *appServer) handleChat(w http.ResponseWriter, r *http.Request) {
	var req chatRequest
	if err := demo.ReadJSON(r, &req); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	msgText := strings.TrimSpace(req.Message)
	if msgText == "" {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "message is required"})
		return
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = "ard-default"
	}

	reply, trace, err := s.runAgentTurn(r.Context(), sessionID, msgText)
	if err != nil {
		demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, ChatResponse{
		Reply:     reply,
		ToolTrace: trace,
		State:     s.studio.Snapshot(),
	})
}

func (s *appServer) runAgentTurn(ctx context.Context, sessionID, message string) (string, []ToolTraceEntry, error) {
	content := &genai.Content{
		Role:  "user",
		Parts: []*genai.Part{{Text: message}},
	}
	var (
		replyParts []string
		trace      []ToolTraceEntry
	)
	for ev, err := range s.agent.runner.Run(ctx, "demo-user", sessionID, content, adkagent.RunConfig{}) {
		if err != nil {
			return "", trace, err
		}
		if ev == nil || ev.Content == nil {
			continue
		}
		for _, p := range ev.Content.Parts {
			if p == nil {
				continue
			}
			if p.FunctionCall != nil {
				trace = append(trace, ToolTraceEntry{Name: p.FunctionCall.Name, Status: "called"})
			}
			if p.FunctionResponse != nil {
				trace = append(trace, ToolTraceEntry{Name: p.FunctionResponse.Name, Status: "done"})
			}
			if ev.Content.Role == "model" && strings.TrimSpace(p.Text) != "" {
				replyParts = append(replyParts, strings.TrimSpace(p.Text))
			}
		}
	}
	return strings.Join(replyParts, "\n\n"), trace, nil
}

func (s *appServer) handlePolicy(w http.ResponseWriter, r *http.Request) {
	var patch PolicyPatch
	if err := demo.ReadJSON(r, &patch); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.studio.UpdatePolicy(patch)
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}

func (s *appServer) handleCrawl(w http.ResponseWriter, r *http.Request) {
	if _, err := s.studio.CrawlAll(r.Context()); err != nil {
		demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}

func (s *appServer) handlePreflight(w http.ResponseWriter, r *http.Request) {
	if _, err := s.studio.PreflightAll(r.Context()); err != nil {
		demo.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}

type validateRequest struct {
	Manifest string `json:"manifest"`
}

func (s *appServer) handleValidate(w http.ResponseWriter, r *http.Request) {
	var req validateRequest
	if err := demo.ReadJSON(r, &req); err != nil {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.Manifest) == "" {
		demo.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "manifest is required"})
		return
	}
	raw := []byte(req.Manifest)
	if len(raw) > ard.MaxManifestBytes {
		demo.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "manifest exceeds maximum allowed size"})
		return
	}
	demo.WriteJSON(w, http.StatusOK, s.studio.ValidateManifestJSON(raw))
}

func (s *appServer) handleReset(w http.ResponseWriter, _ *http.Request) {
	s.studio.Reset()
	demo.WriteJSON(w, http.StatusOK, s.studio.Snapshot())
}
