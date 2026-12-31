// Tests embedding provider selection, Gemini REST embedding handling, local hash vectors, and search text helpers.

package ard

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewEmbedderAndFirstNonEmpty(t *testing.T) {
	if got := firstNonEmpty("  ", "fallback"); got != "fallback" {
		t.Fatalf("firstNonEmpty blank = %q, want fallback", got)
	}
	if got := firstNonEmpty(" custom ", "fallback"); got != "custom" {
		t.Fatalf("firstNonEmpty custom = %q, want custom", got)
	}

	local := NewEmbedder("   ", "")
	if _, ok := local.(*LocalHashEmbedder); !ok {
		t.Fatalf("expected *LocalHashEmbedder for empty apiKey, got %T", local)
	}

	gemDefault := NewEmbedder("secret-key", "")
	g, ok := gemDefault.(*GeminiEmbedder)
	if !ok {
		t.Fatalf("expected *GeminiEmbedder, got %T", gemDefault)
	}
	if g.baseURL != defaultEmbedBaseURL {
		t.Fatalf("got baseURL %q, want %q", g.baseURL, defaultEmbedBaseURL)
	}

	gemCustom := NewEmbedder("secret-key", "https://proxy.example.com/")
	gc, ok := gemCustom.(*GeminiEmbedder)
	if !ok {
		t.Fatalf("expected *GeminiEmbedder, got %T", gemCustom)
	}
	if gc.baseURL != "https://proxy.example.com" {
		t.Fatalf("got baseURL %q, want trimmed URL", gc.baseURL)
	}
}

func TestGeminiEmbedder_Embed(t *testing.T) {
	ctx := context.Background()

	t.Run("blank text returns zero vector without HTTP call", func(t *testing.T) {
		called := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		e := NewEmbedder("k", srv.URL)
		vec, err := e.Embed(ctx, "   ")
		if err != nil {
			t.Fatalf("Embed blank: %v", err)
		}
		if called {
			t.Fatalf("expected no HTTP call for blank text")
		}
		if len(vec) != EmbeddingDim {
			t.Fatalf("len(vec) = %d, want %d", len(vec), EmbeddingDim)
		}
		for _, v := range vec {
			if v != 0 {
				t.Fatalf("expected zero vector for blank text")
			}
		}
	})

	t.Run("happy path resizes and normalizes", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.URL.Path, DefaultEmbeddingModel+":embedContent") {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"embedding": map[string]any{
					"values": []float32{3, 4},
				},
			})
		}))
		defer srv.Close()

		e := NewEmbedder("k", srv.URL)
		vec, err := e.Embed(ctx, "espresso coffee")
		if err != nil {
			t.Fatalf("Embed: %v", err)
		}
		if len(vec) != EmbeddingDim {
			t.Fatalf("len(vec) = %d, want %d", len(vec), EmbeddingDim)
		}
		if math.Abs(float64(vec[0])-0.6) > 1e-5 || math.Abs(float64(vec[1])-0.8) > 1e-5 {
			t.Fatalf("unexpected normalized values: vec[0]=%f vec[1]=%f", vec[0], vec[1])
		}
	})

	t.Run("http error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "quota exceeded", http.StatusInternalServerError)
		}))
		defer srv.Close()

		if _, err := NewEmbedder("k", srv.URL).Embed(ctx, "hello"); err == nil {
			t.Fatalf("expected error on HTTP 500")
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("{not-json"))
		}))
		defer srv.Close()

		if _, err := NewEmbedder("k", srv.URL).Embed(ctx, "hello"); err == nil {
			t.Fatalf("expected error on invalid JSON")
		}
	})

	t.Run("empty vector", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"embedding":{"values":[]}}`))
		}))
		defer srv.Close()

		if _, err := NewEmbedder("k", srv.URL).Embed(ctx, "hello"); err == nil {
			t.Fatalf("expected error on empty embedding values")
		}
	})
}

func TestLocalEmbeddingsCosineAndSearchText(t *testing.T) {
	local := &LocalHashEmbedder{}
	v1, err := local.Embed(context.Background(), "espresso coffee beans")
	if err != nil {
		t.Fatalf("LocalHashEmbedder.Embed: %v", err)
	}
	v2 := ComputeLocalEmbedding("espresso coffee beans")
	if sim := CosineSimilarity(v1, v2); math.Abs(sim-1.0) > 1e-5 {
		t.Fatalf("identical vector cosine = %f, want 1.0", sim)
	}

	// Empty / stop-words-only produces zero vector.
	zero := ComputeLocalEmbedding("the and for to a")
	if sim := CosineSimilarity(zero, v1); sim != 0 {
		t.Fatalf("zero vector cosine = %f, want 0", sim)
	}
	if sim := CosineSimilarity(nil, v1); sim != 0 {
		t.Fatalf("nil vector cosine = %f, want 0", sim)
	}
	// Mismatched lengths use min(len(a), len(b)).
	if sim := CosineSimilarity([]float32{1, 0}, []float32{1, 0, 5}); math.Abs(sim-1.0) > 1e-5 {
		t.Fatalf("mismatched length cosine = %f, want 1.0", sim)
	}

	toks := TokenizeSearchText("Find the Best a Espresso-Roaster in 2026!")
	if len(toks) == 0 || toks[0] != "best" {
		t.Fatalf("unexpected tokens: %v", toks)
	}

	text := EntrySearchText(Entry{
		DisplayName:           "Veloce",
		Description:           "Specialty coffee",
		RepresentativeQueries: []string{"buy espresso"},
		Tags:                  []string{"coffee"},
		Capabilities:          []string{"checkout"},
	}, "roastery")
	for _, want := range []string{"Veloce", "Specialty coffee", "buy espresso", "coffee", "checkout", "roastery"} {
		if !strings.Contains(text, want) {
			t.Errorf("EntrySearchText missing %q in %q", want, text)
		}
	}
}
