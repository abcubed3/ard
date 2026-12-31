package ard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const (
	// EmbeddingDim is the vector dimension used for Spanner VECTOR INDEX and local hashing.
	EmbeddingDim = 768

	// DefaultEmbeddingModel is the Gemini embedding model for production semantic search.
	DefaultEmbeddingModel = "gemini-embedding-001"
	defaultEmbedBaseURL   = "https://generativelanguage.googleapis.com"
)

// Embedder maps text into a 768-dimensional L2-normalized embedding vector.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
}

// NewEmbedder returns a GeminiEmbedder when apiKey is configured, otherwise a
// deterministic LocalHashEmbedder fallback.
func NewEmbedder(apiKey, baseURL string) Embedder {
	if strings.TrimSpace(apiKey) != "" {
		return &GeminiEmbedder{
			apiKey:     strings.TrimSpace(apiKey),
			model:      DefaultEmbeddingModel,
			baseURL:    strings.TrimSuffix(firstNonEmpty(baseURL, defaultEmbedBaseURL), "/"),
			httpClient: &http.Client{Timeout: 10 * time.Second},
		}
	}
	return &LocalHashEmbedder{}
}

func firstNonEmpty(a, b string) string {
	if t := strings.TrimSpace(a); t != "" {
		return t
	}
	return b
}

// GeminiEmbedder calls the Gemini embedContent REST API requesting 768-dim vectors.
type GeminiEmbedder struct {
	apiKey     string
	model      string
	baseURL    string
	httpClient *http.Client
}

// Embed calls the Gemini embedContent API and returns an L2-normalized 768-dim vector.
func (g *GeminiEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	cleaned := strings.TrimSpace(text)
	if cleaned == "" {
		return make([]float32, EmbeddingDim), nil
	}
	payload := map[string]any{
		"content": map[string]any{
			"parts": []map[string]string{{"text": cleaned}},
		},
		"outputDimensionality": EmbeddingDim,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/v1beta/models/%s:embedContent?key=%s", g.baseURL, g.model, g.apiKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ard: gemini embedContent returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Embedding struct {
			Values []float32 `json:"values"`
		} `json:"embedding"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if len(out.Embedding.Values) == 0 {
		return nil, fmt.Errorf("ard: gemini embedContent returned empty vector")
	}
	vec := out.Embedding.Values
	if len(vec) != EmbeddingDim {
		resized := make([]float32, EmbeddingDim)
		copy(resized, vec)
		vec = resized
	}
	normalizeVec(vec)
	return vec, nil
}

// LocalHashEmbedder produces deterministic 768-dim L2-normalized vectors over
// tokens, word bigrams, and character 3/4-grams for local dev and unit tests.
type LocalHashEmbedder struct{}

// Embed returns a deterministic 768-dim L2-normalized hash embedding for text.
func (l *LocalHashEmbedder) Embed(_ context.Context, text string) ([]float32, error) {
	return ComputeLocalEmbedding(text), nil
}

// ComputeLocalEmbedding builds a 768-dim L2-normalized hash embedding synchronously.
func ComputeLocalEmbedding(text string) []float32 {
	vec := make([]float32, EmbeddingDim)
	tokens := TokenizeSearchText(text)
	if len(tokens) == 0 {
		return vec
	}
	addFeature := func(feat string, weight float32) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(feat))
		sum := h.Sum64()
		idx := int(sum % EmbeddingDim)
		sign := float32(1)
		if (sum>>63)&1 == 1 {
			sign = -1
		}
		vec[idx] += sign * weight
	}
	for i, tok := range tokens {
		addFeature("tok:"+tok, 2.5)
		if i+1 < len(tokens) {
			addFeature("bi:"+tok+"_"+tokens[i+1], 1.8)
		}
		runes := []rune(tok)
		for n := 3; n <= 4; n++ {
			if len(runes) < n {
				continue
			}
			for j := 0; j <= len(runes)-n; j++ {
				addFeature(fmt.Sprintf("c%d:%s", n, string(runes[j:j+n])), 0.7)
			}
		}
	}
	normalizeVec(vec)
	return vec
}

func normalizeVec(v []float32) {
	var sum float64
	for _, x := range v {
		sum += float64(x) * float64(x)
	}
	if sum == 0 {
		return
	}
	inv := float32(1.0 / math.Sqrt(sum))
	for i := range v {
		v[i] *= inv
	}
}

// CosineSimilarity computes cosine similarity between equal-length vectors.
func CosineSimilarity(a, b []float32) float64 {
	n := min(len(a), len(b))
	if n == 0 {
		return 0
	}
	var dot, na, nb float64
	for i := range n {
		fa, fb := float64(a[i]), float64(b[i])
		dot += fa * fb
		na += fa * fa
		nb += fb * fb
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

var embedStopWords = map[string]struct{}{
	"a": {}, "an": {}, "the": {}, "for": {}, "with": {}, "in": {}, "on": {},
	"at": {}, "to": {}, "of": {}, "by": {}, "and": {}, "or": {}, "from": {},
	"is": {}, "are": {}, "be": {}, "me": {}, "my": {}, "find": {}, "get": {},
	"that": {}, "this": {}, "using": {},
}

// TokenizeSearchText splits text into lowercase alphanumeric tokens excluding stop words.
func TokenizeSearchText(text string) []string {
	parts := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) < 2 {
			continue
		}
		if _, stop := embedStopWords[p]; stop {
			continue
		}
		out = append(out, p)
	}
	return out
}

// EntrySearchText builds the composite text embedded for an ARD entry.
func EntrySearchText(e Entry, extraTerms ...string) string {
	var b strings.Builder
	writePart := func(s string) {
		if t := strings.TrimSpace(s); t != "" {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(t)
		}
	}
	writePart(e.DisplayName)
	writePart(e.Description)
	for _, q := range e.RepresentativeQueries {
		writePart(q)
	}
	for _, t := range e.Tags {
		writePart(t)
	}
	for _, c := range e.Capabilities {
		writePart(c)
	}
	for _, ex := range extraTerms {
		writePart(ex)
	}
	return b.String()
}
