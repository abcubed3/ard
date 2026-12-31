//go:build !js

// Command ard-search launches an interactive Agentic Resource Discovery (ARD v1.0)
// studio powered by Google ADK for Go, demonstrating 5-mechanism crawling,
// did:web ES256 verification, §4.5.1 anti-squatting, hybrid RRF search,
// bounded peer federation, preflight scoring, Explore facets, and signed Watch diffs.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/abcubed3/ard/samples/internal/demo"
)

const defaultAddr = "127.0.0.1:8091"

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ard-search: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ard-search", flag.ContinueOnError)
	addrFlag := fs.String("addr", defaultAddr, "HTTP listen address (honors PORT env var)")
	mockLLM := fs.Bool("mock-llm", false, "Force deterministic offline mock LLM even if GEMINI_API_KEY is set")
	modelName := fs.String("model", demo.DefaultGeminiModel, "Gemini model name when API key is configured")
	allowOrigins := fs.String("allow-origin", "", "Additional comma-separated CORS origins for marketing site embedding")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	bus := demo.NewEventBus(256)
	studio, err := NewARDSearchStudio(bus)
	if err != nil {
		return err
	}

	ag, err := newSearchAgent(ctx, studio, *modelName, *mockLLM)
	if err != nil {
		return err
	}

	origins := demo.ParseAllowedOrigins(*allowOrigins)
	handler, err := newAppServer(studio, ag, origins)
	if err != nil {
		return err
	}

	addr := demo.ResolveListenAddr(*addrFlag, defaultAddr)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	srv := demo.NewHTTPServer(ln.Addr().String(), handler)

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("ARD Search Studio listening on http://%s (llm=%s, domains=3, peer_registry=1)\n", displayAddr(ln.Addr().String()), ag.mode)
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func displayAddr(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "127.0.0.1" + addr
	}
	return addr
}
