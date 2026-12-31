//go:build !js

package main

import (
	"context"
	"testing"
	"time"
)

func TestDisplayAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: ":8091", want: "127.0.0.1:8091"},
		{in: "127.0.0.1:9000", want: "127.0.0.1:9000"},
		{in: "", want: ""},
	}
	for _, tc := range cases {
		if got := displayAddr(tc.in); got != tc.want {
			t.Errorf("displayAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRun_GracefulShutdown(t *testing.T) {
	t.Setenv("PORT", "")
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{"-addr=127.0.0.1:0", "-mock-llm"})
	}()

	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("run returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not shut down within 5s after context cancellation")
	}
}

func TestRun_BadFlag(t *testing.T) {
	if err := run(context.Background(), []string{"-bad-flag"}); err == nil {
		t.Fatal("expected flag parse error, got nil")
	}
}

func TestRun_ListenError(t *testing.T) {
	t.Setenv("PORT", "")
	if err := run(context.Background(), []string{"-addr=invalid::addr::99999", "-mock-llm"}); err == nil {
		t.Fatal("expected listen error, got nil")
	}
}
