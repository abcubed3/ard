package release

import "testing"

func TestEnvInt(t *testing.T) {
	t.Setenv("ARD_TEST_INT", "42")
	if got := envInt("ARD_TEST_INT", 5); got != 42 {
		t.Fatalf("envInt = %d, want 42", got)
	}
	t.Setenv("ARD_TEST_INT", "bad")
	if got := envInt("ARD_TEST_INT", 5); got != 5 {
		t.Fatalf("envInt invalid fallback = %d, want 5", got)
	}
}
