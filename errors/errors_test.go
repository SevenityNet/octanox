package errors

import (
	"errors"
	"strings"
	"testing"
)

func TestError(t *testing.T) {
	originalErr := errors.New("test error")
	wrappedErr := Error(originalErr)

	if wrappedErr == nil {
		t.Fatal("expected wrapped error, got nil")
	}

	// Should contain original error message
	if !strings.Contains(wrappedErr.Error(), "test error") {
		t.Errorf("expected error to contain 'test error', got %s", wrappedErr.Error())
	}

	// Should contain stack trace
	if !strings.Contains(wrappedErr.Error(), "goroutine") {
		t.Errorf("expected error to contain stack trace")
	}

	// Should be unwrappable to original error
	if !errors.Is(wrappedErr, originalErr) {
		t.Error("expected wrapped error to unwrap to original")
	}
}
