package reality

import (
	"context"
	"errors"
	"testing"
)

func TestServerStubReturnsUnsupported(t *testing.T) {
	if _, err := Server(context.Background(), nil, &Config{}); !errors.Is(err, ErrServerUnsupported) {
		t.Fatalf("Server() err = %v, want %v", err, ErrServerUnsupported)
	}
	l := NewListener(nil, &Config{})
	if _, err := l.Accept(); !errors.Is(err, ErrServerUnsupported) {
		t.Fatalf("Listener.Accept() err = %v, want %v", err, ErrServerUnsupported)
	}
	DetectPostHandshakeRecordsLens(&Config{})
}
