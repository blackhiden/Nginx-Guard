package main

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
)

func TestRequestSpecScenarios(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	cases := []struct {
		scenario string
		index    int
		method   string
		pathHas  string
	}{
		{"flood", 0, http.MethodGet, "/"},
		{"scan404", 5, http.MethodGet, "/probe-5-"},
		{"combined", 0, http.MethodGet, "/"},
		{"combined", 1, http.MethodGet, "/probe-1-"},
		{"auth", 7, http.MethodGet, "/"},
		{"method", 3, "", "/api/v1/probe-3"},
		{"mixed", 0, "", "/"},
	}
	for _, tc := range cases {
		method, path := requestSpec(tc.scenario, tc.index, rng)
		if tc.method != "" && method != tc.method {
			t.Fatalf("scenario %s index %d method = %q, want %q", tc.scenario, tc.index, method, tc.method)
		}
		if !strings.Contains(path, tc.pathHas) {
			t.Fatalf("scenario %s index %d path = %q, want substring %q", tc.scenario, tc.index, path, tc.pathHas)
		}
	}
}

func TestRequestSpecUniquePaths(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	seen := make(map[string]struct{})
	for index := 0; index < 50; index++ {
		_, path := requestSpec("scan404", index, rng)
		if _, exists := seen[path]; exists {
			t.Fatalf("duplicate path %q at index %d", path, index)
		}
		seen[path] = struct{}{}
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

var _ net.Error = timeoutError{}

func TestIsTimeout(t *testing.T) {
	if !isTimeout(context.DeadlineExceeded) {
		t.Fatal("context.DeadlineExceeded should be a timeout")
	}
	if !isTimeout(timeoutError{}) {
		t.Fatal("net.Error timeout should be a timeout")
	}
	if isTimeout(errors.New("plain")) {
		t.Fatal("plain error should not be a timeout")
	}
}

func TestIsConnError(t *testing.T) {
	for _, err := range []error{syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE, io.EOF, io.ErrUnexpectedEOF} {
		if !isConnError(err) {
			t.Fatalf("%v should be a connection error", err)
		}
	}
	if isConnError(errors.New("plain")) {
		t.Fatal("plain error should not be a connection error")
	}
}

func TestCollectorBlockDetection(t *testing.T) {
	c := newCollector(3)
	c.recordStatus(200, 0)
	c.recordError(syscall.ECONNREFUSED)
	c.recordError(syscall.ECONNREFUSED)
	if !c.blockedAt.IsZero() {
		t.Fatal("block should not be detected before threshold")
	}
	c.recordError(syscall.ECONNREFUSED)
	if c.blockedAt.IsZero() {
		t.Fatal("block should be detected at threshold")
	}
	if c.blockedAfter != 4 {
		t.Fatalf("blockedAfter = %d, want 4", c.blockedAfter)
	}
}
