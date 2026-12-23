package nginx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/source"
)

func TestTailerReadsPartialLinesAndRenameRotation(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	path := filepath.Join(directory, "access.json")
	if err := os.WriteFile(path, []byte("first\npartial"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	tailer, err := NewTailer(TailerConfig{SourceID: "nginx-main", Path: path, PollInterval: 10 * time.Millisecond, MaxRecordBytes: 1024})
	if err != nil {
		t.Fatalf("NewTailer() returned an error: %v", err)
	}
	lines := make(chan string, 8)
	context, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = tailer.Run(context, func(record source.Record) bool {
			lines <- string(record.Line)
			return true
		}, func(source.Health) {})
	}()

	waitForLine(t, lines, "first")
	appendFile(t, path, "-done\n")
	waitForLine(t, lines, "partial-done")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatalf("rotate source: %v", err)
	}
	if err := os.WriteFile(path, []byte("after-rotation\n"), 0o600); err != nil {
		t.Fatalf("create rotated source: %v", err)
	}
	waitForLine(t, lines, "after-rotation")

	if tailer.Health().RotationsTotal == 0 {
		t.Fatal("rotation was not recorded")
	}
}

func TestTailerRecoversAfterCopytruncateAndCountsOversizedLines(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	path := filepath.Join(directory, "access.json")
	if err := os.WriteFile(path, []byte("before-truncate-long\n"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	tailer, err := NewTailer(TailerConfig{SourceID: "nginx-main", Path: path, PollInterval: 10 * time.Millisecond, MaxRecordBytes: 16})
	if err != nil {
		t.Fatalf("NewTailer() returned an error: %v", err)
	}
	lines := make(chan string, 8)
	var reportsMu sync.Mutex
	var reports []source.Health
	context, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = tailer.Run(context, func(record source.Record) bool {
			lines <- string(record.Line)
			return true
		}, func(health source.Health) {
			reportsMu.Lock()
			reports = append(reports, health)
			reportsMu.Unlock()
		})
	}()

	waitFor(t, func() bool { return tailer.Health().OversizedTotal == 1 })
	if err := os.WriteFile(path, []byte("after\n"), 0o600); err != nil {
		t.Fatalf("truncate source: %v", err)
	}
	waitForLine(t, lines, "after")
	waitFor(t, func() bool { return tailer.Health().TruncationsTotal == 1 })
	reportsMu.Lock()
	defer reportsMu.Unlock()
	if len(reports) == 0 {
		t.Fatal("tailer did not report health")
	}
}

func TestTailerRetriesTemporaryMissingSource(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "access.json")
	tailer, err := NewTailer(TailerConfig{SourceID: "nginx-main", Path: path, PollInterval: 10 * time.Millisecond, MaxRecordBytes: 1024})
	if err != nil {
		t.Fatalf("NewTailer() returned an error: %v", err)
	}
	lines := make(chan string, 2)
	context, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = tailer.Run(context, func(record source.Record) bool {
			lines <- string(record.Line)
			return true
		}, func(source.Health) {})
	}()

	waitFor(t, func() bool { return tailer.Health().ReadErrorsTotal > 0 })
	if err := os.WriteFile(path, []byte("available\n"), 0o600); err != nil {
		t.Fatalf("create source: %v", err)
	}
	waitForLine(t, lines, "available")
}

func TestTailerReportsSpecificMissingSourceError(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "access.json")
	tailer, err := NewTailer(TailerConfig{SourceID: "nginx-main", Path: path, PollInterval: 10 * time.Millisecond, MaxRecordBytes: 1024})
	if err != nil {
		t.Fatalf("NewTailer() returned an error: %v", err)
	}
	context, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = tailer.Run(context, func(source.Record) bool { return true }, func(source.Health) {})
	}()

	waitFor(t, func() bool { return tailer.Health().ReadErrorsTotal > 0 })
	health := tailer.Health()
	if health.State != "degraded" || health.LastErrorCode != "source_not_found" {
		t.Fatalf("health = %#v, want degraded source_not_found", health)
	}
	if !strings.Contains(health.LastErrorDetail, "no such file") {
		t.Fatalf("LastErrorDetail = %q, want the underlying open error", health.LastErrorDetail)
	}
	if health.LastErrorAt.IsZero() {
		t.Fatal("LastErrorAt is zero, want the error time")
	}

	if err := os.WriteFile(path, []byte("available\n"), 0o600); err != nil {
		t.Fatalf("create source: %v", err)
	}
	waitFor(t, func() bool { return tailer.Health().State == "ready" })
	health = tailer.Health()
	if health.LastErrorCode != "" || health.LastErrorDetail != "" {
		t.Fatalf("health after recovery = %#v, want cleared error fields", health)
	}
}

func TestClassifyReadError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		err  error
		want string
	}{
		{&os.PathError{Op: "open", Path: "/x", Err: os.ErrNotExist}, "source_not_found"},
		{&os.PathError{Op: "open", Path: "/x", Err: os.ErrPermission}, "source_permission_denied"},
		{errors.New("boom"), "source_read_error"},
	}
	for _, testCase := range cases {
		if got := classifyReadError(testCase.err); got != testCase.want {
			t.Errorf("classifyReadError(%v) = %q, want %q", testCase.err, got, testCase.want)
		}
	}
}

func TestBoundedErrorDetail(t *testing.T) {
	t.Parallel()

	if got := boundedErrorDetail(nil); got != "" {
		t.Fatalf("boundedErrorDetail(nil) = %q, want empty", got)
	}
	detail := boundedErrorDetail(errors.New("line one\nline two\x00" + strings.Repeat("x", 400)))
	if strings.ContainsAny(detail, "\n\x00") {
		t.Fatalf("boundedErrorDetail() kept control characters: %q", detail)
	}
	if len(detail) > 256 {
		t.Fatalf("boundedErrorDetail() length = %d, want at most 256", len(detail))
	}
}

func appendFile(t *testing.T, path, contents string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append file: %v", err)
	}
	defer file.Close()
	if _, err := file.WriteString(contents); err != nil {
		t.Fatalf("append source: %v", err)
	}
}

func waitForLine(t *testing.T, lines <-chan string, want string) {
	t.Helper()
	select {
	case got := <-lines:
		if got != want {
			t.Fatalf("line = %q, want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %q", want)
	}
}

func waitFor(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for condition")
}
