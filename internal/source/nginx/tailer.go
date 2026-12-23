package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/source"
)

// TailerConfig configures a polling file tailer for one Nginx source.
type TailerConfig struct {
	SourceID       string
	Path           string
	PollInterval   time.Duration
	MaxRecordBytes int
	StartAtEnd     bool
}

// Tailer reads complete lines from a file while handling rotation and truncation.
type Tailer struct {
	configuration TailerConfig
	mu            sync.RWMutex
	health        source.Health
	file          *os.File
	identity      fileIdentity
	offset        int64
	partial       []byte
	discarding    bool
	initialized   bool
}

type fileIdentity struct {
	device uint64
	inode  uint64
}

func (identity fileIdentity) String() string {
	if identity == (fileIdentity{}) {
		return ""
	}
	return fmt.Sprintf("%d:%d", identity.device, identity.inode)
}

// NewTailer validates and creates a tailer. It does not open the source file yet.
func NewTailer(configuration TailerConfig) (*Tailer, error) {
	if configuration.SourceID == "" {
		return nil, errors.New("source ID is required")
	}
	if !filepath.IsAbs(configuration.Path) {
		return nil, errors.New("source path must be absolute")
	}
	if configuration.PollInterval <= 0 {
		return nil, errors.New("poll interval must be positive")
	}
	if configuration.MaxRecordBytes <= 0 {
		return nil, errors.New("maximum record size must be positive")
	}
	return &Tailer{
		configuration: configuration,
		health: source.Health{
			SourceID: configuration.SourceID,
			State:    "starting",
		},
	}, nil
}

// Health returns a snapshot of current source reader health.
func (tailer *Tailer) Health() source.Health {
	tailer.mu.RLock()
	defer tailer.mu.RUnlock()
	return tailer.health
}

// Run polls the configured file until cancellation. Source failures are reported and retried.
func (tailer *Tailer) Run(ctx context.Context, emit source.Emit, report source.Report) error {
	defer tailer.close()
	ticker := time.NewTicker(tailer.configuration.PollInterval)
	defer ticker.Stop()

	for {
		if err := tailer.step(emit, report); err != nil {
			tailer.recordReadError(classifyReadError(err), err, report)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (tailer *Tailer) step(emit source.Emit, report source.Report) error {
	if tailer.file == nil {
		if err := tailer.openCurrent(); err != nil {
			return err
		}
		tailer.report(report)
	}
	if err := tailer.readAvailable(emit, report); err != nil {
		return err
	}
	tailer.report(report)
	if err := tailer.reconcilePath(report); err != nil {
		return err
	}
	return nil
}

func (tailer *Tailer) openCurrent() error {
	file, err := os.Open(tailer.configuration.Path)
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return fmt.Errorf("stat source: %w", err)
	}
	identity, err := identityFrom(info)
	if err != nil {
		file.Close()
		return err
	}
	offset := int64(0)
	if !tailer.initialized && tailer.configuration.StartAtEnd {
		offset = info.Size()
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			file.Close()
			return fmt.Errorf("seek source end: %w", err)
		}
	}
	tailer.file = file
	tailer.identity = identity
	tailer.offset = offset
	tailer.partial = nil
	tailer.discarding = false
	tailer.initialized = true
	tailer.setReady()
	return nil
}

func (tailer *Tailer) readAvailable(emit source.Emit, report source.Report) error {
	buffer := make([]byte, 8192)
	for {
		read, err := tailer.file.Read(buffer)
		if read > 0 {
			tailer.offset += int64(read)
			tailer.consume(buffer[:read], emit, report)
		}
		if errors.Is(err, io.EOF) {
			tailer.setReady()
			return nil
		}
		if err != nil {
			return fmt.Errorf("read source: %w", err)
		}
		if read == 0 {
			tailer.setReady()
			return nil
		}
	}
}

func (tailer *Tailer) consume(input []byte, emit source.Emit, report source.Report) {
	for len(input) > 0 {
		newline := bytes.IndexByte(input, '\n')
		if newline < 0 {
			tailer.consumeFragment(input, false, emit, report)
			return
		}
		tailer.consumeFragment(input[:newline], true, emit, report)
		input = input[newline+1:]
	}
}

func (tailer *Tailer) consumeFragment(fragment []byte, complete bool, emit source.Emit, report source.Report) {
	if tailer.discarding {
		if complete {
			tailer.discarding = false
			tailer.recordOversized(report)
		}
		return
	}
	if len(tailer.partial)+len(fragment) > tailer.configuration.MaxRecordBytes {
		tailer.partial = nil
		if complete {
			tailer.recordOversized(report)
		} else {
			tailer.discarding = true
		}
		return
	}
	tailer.partial = append(tailer.partial, fragment...)
	if !complete {
		return
	}
	line := bytes.TrimSuffix(tailer.partial, []byte{'\r'})
	tailer.partial = nil
	copyLine := append([]byte(nil), line...)
	if !emit(source.Record{SourceID: tailer.configuration.SourceID, Line: copyLine, ReceivedAt: time.Now().UTC()}) {
		tailer.mu.Lock()
		tailer.health.DroppedTotal++
		tailer.mu.Unlock()
		tailer.report(report)
	}
}

func (tailer *Tailer) reconcilePath(report source.Report) error {
	info, err := os.Stat(tailer.configuration.Path)
	if err != nil {
		return fmt.Errorf("stat configured source: %w", err)
	}
	identity, err := identityFrom(info)
	if err != nil {
		return err
	}
	if identity != tailer.identity {
		tailer.close()
		tailer.mu.Lock()
		tailer.health.RotationsTotal++
		tailer.health.State = "rotated"
		tailer.mu.Unlock()
		tailer.report(report)
		return tailer.openCurrent()
	}
	if info.Size() < tailer.offset {
		if _, err := tailer.file.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("rewind truncated source: %w", err)
		}
		tailer.offset = 0
		tailer.partial = nil
		tailer.discarding = false
		tailer.mu.Lock()
		tailer.health.TruncationsTotal++
		tailer.health.State = "truncated"
		tailer.mu.Unlock()
		tailer.report(report)
	}
	return nil
}

func (tailer *Tailer) close() {
	if tailer.file != nil {
		_ = tailer.file.Close()
		tailer.file = nil
	}
}

func (tailer *Tailer) setReady() {
	tailer.mu.Lock()
	defer tailer.mu.Unlock()
	tailer.health.State = "ready"
	tailer.health.Offset = tailer.offset
	tailer.health.FileIdentity = tailer.identity.String()
	tailer.health.LastErrorCode = ""
	tailer.health.LastErrorDetail = ""
	tailer.health.LastErrorAt = time.Time{}
}

func (tailer *Tailer) recordReadError(code string, err error, report source.Report) {
	tailer.mu.Lock()
	tailer.health.State = "degraded"
	tailer.health.ReadErrorsTotal++
	tailer.health.LastErrorCode = code
	tailer.health.LastErrorDetail = boundedErrorDetail(err)
	tailer.health.LastErrorAt = time.Now().UTC()
	tailer.mu.Unlock()
	tailer.report(report)
}

// classifyReadError maps a source read failure to a stable, specific code.
func classifyReadError(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "source_not_found"
	case errors.Is(err, os.ErrPermission):
		return "source_permission_denied"
	default:
		return "source_read_error"
	}
}

// boundedErrorDetail returns a single-line, bounded description of a read
// failure. The detail is operator-facing diagnostic text and never contains
// credentials or raw log lines.
func boundedErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	detail := strings.TrimSpace(err.Error())
	detail = strings.Map(func(character rune) rune {
		switch {
		case character == '\n' || character == '\r' || character == '\t':
			return ' '
		case character < 0x20 || character == 0x7f:
			return -1
		default:
			return character
		}
	}, detail)
	if len(detail) > 256 {
		detail = detail[:256]
	}
	return detail
}

func (tailer *Tailer) recordOversized(report source.Report) {
	tailer.mu.Lock()
	tailer.health.OversizedTotal++
	tailer.mu.Unlock()
	tailer.report(report)
}

func (tailer *Tailer) report(report source.Report) {
	tailer.mu.Lock()
	tailer.health.Offset = tailer.offset
	tailer.health.FileIdentity = tailer.identity.String()
	health := tailer.health
	tailer.mu.Unlock()
	report(health)
}

func identityFrom(info os.FileInfo) (fileIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, errors.New("source file identity is unavailable")
	}
	return fileIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}, nil
}
