package nginx

import (
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/source"
)

func BenchmarkParser(b *testing.B) {
	parser, err := NewParser("benchmark", "benchmark.example.invalid")
	if err != nil {
		b.Fatal(err)
	}
	line := []byte(`{"time":"2026-12-06T10:00:00.123Z","client_ip":"203.0.113.10","peer_ip":"203.0.113.10","server_name":"www.example.invalid","method":"GET","uri":"/catalog/item?token=redacted","status":200,"connection":"8172","connection_requests":"1"}`)
	record := source.Record{Line: line, ReceivedAt: time.Date(2026, 12, 6, 10, 0, 1, 0, time.UTC)}

	b.ReportAllocs()
	b.SetBytes(int64(len(line)))
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, err := parser.Parse(record); err != nil {
			b.Fatal(err)
		}
	}
}
