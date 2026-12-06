package policy

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
)

const benchmarkReplayRecords = 256

func BenchmarkReplayParserAndEvaluator(b *testing.B) {
	input := benchmarkReplayInput(benchmarkReplayRecords)
	parser, err := nginxsource.NewParser("benchmark", "benchmark.example.invalid")
	if err != nil {
		b.Fatal(err)
	}
	document := DefaultDocument()
	document.Limits = Limits{MaxTrackedKeys: 256, MaxEventsPerKey: 128, MaxPaths: 64}

	b.ReportAllocs()
	b.SetBytes(int64(len(input)))
	b.ResetTimer()
	startedAt := time.Now()
	for index := 0; index < b.N; index++ {
		evaluator, newErr := NewEvaluator(document)
		if newErr != nil {
			b.Fatal(newErr)
		}
		if _, replayErr := Replay(context.Background(), bytes.NewReader(input), parser, 64<<10, 1, evaluator); replayErr != nil {
			b.Fatal(replayErr)
		}
	}
	elapsed := time.Since(startedAt)
	b.StopTimer()
	b.ReportMetric(float64(benchmarkReplayRecords*b.N)/elapsed.Seconds(), "events/s")
}

func benchmarkReplayInput(records int) []byte {
	var input bytes.Buffer
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	for index := 0; index < records; index++ {
		fmt.Fprintf(&input, `{"time":%q,"client_ip":"198.51.100.%d","peer_ip":"-","server_name":"benchmark.example.invalid","method":"GET","uri":"/catalog/%d?token=redacted","status":200}`+"\n", base.Add(time.Duration(index)*10*time.Millisecond).Format(time.RFC3339Nano), index%128+1, index%64)
	}
	return input.Bytes()
}
