// Command guardtest generates controlled HTTP traffic against a target URL to
// observe nginx-guard detection and blocking behavior.
//
// It is a standalone diagnostic tool that uses only the Go standard library.
// Use it only against hosts you own or are authorized to test.
//
// Scenarios map to the signals in nginx-guard's default web-abuse policy:
//
//	flood     high request rate (request_rate)
//	scan404   many unique paths returning 404 (path_diversity + status_ratio_404)
//	combined  high rate + unique paths (request_rate + path_diversity + 404 ratio)
//	auth      paths likely to return 401/403 (status_ratio_401/403 + path_diversity)
//	method    POST/PUT/DELETE bursts (method_burst + request_rate)
//	mixed     random selection of the above
//
// The tool reports status-code counts, errors, timeouts, and whether a block
// appears to have started (consecutive timeouts/connection failures after
// successful responses, consistent with an nftables drop).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type config struct {
	target      string
	scenario    string
	requests    int
	concurrency int
	rate        float64
	duration    time.Duration
	timeout     time.Duration
	insecure    bool
	keepalive   bool
	userAgent   string
	verbose     bool
	blockAfter  int
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "guardtest:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("guardtest", flag.ContinueOnError)
	cfg := config{}
	flags.StringVar(&cfg.target, "url", "https://headscale-api.blackhiden.my.id", "target base URL")
	flags.StringVar(&cfg.scenario, "scenario", "combined", "traffic scenario: flood, scan404, combined, auth, method, mixed")
	flags.IntVar(&cfg.requests, "requests", 300, "total requests (0 = unlimited until -duration or interrupt)")
	flags.IntVar(&cfg.concurrency, "concurrency", 10, "concurrent workers")
	flags.Float64Var(&cfg.rate, "rate", 0, "max requests per second (0 = unlimited)")
	flags.DurationVar(&cfg.duration, "duration", 0, "max run duration (0 = until -requests completes)")
	flags.DurationVar(&cfg.timeout, "timeout", 5*time.Second, "per-request timeout")
	flags.BoolVar(&cfg.insecure, "insecure", false, "skip TLS certificate verification")
	flags.BoolVar(&cfg.keepalive, "keepalive", true, "reuse HTTP connections")
	flags.StringVar(&cfg.userAgent, "user-agent", "guardtest/1.0", "User-Agent header")
	flags.BoolVar(&cfg.verbose, "verbose", false, "log every request")
	flags.IntVar(&cfg.blockAfter, "block-after", 5, "consecutive failures after successes to report a block")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	return execute(cfg)
}

func (cfg config) validate() error {
	switch cfg.scenario {
	case "flood", "scan404", "combined", "auth", "method", "mixed":
	default:
		return fmt.Errorf("unknown scenario %q", cfg.scenario)
	}
	if cfg.concurrency <= 0 {
		return errors.New("concurrency must be positive")
	}
	if cfg.requests < 0 {
		return errors.New("requests must not be negative")
	}
	if cfg.rate < 0 {
		return errors.New("rate must not be negative")
	}
	if cfg.timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	if cfg.blockAfter <= 0 {
		return errors.New("block-after must be positive")
	}
	return nil
}

func execute(cfg config) error {
	base, err := url.Parse(cfg.target)
	if err != nil {
		return fmt.Errorf("parse target URL: %w", err)
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return errors.New("target URL must use http or https")
	}
	if base.Host == "" {
		return errors.New("target URL must include a host")
	}

	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: cfg.insecure},
		DisableKeepAlives:   !cfg.keepalive,
		MaxIdleConns:        cfg.concurrency * 2,
		MaxIdleConnsPerHost: cfg.concurrency * 2,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}

	var ticker *time.Ticker
	var tick <-chan time.Time
	if cfg.rate > 0 {
		interval := time.Duration(float64(time.Second) / cfg.rate)
		if interval <= 0 {
			interval = time.Nanosecond
		}
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		tick = ticker.C
	}

	collector := newCollector(cfg.blockAfter)
	var next atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()

	for worker := 0; worker < cfg.concurrency; worker++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), uint64(workerID+1)))
			for {
				if ctx.Err() != nil {
					return
				}
				index := int(next.Add(1) - 1)
				if cfg.requests > 0 && index >= cfg.requests {
					return
				}
				if tick != nil {
					select {
					case <-ctx.Done():
						return
					case <-tick:
					}
				}
				method, path := requestSpec(cfg.scenario, index, rng)
				requestURL := *base
				requestURL.Path = path
				requestURL.RawQuery = ""
				request, err := http.NewRequestWithContext(ctx, method, requestURL.String(), nil)
				if err != nil {
					collector.recordError(err)
					continue
				}
				if cfg.userAgent != "" {
					request.Header.Set("User-Agent", cfg.userAgent)
				}
				requestStart := time.Now()
				response, err := client.Do(request)
				latency := time.Since(requestStart)
				if err != nil {
					collector.recordError(err)
					if cfg.verbose {
						fmt.Printf("[%d] %s %s -> error: %v\n", index, method, path, err)
					}
					continue
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				response.Body.Close()
				collector.recordStatus(response.StatusCode, latency)
				if cfg.verbose {
					fmt.Printf("[%d] %s %s -> %d (%s)\n", index, method, path, response.StatusCode, latency.Round(time.Millisecond))
				}
			}
		}(worker)
	}
	wg.Wait()
	collector.printSummary(time.Since(start), cfg)
	return nil
}

type collector struct {
	mu                     sync.Mutex
	total                  int
	successes              int
	statusCounts           map[int]int
	timeouts               int
	connErrors             int
	otherErrors            int
	consecutiveFailures    int
	maxConsecutiveFailures int
	blockedAt              time.Time
	blockedAfter           int
	blockThreshold         int
	latencySum             time.Duration
	latencyMax             time.Duration
}

func newCollector(blockThreshold int) *collector {
	return &collector{statusCounts: make(map[int]int), blockThreshold: blockThreshold}
}

func (c *collector) recordStatus(status int, latency time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total++
	c.successes++
	c.statusCounts[status]++
	c.consecutiveFailures = 0
	c.latencySum += latency
	if latency > c.latencyMax {
		c.latencyMax = latency
	}
}

func (c *collector) recordError(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total++
	c.consecutiveFailures++
	if c.consecutiveFailures > c.maxConsecutiveFailures {
		c.maxConsecutiveFailures = c.consecutiveFailures
	}
	switch {
	case isTimeout(err):
		c.timeouts++
	case isConnError(err):
		c.connErrors++
	default:
		c.otherErrors++
	}
	if c.blockedAt.IsZero() && c.successes > 0 && c.consecutiveFailures >= c.blockThreshold {
		c.blockedAt = time.Now()
		c.blockedAfter = c.total
	}
}

func (c *collector) printSummary(elapsed time.Duration, cfg config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Println()
	fmt.Println("=== guardtest summary ===")
	fmt.Printf("target:      %s\n", cfg.target)
	fmt.Printf("scenario:    %s\n", cfg.scenario)
	rate := 0.0
	if elapsed > 0 {
		rate = float64(c.total) / elapsed.Seconds()
	}
	fmt.Printf("requests:    %d in %s (%.1f req/s)\n", c.total, elapsed.Round(time.Millisecond), rate)
	fmt.Printf("responses:   %d\n", c.successes)
	if len(c.statusCounts) > 0 {
		fmt.Println("status codes:")
		keys := make([]int, 0, len(c.statusCounts))
		for key := range c.statusCounts {
			keys = append(keys, key)
		}
		sort.Ints(keys)
		for _, key := range keys {
			fmt.Printf("  %d: %d\n", key, c.statusCounts[key])
		}
	}
	fmt.Printf("timeouts:    %d\n", c.timeouts)
	fmt.Printf("conn errors: %d\n", c.connErrors)
	fmt.Printf("other errs:  %d\n", c.otherErrors)
	fmt.Printf("max consecutive failures: %d\n", c.maxConsecutiveFailures)
	if c.successes > 0 {
		fmt.Printf("avg latency: %s (max %s)\n", (c.latencySum / time.Duration(c.successes)).Round(time.Millisecond), c.latencyMax.Round(time.Millisecond))
	}
	fmt.Println()
	switch {
	case !c.blockedAt.IsZero():
		fmt.Printf("BLOCK DETECTED: %d consecutive failures after %d requests (threshold %d).\n", c.blockThreshold, c.blockedAfter, c.blockThreshold)
		fmt.Println("Timeouts or connection failures after successful responses are consistent with an nftables drop in enforce mode.")
	case c.successes == 0:
		fmt.Println("NO SUCCESSFUL RESPONSES: the target may be unreachable, already blocking this source, or the URL/TLS is wrong.")
	default:
		fmt.Println("NO BLOCK DETECTED: requests completed without a sustained failure streak.")
		fmt.Println("Possible reasons: observe/manual mode, proxied/observe_only source topology, protected/allowlisted client IP, or thresholds not reached.")
	}
	if c.statusCounts[403] > 0 || c.statusCounts[429] > 0 {
		fmt.Printf("NOTE: HTTP 403 (%d) / 429 (%d) responses observed; these may be application-level or proxy-level limiting rather than nftables drops.\n", c.statusCounts[403], c.statusCounts[429])
	}
}

var authPaths = []string{
	"/admin",
	"/login",
	"/api/v1/auth",
	"/api/v1/users",
	"/api/v1/headscale",
	"/api/v1/nodes",
	"/api/v1/preauthkeys",
	"/dashboard",
	"/.env",
	"/wp-admin",
}

func requestSpec(scenario string, index int, rng *rand.Rand) (string, string) {
	switch scenario {
	case "flood":
		return http.MethodGet, "/"
	case "scan404":
		return http.MethodGet, fmt.Sprintf("/probe-%d-%06d", index, rng.IntN(1_000_000))
	case "combined":
		if index%4 == 0 {
			return http.MethodGet, "/"
		}
		return http.MethodGet, fmt.Sprintf("/probe-%d-%06d", index, rng.IntN(1_000_000))
	case "auth":
		base := authPaths[rng.IntN(len(authPaths))]
		return http.MethodGet, fmt.Sprintf("%s/%d", base, index)
	case "method":
		methods := []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch}
		return methods[rng.IntN(len(methods))], fmt.Sprintf("/api/v1/probe-%d", index)
	case "mixed":
		switch rng.IntN(4) {
		case 0:
			return http.MethodGet, "/"
		case 1:
			return http.MethodGet, fmt.Sprintf("/probe-%d-%06d", index, rng.IntN(1_000_000))
		case 2:
			base := authPaths[rng.IntN(len(authPaths))]
			return http.MethodGet, fmt.Sprintf("%s/%d", base, index)
		default:
			methods := []string{http.MethodPost, http.MethodPut, http.MethodDelete}
			return methods[rng.IntN(len(methods))], fmt.Sprintf("/api/v1/probe-%d", index)
		}
	default:
		return http.MethodGet, "/"
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isConnError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF)
}
