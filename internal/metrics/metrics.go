// Package metrics renders bounded local operational metrics.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Readiness is the stable operational readiness contract.
type Readiness struct {
	Ready     bool   `json:"ready"`
	Code      string `json:"reason_code"`
	Detail    string `json:"detail"`
	Mode      string `json:"mode"`
	Database  string `json:"database"`
	Ingestion string `json:"ingestion"`
	Firewall  string `json:"firewall"`
	Topology  string `json:"topology"`
}

// DecisionLabel identifies bounded policy outcome labels.
type DecisionLabel struct {
	Action string
	Reason string
}

// FirewallOperationLabel identifies bounded firewall operation labels.
type FirewallOperationLabel struct {
	Operation string
	Result    string
}

// InvalidEventLabel identifies a configured source and stable parser reason.
type InvalidEventLabel struct {
	Source string
	Reason string
}

// SourceHealth identifies a configured source and one bounded state.
type SourceHealth struct {
	Source string
	State  string
}

// Snapshot contains bounded operational values. It never contains request data.
type Snapshot struct {
	UptimeSeconds            float64
	QueueDepth               int
	QueueCapacity            int
	QueueDroppedTotal        uint64
	DatabaseState            string
	Readiness                Readiness
	EventsTotal              map[string]uint64
	InvalidEventsTotal       map[InvalidEventLabel]uint64
	SourceHealth             map[SourceHealth]float64
	SourceLagSeconds         map[string]float64
	SourceLastEventTimestamp map[string]float64
	DetectionSignalsTotal    map[string]uint64
	DecisionsTotal           map[DecisionLabel]uint64
	AutomaticOutcomesTotal   map[string]uint64
	ActiveBlocks             map[string]int
	FirewallOperationsTotal  map[FirewallOperationLabel]uint64
	FirewallReconcileErrors  uint64
}

// Render writes Prometheus text exposition for a bounded snapshot.
func Render(writer io.Writer, snapshot Snapshot) error {
	writeHeader(writer, "nginx_guard_uptime_seconds", "Seconds since the daemon started.", "gauge")
	if _, err := fmt.Fprintf(writer, "nginx_guard_uptime_seconds %s\n", formatFloat(snapshot.UptimeSeconds)); err != nil {
		return err
	}
	writeHeader(writer, "nginx_guard_queue_depth", "Current bounded ingestion queue depth.", "gauge")
	if _, err := fmt.Fprintf(writer, "nginx_guard_queue_depth %d\n", snapshot.QueueDepth); err != nil {
		return err
	}
	writeHeader(writer, "nginx_guard_queue_capacity", "Configured bounded ingestion queue capacity.", "gauge")
	if _, err := fmt.Fprintf(writer, "nginx_guard_queue_capacity %d\n", snapshot.QueueCapacity); err != nil {
		return err
	}
	writeHeader(writer, "nginx_guard_queue_dropped_total", "Records rejected because the bounded ingestion queue was full.", "counter")
	if _, err := fmt.Fprintf(writer, "nginx_guard_queue_dropped_total %d\n", snapshot.QueueDroppedTotal); err != nil {
		return err
	}

	writeHeader(writer, "nginx_guard_database_health", "Database health state, with one active state set to one.", "gauge")
	if _, err := fmt.Fprintf(writer, "nginx_guard_database_health{state=%s} 1\n", quoteLabel(snapshot.DatabaseState)); err != nil {
		return err
	}
	writeHeader(writer, "nginx_guard_ready", "Daemon readiness state, with one active state set to one.", "gauge")
	readyState := "not_ready"
	if snapshot.Readiness.Ready {
		readyState = "ready"
	}
	if _, err := fmt.Fprintf(writer, "nginx_guard_ready{state=%s,reason_code=%s} 1\n", quoteLabel(readyState), quoteLabel(snapshot.Readiness.Code)); err != nil {
		return err
	}

	writeHeader(writer, "nginx_guard_events_total", "Accepted canonical events by configured source.", "counter")
	for _, source := range sortedStrings(snapshot.EventsTotal) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_events_total{source=%s} %d\n", quoteLabel(source), snapshot.EventsTotal[source]); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_events_invalid_total", "Rejected source records by configured source and stable reason.", "counter")
	for _, label := range sortedInvalidLabels(snapshot.InvalidEventsTotal) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_events_invalid_total{source=%s,reason=%s} %d\n", quoteLabel(label.Source), quoteLabel(label.Reason), snapshot.InvalidEventsTotal[label]); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_source_health", "Configured source health state, with one active state set to one.", "gauge")
	for _, label := range sortedSourceHealth(snapshot.SourceHealth) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_source_health{source=%s,state=%s} %s\n", quoteLabel(label.Source), quoteLabel(label.State), formatFloat(snapshot.SourceHealth[label])); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_event_lag_seconds", "Most recent accepted event lag by configured source.", "gauge")
	for _, source := range sortedFloatKeys(snapshot.SourceLagSeconds) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_event_lag_seconds{source=%s} %s\n", quoteLabel(source), formatFloat(snapshot.SourceLagSeconds[source])); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_source_last_event_timestamp_seconds", "Unix timestamp of the most recent accepted event by configured source.", "gauge")
	for _, source := range sortedFloatKeys(snapshot.SourceLastEventTimestamp) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_source_last_event_timestamp_seconds{source=%s} %s\n", quoteLabel(source), formatFloat(snapshot.SourceLastEventTimestamp[source])); err != nil {
			return err
		}
	}

	writeHeader(writer, "nginx_guard_detection_signals_total", "Detection signals by bounded signal family.", "counter")
	for _, signal := range sortedUint64Keys(snapshot.DetectionSignalsTotal) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_detection_signals_total{signal=%s} %d\n", quoteLabel(signal), snapshot.DetectionSignalsTotal[signal]); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_decisions_total", "Policy decisions by bounded action and reason.", "counter")
	for _, label := range sortedDecisionLabels(snapshot.DecisionsTotal) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_decisions_total{action=%s,reason=%s} %d\n", quoteLabel(label.Action), quoteLabel(label.Reason), snapshot.DecisionsTotal[label]); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_automatic_enforcement_total", "Automatic enforcement outcomes by bounded result.", "counter")
	for _, outcome := range sortedUint64Keys(snapshot.AutomaticOutcomesTotal) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_automatic_enforcement_total{result=%s} %d\n", quoteLabel(outcome), snapshot.AutomaticOutcomesTotal[outcome]); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_active_blocks", "Current desired active blocks by IP family.", "gauge")
	for _, family := range sortedIntKeys(snapshot.ActiveBlocks) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_active_blocks{family=%s} %d\n", quoteLabel(family), snapshot.ActiveBlocks[family]); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_firewall_operations_total", "Firewall inspection and mutation outcomes by bounded operation and result.", "counter")
	for _, label := range sortedFirewallLabels(snapshot.FirewallOperationsTotal) {
		if _, err := fmt.Fprintf(writer, "nginx_guard_firewall_operations_total{operation=%s,result=%s} %d\n", quoteLabel(label.Operation), quoteLabel(label.Result), snapshot.FirewallOperationsTotal[label]); err != nil {
			return err
		}
	}
	writeHeader(writer, "nginx_guard_firewall_reconcile_errors_total", "Owned firewall reconciliation errors.", "counter")
	_, err := fmt.Fprintf(writer, "nginx_guard_firewall_reconcile_errors_total %d\n", snapshot.FirewallReconcileErrors)
	return err
}

// RenderWeb writes the bounded metrics exposed by the unprivileged WebUI process.
func RenderWeb(writer io.Writer, daemonState string) error {
	writeHeader(writer, "nginx_guard_webui_up", "WebUI process is serving requests.", "gauge")
	if _, err := fmt.Fprintln(writer, "nginx_guard_webui_up 1"); err != nil {
		return err
	}
	writeHeader(writer, "nginx_guard_webui_daemon_health", "Daemon health observed by the WebUI process.", "gauge")
	_, err := fmt.Fprintf(writer, "nginx_guard_webui_daemon_health{state=%s} 1\n", quoteLabel(daemonState))
	return err
}

func writeHeader(writer io.Writer, name, help, metricType string) {
	fmt.Fprintf(writer, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, metricType)
}

func quoteLabel(value string) string {
	return strconv.Quote(value)
}

func formatFloat(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}

func sortedStrings(values map[string]uint64) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func sortedUint64Keys(values map[string]uint64) []string {
	return sortedStrings(values)
}

func sortedFloatKeys(values map[string]float64) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func sortedIntKeys(values map[string]int) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func sortedInvalidLabels(values map[InvalidEventLabel]uint64) []InvalidEventLabel {
	result := make([]InvalidEventLabel, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Slice(result, func(left, right int) bool {
		return strings.Compare(result[left].Source+"\x00"+result[left].Reason, result[right].Source+"\x00"+result[right].Reason) < 0
	})
	return result
}

func sortedSourceHealth(values map[SourceHealth]float64) []SourceHealth {
	result := make([]SourceHealth, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].Source+"\x00"+result[left].State < result[right].Source+"\x00"+result[right].State
	})
	return result
}

func sortedDecisionLabels(values map[DecisionLabel]uint64) []DecisionLabel {
	result := make([]DecisionLabel, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].Action+"\x00"+result[left].Reason < result[right].Action+"\x00"+result[right].Reason
	})
	return result
}

func sortedFirewallLabels(values map[FirewallOperationLabel]uint64) []FirewallOperationLabel {
	result := make([]FirewallOperationLabel, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].Operation+"\x00"+result[left].Result < result[right].Operation+"\x00"+result[right].Result
	})
	return result
}
