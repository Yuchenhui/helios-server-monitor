package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

func securityFixtureJSON(t *testing.T, section *protocol.PatrolSecurity) string {
	t.Helper()
	raw, err := json.Marshal(section)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func securitySection(t *testing.T, ips []string, status string) *protocol.PatrolSecurity {
	t.Helper()
	at, err := time.Parse("2006-01-02T15:04:05Z", "2026-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	count := len(ips)
	return &protocol.PatrolSecurity{
		ObservedAt:     protocol.ZTime{Time: at},
		Status:         status,
		Firewall:       "active",
		FirewallSource: "ufw-service",
		Sources: []protocol.SecuritySource{
			{Name: "fail2ban:sshd", Status: status, Count: &count, IPs: append([]string{}, ips...)},
		},
	}
}

func TestSecurityFileIsRead(t *testing.T) {
	section := securitySection(t, []string{"192.0.2.23", "2001:db8::1"}, "complete")
	dir := writePatrolDir(t, map[string]string{
		"fast.json":     fastFixtureJSON,
		"daily.json":    dailyFixtureJSON,
		"security.json": securityFixtureJSON(t, section),
	})
	patrol := NewPatrolReader(dir, nil).Read(time.Now())
	if patrol == nil || patrol.Security == nil {
		t.Fatalf("security missing: %+v", patrol)
	}
	if got := patrol.Security.UniqueBanCount(); got != 2 {
		t.Fatalf("unique bans: %d", got)
	}
	if patrol.Security.Status != "complete" {
		t.Fatalf("status: %s", patrol.Security.Status)
	}
}

func TestSecurityFileAbsentLeavesOtherSections(t *testing.T) {
	dir := writePatrolDir(t, map[string]string{
		"fast.json":  fastFixtureJSON,
		"daily.json": dailyFixtureJSON,
	})
	patrol := NewPatrolReader(dir, nil).Read(time.Now())
	if patrol == nil || patrol.Fast == nil || patrol.Daily == nil {
		t.Fatalf("sections: %+v", patrol)
	}
	if patrol.Security != nil {
		t.Fatalf("security must stay absent: %+v", patrol.Security)
	}
}

// A malformed security file costs that section only.
func TestSecurityFileMalformedKeepsTelemetry(t *testing.T) {
	dir := writePatrolDir(t, map[string]string{
		"fast.json":     fastFixtureJSON,
		"daily.json":    dailyFixtureJSON,
		"security.json": `{"observed_at":"2026-01-01T00:00:00Z","status":"complete","firewall":"active","firewall_source":"ufw-service","sources":[{"name":"fail2ban:sshd","status":"complete","count":1,"ips":["192.0.2.0/24"]}]}`,
	})
	var logs []string
	reader := NewPatrolReader(dir, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	patrol := reader.Read(time.Now())
	if patrol == nil || patrol.Security != nil {
		t.Fatalf("malformed security must be dropped: %+v", patrol)
	}
	if patrol.Fast == nil || patrol.Daily == nil {
		t.Fatal("fast and daily must survive")
	}
	if len(logs) == 0 || strings.Contains(strings.Join(logs, " "), "192.0.2") {
		t.Fatalf("expected a log line without addresses: %v", logs)
	}
}

// A file over the wire limit is trimmed, its counts survive and the section
// declares itself partial.
func TestSecurityFileOverLimitIsTrimmed(t *testing.T) {
	section := securitySection(t, nil, "complete")
	section.Sources = nil
	for source := range 6 {
		ips := make([]string, 400)
		for i := range ips {
			ips[i] = fmt.Sprintf("10.%d.%d.%d", source, i/250, i%250)
		}
		count := len(ips)
		section.Sources = append(section.Sources, protocol.SecuritySource{
			Name: fmt.Sprintf("fail2ban:j%d", source), Status: "complete", Count: &count, IPs: ips,
		})
	}
	body := securityFixtureJSON(t, section)
	if len(body) <= protocol.PatrolSecurityMaxBytes {
		t.Fatalf("fixture only %d bytes", len(body))
	}
	dir := writePatrolDir(t, map[string]string{"security.json": body})
	patrol := NewPatrolReader(dir, nil).Read(time.Now())
	if patrol == nil || patrol.Security == nil {
		t.Fatal("security dropped instead of trimmed")
	}
	trimmed, err := json.Marshal(patrol.Security)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmed) > protocol.PatrolSecurityMaxBytes {
		t.Fatalf("trimmed section is %d bytes", len(trimmed))
	}
	if patrol.Security.Status != "partial" {
		t.Fatalf("status: %s", patrol.Security.Status)
	}
	if len(patrol.Security.Sources) != len(section.Sources) {
		t.Fatalf("sources lost: %d", len(patrol.Security.Sources))
	}
	withAddresses := 0
	for i := range patrol.Security.Sources {
		source := patrol.Security.Sources[i]
		if source.Count == nil || *source.Count != 400 {
			t.Fatalf("counts must survive trimming: %+v", source.Count)
		}
		if len(source.IPs) > 0 {
			withAddresses++
		}
	}
	if withAddresses == 0 {
		t.Fatal("trimming dropped every address; the list is now unreadable")
	}
	if err := patrol.Security.Validate(); err != nil {
		t.Fatalf("trimmed section must be wire-legal: %v", err)
	}
}

func TestSecurityFileDedupesAndCapsPerSource(t *testing.T) {
	ips := make([]string, 600)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.%d.%d", (i/250)%600, i%250)
	}
	ips[1] = ips[0] // duplicate
	section := securitySection(t, nil, "complete")
	section.Sources = []protocol.SecuritySource{{
		Name: "fail2ban:sshd", Status: "complete", Count: intPtrLocal(600), IPs: ips,
	}}
	dir := writePatrolDir(t, map[string]string{"security.json": securityFixtureJSON(t, section)})
	patrol := NewPatrolReader(dir, nil).Read(time.Now())
	if patrol == nil || patrol.Security == nil {
		t.Fatal("security missing")
	}
	if len(patrol.Security.Sources[0].IPs) != protocol.MaxSecurityIPsPerSource {
		t.Fatalf("per-source cap: %d", len(patrol.Security.Sources[0].IPs))
	}
	if patrol.Security.Status != "partial" {
		t.Fatal("trimming must be declared")
	}
	if patrol.Security.Sources[0].Count == nil || *patrol.Security.Sources[0].Count != 600 {
		t.Fatal("count must be preserved")
	}
}

func intPtrLocal(v int) *int { return &v }

// The report still ships when the security section alone is unusable.
func TestEncodeReportSurvivesBrokenSecurity(t *testing.T) {
	report := validReport(t)
	report.Patrol.Security = &protocol.PatrolSecurity{
		ObservedAt:     report.Patrol.Fast.ObservedAt,
		Status:         "complete",
		Firewall:       "active",
		FirewallSource: "ufw-service",
		Sources:        []protocol.SecuritySource{{Name: "fail2ban:sshd", Status: "complete", Count: intPtrLocal(1), IPs: []string{"not-an-ip"}}},
	}
	body, err := encodeReport(report, nil)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	parsed, err := protocol.Parse(body)
	if err != nil {
		t.Fatalf("delivered body must stay valid: %v", err)
	}
	if parsed.Patrol == nil || parsed.Patrol.Security != nil || parsed.Patrol.Fast == nil {
		t.Fatalf("only the security section should be dropped: %+v", parsed.Patrol)
	}
	if len(parsed.Metrics) != 2 {
		t.Fatalf("metrics lost: %d", len(parsed.Metrics))
	}
}
