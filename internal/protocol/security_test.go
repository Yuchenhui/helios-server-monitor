package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func securityTime(t *testing.T, text string) ZTime {
	t.Helper()
	parsed, err := time.Parse("2006-01-02T15:04:05Z", text)
	if err != nil {
		t.Fatal(err)
	}
	return ZTime{Time: parsed}
}

func countPtr(v int) *int { return &v }

func securityFixture(t *testing.T) *PatrolSecurity {
	t.Helper()
	return &PatrolSecurity{
		ObservedAt:     securityTime(t, "2026-01-01T00:00:00Z"),
		Status:         "complete",
		Firewall:       "active",
		FirewallSource: "ufw-service",
		SSH: &SSHCounts{
			Failed1h:          countPtr(0),
			Failed24h:         countPtr(1),
			Invalid24h:        countPtr(1),
			PasswordFailed24h: countPtr(0),
			Accepted24h:       countPtr(2),
			UniqueSources24h:  countPtr(1),
		},
		Sources: []SecuritySource{
			{Name: "fail2ban:sshd", Status: "complete", Count: countPtr(2), IPs: []string{"192.0.2.23", "2001:db8::1"}},
			{Name: "singbox-protect", Status: "complete", Count: countPtr(0), IPs: []string{}},
		},
	}
}

// ipAt returns a unique IPv4 literal for index i.
func ipAt(i int) string {
	return fmt.Sprintf("198.51.%d.%d", i/250, i%250)
}

func TestSecurityRoundTrip(t *testing.T) {
	raw, err := json.Marshal(securityFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePatrolSecurity(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Status != "complete" || len(parsed.Sources) != 2 {
		t.Fatalf("parsed: %+v", parsed)
	}
	if got := parsed.UniqueBanCount(); got != 2 {
		t.Fatalf("unique bans: %d", got)
	}
}

// Zero and unknown must stay distinguishable on the wire.
func TestSecurityNullCountsArePreserved(t *testing.T) {
	section := securityFixture(t)
	section.SSH.Failed1h = nil
	raw, err := json.Marshal(section)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"failed_1h":null`) {
		t.Fatalf("null count lost: %s", raw)
	}
	parsed, err := ParsePatrolSecurity(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SSH.Failed1h != nil {
		t.Fatal("nil must not become zero")
	}
	if parsed.SSH.Failed24h == nil || *parsed.SSH.Failed24h != 1 {
		t.Fatal("observed count must survive")
	}
}

func TestSecurityRejectsMalformedPayloads(t *testing.T) {
	base := func(t *testing.T) map[string]any {
		t.Helper()
		raw, err := json.Marshal(securityFixture(t))
		if err != nil {
			t.Fatal(err)
		}
		var generic map[string]any
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatal(err)
		}
		return generic
	}

	cases := map[string]func(map[string]any){
		"unknown key":         func(m map[string]any) { m["command"] = "ufw reset" },
		"bad status":          func(m map[string]any) { m["status"] = "probably" },
		"bad firewall":        func(m map[string]any) { m["firewall"] = "enabled" },
		"bad firewall source": func(m map[string]any) { m["firewall_source"] = "iptables" },
		"sources null":        func(m map[string]any) { m["sources"] = nil },
		"missing sources":     func(m map[string]any) { delete(m, "sources") },
		"missing observed":    func(m map[string]any) { delete(m, "observed_at") },
		"fractional time":     func(m map[string]any) { m["observed_at"] = "2026-01-01T00:00:00.500Z" },
		"negative count":      func(m map[string]any) { m["ssh"].(map[string]any)["failed_1h"] = -1 },
	}
	for name, mutate := range cases {
		body := base(t)
		mutate(body)
		raw, _ := json.Marshal(body)
		if _, err := ParsePatrolSecurity(raw); err == nil {
			t.Errorf("%s: accepted %s", name, raw)
		}
	}
}

func TestSecurityRejectsBadSourcesAndAddresses(t *testing.T) {
	build := func(name, status string, ips []string, count int) *PatrolSecurity {
		section := securityFixture(t)
		section.Sources = []SecuritySource{{Name: name, Status: status, Count: countPtr(count), IPs: ips}}
		return section
	}
	cases := map[string]*PatrolSecurity{
		"cidr":              build("fail2ban:sshd", "complete", []string{"192.0.2.0/24"}, 1),
		"zone":              build("fail2ban:sshd", "complete", []string{"fe80::1%eth0"}, 1),
		"space":             build("fail2ban:sshd", "complete", []string{" 192.0.2.1"}, 1),
		"hostname":          build("fail2ban:sshd", "complete", []string{"example.test"}, 1),
		"duplicate ip":      build("fail2ban:sshd", "complete", []string{"192.0.2.1", "192.0.2.1"}, 2),
		"bad name":          build("fail2ban:", "complete", []string{"192.0.2.1"}, 1),
		"bad name text":     build("fail2ban:sshd extra", "complete", []string{"192.0.2.1"}, 1),
		"bad source status": build("fail2ban:sshd", "healthy", []string{"192.0.2.1"}, 1),
	}
	for name, section := range cases {
		raw, err := json.Marshal(section)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePatrolSecurity(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// "complete" is a claim: no sources, an incomplete source, or a count that
// disagrees with the list all make it false.
func TestSecurityCompleteMustBeConsistent(t *testing.T) {
	empty := securityFixture(t)
	empty.Sources = []SecuritySource{}
	if err := empty.Validate(); err == nil {
		t.Error("complete with no sources accepted")
	}

	partialSource := securityFixture(t)
	partialSource.Sources[0].Status = "partial"
	if err := partialSource.Validate(); err == nil {
		t.Error("complete with a partial source accepted")
	}

	mismatch := securityFixture(t)
	*mismatch.Sources[0].Count = 5
	if err := mismatch.Validate(); err == nil {
		t.Error("complete with a count mismatch accepted")
	}

	unknownCount := securityFixture(t)
	unknownCount.Sources[0].Count = nil
	if err := unknownCount.Validate(); err == nil {
		t.Error("complete without a count accepted")
	}

	// A partial snapshot may carry a count without all of its addresses.
	partial := securityFixture(t)
	partial.Status = "partial"
	partial.Sources[0].Status = "partial"
	partial.Sources[0].Count = countPtr(9)
	if err := partial.Validate(); err != nil {
		t.Fatalf("partial snapshot rejected: %v", err)
	}
}

func TestSecurityPerSourceAndSourceCaps(t *testing.T) {
	many := securityFixture(t)
	ips := make([]string, MaxSecurityIPsPerSource+1)
	for i := range ips {
		ips[i] = ipAt(i)
	}
	many.Sources = []SecuritySource{{Name: "fail2ban:sshd", Status: "complete", Count: countPtr(len(ips)), IPs: ips}}
	raw, err := json.Marshal(many)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePatrolSecurity(raw); err == nil {
		t.Fatal("per-source cap not enforced")
	}

	manySources := securityFixture(t)
	manySources.Sources = nil
	for i := range MaxSecuritySources + 1 {
		manySources.Sources = append(manySources.Sources, SecuritySource{
			Name: fmt.Sprintf("fail2ban:j%d", i), Status: "complete", Count: countPtr(0), IPs: []string{},
		})
	}
	raw, err = json.Marshal(manySources)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePatrolSecurity(raw); err == nil {
		t.Fatal("source cap not enforced")
	}
}

// A structurally valid section can still be too large for the wire; that is a
// size refusal, and the agent answers it by trimming and declaring partial.
func TestSecurityWireSizeLimit(t *testing.T) {
	section := securityFixture(t)
	section.Sources = nil
	for s := range 6 {
		ips := make([]string, MaxSecurityIPsPerSource)
		for i := range ips {
			ips[i] = fmt.Sprintf("10.%d.%d.%d", s, i/250, i%250)
		}
		section.Sources = append(section.Sources, SecuritySource{
			Name: fmt.Sprintf("fail2ban:j%d", s), Status: "complete", Count: countPtr(len(ips)), IPs: ips,
		})
	}
	raw, err := json.Marshal(section)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= PatrolSecurityMaxBytes {
		t.Fatalf("fixture is only %d bytes", len(raw))
	}
	if _, err := ParsePatrolSecurity(raw); err == nil {
		t.Fatal("wire size limit not enforced")
	}
	if err := section.Validate(); err == nil {
		t.Fatal("Validate must reject an oversized section too")
	}

	normalized := section.Normalize(PatrolSecurityMaxBytes)
	trimmed, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmed) > PatrolSecurityMaxBytes {
		t.Fatalf("normalized section is %d bytes", len(trimmed))
	}
	if normalized.Status != "partial" {
		t.Fatalf("trimmed section must be partial, got %q", normalized.Status)
	}
	if len(normalized.Sources) != len(section.Sources) {
		t.Fatal("sources must survive trimming")
	}
	for i := range normalized.Sources {
		if normalized.Sources[i].Count == nil || *normalized.Sources[i].Count != MaxSecurityIPsPerSource {
			t.Fatalf("count must survive trimming: %+v", normalized.Sources[i].Count)
		}
	}
	if err := normalized.Validate(); err != nil {
		t.Fatalf("normalized section must stay valid: %v", err)
	}
}

func TestSecurityNormalizeDedupesAndCaps(t *testing.T) {
	section := securityFixture(t)
	section.Sources = []SecuritySource{
		{Name: "fail2ban:sshd", Status: "complete", Count: countPtr(3), IPs: []string{"192.0.2.1", "192.0.2.1", "2001:db8::1"}},
	}
	normalized := section.Normalize(PatrolSecurityMaxBytes)
	if len(normalized.Sources[0].IPs) != 2 {
		t.Fatalf("duplicates survived: %v", normalized.Sources[0].IPs)
	}
	if normalized.Status != "partial" {
		t.Fatal("deduplication changed the list, so it cannot stay complete")
	}

	manySources := securityFixture(t)
	manySources.Sources = nil
	for i := range MaxSecuritySources + 3 {
		manySources.Sources = append(manySources.Sources, SecuritySource{
			Name: fmt.Sprintf("fail2ban:j%d", i), Status: "complete", Count: countPtr(0), IPs: []string{},
		})
	}
	trimmed := manySources.Normalize(PatrolSecurityMaxBytes)
	if len(trimmed.Sources) != MaxSecuritySources {
		t.Fatalf("sources: %d", len(trimmed.Sources))
	}
	if trimmed.Status != "partial" {
		t.Fatal("dropping sources must be declared")
	}
}

func TestSecurityNormalizeKeepsCompleteWhenNothingChanges(t *testing.T) {
	section := securityFixture(t)
	normalized := section.Normalize(PatrolSecurityMaxBytes)
	if normalized.Status != "complete" {
		t.Fatalf("untouched section must stay complete, got %q", normalized.Status)
	}
	if err := normalized.Validate(); err != nil {
		t.Fatalf("normalized: %v", err)
	}
}

// The browser view must not contain a field that can hold an address.
func TestSecurityRedactedHasNoAddresses(t *testing.T) {
	raw, err := json.Marshal(securityFixture(t).Redacted())
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "192.0.2.23") || strings.Contains(text, `"ips"`) {
		t.Fatalf("redacted view leaks: %s", text)
	}
	if !strings.Contains(text, `"count":0`) || !strings.Contains(text, `"firewall_source":"ufw-service"`) {
		t.Fatalf("counts or evidence lost: %s", text)
	}
}

func TestSecurityAddressOrdering(t *testing.T) {
	section := &PatrolSecurity{Sources: []SecuritySource{
		{Name: "fail2ban:sshd", IPs: []string{"2001:db8::2", "10.0.0.10", "2001:db8::1"}},
		{Name: "ufw-config", IPs: []string{"10.0.0.2", "10.0.0.10"}},
	}}
	got := section.SortedAddresses()
	want := []string{"10.0.0.2", "10.0.0.10", "2001:db8::1", "2001:db8::2"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order: got %v want %v", got, want)
		}
	}
	if section.UniqueBanCount() != 4 {
		t.Fatalf("unique: %d", section.UniqueBanCount())
	}
}

func TestSecurityAllComplete(t *testing.T) {
	if !securityFixture(t).AllComplete() {
		t.Fatal("fixture should be complete")
	}
	partial := securityFixture(t)
	partial.Status = "partial"
	if partial.AllComplete() {
		t.Fatal("partial snapshot must not be exportable")
	}
	incompleteSource := securityFixture(t)
	incompleteSource.Sources[1].Status = "unknown"
	if incompleteSource.AllComplete() {
		t.Fatal("unknown source must not be exportable")
	}
}
