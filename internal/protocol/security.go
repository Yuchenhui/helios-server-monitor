package protocol

// Security is the ban-coverage digest produced by the root-owned timer every
// five minutes. It is the only place full addresses appear on the wire, which
// is why it is validated so narrowly: literals only, no CIDR, no zones, hard
// caps, and a size limit that forces a truncation to be declared as partial.
//
// The agent reads /run/helios/security.json; the server keeps only the newest
// snapshot per node, in its own table, and never prints addresses.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

const (
	// PatrolSecurityMaxBytes bounds the section on the wire and in a report.
	PatrolSecurityMaxBytes = 16 << 10

	// SecurityFileMaxBytes bounds the local file. It is larger than the wire
	// limit because a full allowed snapshot can exceed 16 KiB once encoded;
	// the agent trims it, keeps the counts and marks the section partial.
	SecurityFileMaxBytes = 512 << 10

	// Caps on repeated sections.
	MaxSecuritySources      = 32
	MaxSecurityIPsPerSource = 512
)

var fail2banJailPattern = regexp.MustCompile(`^fail2ban:[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// PatrolSecurity is one ban-coverage observation.
type PatrolSecurity struct {
	ObservedAt     ZTime            `json:"observed_at"`
	Status         string           `json:"status"`
	Firewall       string           `json:"firewall"`
	FirewallSource string           `json:"firewall_source"`
	SSH            *SSHCounts       `json:"ssh"`
	Sources        []SecuritySource `json:"sources"`
}

// SSHCounts are evidence from the journal, not an attack score. A nil count
// means the probe could not read it; zero means it read a zero.
type SSHCounts struct {
	Failed1h          *int `json:"failed_1h"`
	Failed24h         *int `json:"failed_24h"`
	Invalid24h        *int `json:"invalid_24h"`
	PasswordFailed24h *int `json:"password_failed_24h"`
	Accepted24h       *int `json:"accepted_24h"`
	UniqueSources24h  *int `json:"unique_sources_24h"`
}

// SecuritySource is one ban source: a fail2ban jail, the sing-box guard, or
// the ufw configuration.
type SecuritySource struct {
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Count  *int     `json:"count"`
	IPs    []string `json:"ips"`
}

// RedactedSource carries the source without its addresses.
type RedactedSource struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Count  *int   `json:"count"`
}

// RedactedSecurity is the browser-safe shape. It has no field that can hold an
// address, so a serialisation mistake cannot leak one.
type RedactedSecurity struct {
	ObservedAt     ZTime            `json:"observed_at"`
	Status         string           `json:"status"`
	Firewall       string           `json:"firewall"`
	FirewallSource string           `json:"firewall_source"`
	SSH            *SSHCounts       `json:"ssh"`
	Sources        []RedactedSource `json:"sources"`
}

// ParsePatrolSecurity decodes a section that arrived in a report. It enforces
// every structural rule, the caps and the wire size.
func ParsePatrolSecurity(body []byte) (*PatrolSecurity, error) {
	if len(body) > PatrolSecurityMaxBytes {
		return nil, fmt.Errorf("protocol: security section is %d bytes, over the %d byte limit", len(body), PatrolSecurityMaxBytes)
	}
	section, err := decodeSecurity(body)
	if err != nil {
		return nil, err
	}
	if err := section.validate(true); err != nil {
		return nil, err
	}
	return section, nil
}

// ParseSecurityFile decodes a locally written file. Caps and size are not
// enforced here because Normalize trims them while keeping the counts; only
// structural rules apply, so a broken producer is caught, not silently cut.
func ParseSecurityFile(body []byte) (*PatrolSecurity, error) {
	section, err := decodeSecurity(body)
	if err != nil {
		return nil, err
	}
	if err := section.validate(false); err != nil {
		return nil, err
	}
	return section, nil
}

func decodeSecurity(body []byte) (*PatrolSecurity, error) {
	var section PatrolSecurity
	if err := decodeStrict(body, &section); err != nil {
		return nil, fmt.Errorf("protocol: malformed security section: %w", err)
	}
	return &section, nil
}

// Validate applies the full wire contract, including caps and the size limit.
func (p *PatrolSecurity) Validate() error {
	if err := p.validate(true); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("security: encode: %w", err)
	}
	if len(raw) > PatrolSecurityMaxBytes {
		return fmt.Errorf("security: section is %d bytes, over the %d byte limit", len(raw), PatrolSecurityMaxBytes)
	}
	return nil
}

// validate checks structure and, when strict, the caps and the consistency
// rules that make "complete" mean something.
func (p *PatrolSecurity) validate(strict bool) error {
	if p.ObservedAt.IsZero() {
		return errors.New("security: observed_at is required")
	}
	if !oneOf(p.Status, "complete", "partial", "unknown") {
		return fmt.Errorf("security: unsupported status %q", p.Status)
	}
	if !oneOf(p.Firewall, "active", "inactive", "unknown") {
		return fmt.Errorf("security: unsupported firewall state %q", p.Firewall)
	}
	if !oneOf(p.FirewallSource, "ufw-service", "firewalld-service", "unknown") {
		return fmt.Errorf("security: unsupported firewall source %q", p.FirewallSource)
	}
	if p.SSH != nil {
		for name, value := range map[string]*int{
			"failed_1h":           p.SSH.Failed1h,
			"failed_24h":          p.SSH.Failed24h,
			"invalid_24h":         p.SSH.Invalid24h,
			"password_failed_24h": p.SSH.PasswordFailed24h,
			"accepted_24h":        p.SSH.Accepted24h,
			"unique_sources_24h":  p.SSH.UniqueSources24h,
		} {
			if value != nil && *value < 0 {
				return fmt.Errorf("security: ssh %s must not be negative", name)
			}
		}
	}
	if p.Sources == nil {
		return errors.New("security: sources must be an array, null is not a list")
	}
	if strict && len(p.Sources) > MaxSecuritySources {
		return fmt.Errorf("security: %d sources, limit %d", len(p.Sources), MaxSecuritySources)
	}
	seenSources := make(map[string]bool, len(p.Sources))
	for i := range p.Sources {
		source := &p.Sources[i]
		if !validSecuritySourceName(source.Name) {
			return fmt.Errorf("security: source %d has an unsupported name", i)
		}
		if !oneOf(source.Status, "complete", "partial", "unknown") {
			return fmt.Errorf("security: source %q has unsupported status %q", source.Name, source.Status)
		}
		if source.Count != nil && *source.Count < 0 {
			return fmt.Errorf("security: source %q has a negative count", source.Name)
		}
		if source.IPs == nil {
			return fmt.Errorf("security: source %q must carry an ips array", source.Name)
		}
		if strict && len(source.IPs) > MaxSecurityIPsPerSource {
			return fmt.Errorf("security: source %q has %d addresses, limit %d", source.Name, len(source.IPs), MaxSecurityIPsPerSource)
		}
		seen := make(map[string]bool, len(source.IPs))
		for _, raw := range source.IPs {
			addr, ok := canonicalIP(raw)
			if !ok {
				return fmt.Errorf("security: source %q carries a non-literal address", source.Name)
			}
			if strict && seen[addr] {
				// A local file may repeat an address; the agent deduplicates it
				// before sending. The wire never carries a duplicate.
				return fmt.Errorf("security: source %q repeats an address", source.Name)
			}
			seen[addr] = true
		}
		if seenSources[source.Name] {
			return fmt.Errorf("security: duplicate source %q", source.Name)
		}
		seenSources[source.Name] = true
	}
	if strict && p.Status == "complete" {
		// "complete" is a claim about coverage. It is only true when something
		// was actually read, every source is complete, and every source can
		// account for exactly the addresses it lists.
		if len(p.Sources) == 0 {
			return errors.New("security: complete requires at least one source")
		}
		for i := range p.Sources {
			source := &p.Sources[i]
			if source.Status != "complete" {
				return fmt.Errorf("security: complete requires every source complete, %q is %q", source.Name, source.Status)
			}
			if source.Count == nil || *source.Count != len(source.IPs) {
				return fmt.Errorf("security: source %q count does not match its addresses", source.Name)
			}
		}
	}
	return nil
}

func validSecuritySourceName(name string) bool {
	if name == "singbox-protect" || name == "ufw-config" {
		return true
	}
	return fail2banJailPattern.MatchString(name)
}

// Normalize returns a copy trimmed to the wire limits. It never drops a count:
// addresses are shortened first, sources only if the cap itself is exceeded,
// and any change downgrades the affected status to partial.
func (p *PatrolSecurity) Normalize(limit int) *PatrolSecurity {
	out := *p
	out.Sources = make([]SecuritySource, 0, len(p.Sources))
	trimmed := false

	sources := p.Sources
	if len(sources) > MaxSecuritySources {
		sources = sources[:MaxSecuritySources]
		trimmed = true
	}
	for _, source := range sources {
		copied := source
		deduped := make([]string, 0, len(source.IPs))
		seen := make(map[string]bool, len(source.IPs))
		for _, raw := range source.IPs {
			addr, ok := canonicalIP(raw)
			if !ok || seen[addr] {
				trimmed = true
				continue
			}
			seen[addr] = true
			deduped = append(deduped, addr)
		}
		if len(deduped) > MaxSecurityIPsPerSource {
			deduped = deduped[:MaxSecurityIPsPerSource]
			trimmed = true
		}
		if len(deduped) != len(source.IPs) && len(deduped) < len(source.IPs) {
			trimmed = true
		}
		copied.IPs = deduped
		out.Sources = append(out.Sources, copied)
	}

	if trimmed {
		for i := range out.Sources {
			if out.Sources[i].Status == "complete" {
				out.Sources[i].Status = "partial"
			}
		}
		out.Status = "partial"
	}

	// Fit the wire limit by dropping trailing addresses, keeping counts and
	// source identities. A count without its addresses is a visible gap, not
	// a smaller number.
	if limit > 0 {
		total := 0
		for i := range out.Sources {
			total += len(out.Sources[i].IPs)
		}
		if total > 0 {
			if raw, err := json.Marshal(out); err == nil && len(raw) > limit {
				keep := maxAddressesThatFit(&out, limit, total)
				out = *keepFirstAddresses(&out, keep)
				out.Status = "partial"
				for i := range out.Sources {
					if out.Sources[i].Status == "complete" && len(out.Sources[i].IPs) != countOrZero(out.Sources[i].Count) {
						out.Sources[i].Status = "partial"
					}
				}
			}
		}
	}
	return &out
}

func countOrZero(count *int) int {
	if count == nil {
		return 0
	}
	return *count
}

// keepFirstAddresses truncates to the first n addresses across sources in
// order, leaving an empty (not nil) array behind so the shape stays a list.
func keepFirstAddresses(in *PatrolSecurity, n int) *PatrolSecurity {
	out := *in
	out.Sources = make([]SecuritySource, len(in.Sources))
	budget := n
	for i, source := range in.Sources {
		copied := source
		keep := min(len(source.IPs), budget)
		copied.IPs = append([]string{}, source.IPs[:keep]...)
		budget -= keep
		out.Sources[i] = copied
	}
	return &out
}

func maxAddressesThatFit(in *PatrolSecurity, limit, total int) int {
	lo, hi := 0, total
	for lo < hi {
		mid := (lo + hi + 1) / 2
		candidate := keepFirstAddresses(in, mid)
		raw, err := json.Marshal(candidate)
		if err == nil && len(raw) <= limit {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo
}

// Redacted strips every address, keeping the counts and evidence.
func (p *PatrolSecurity) Redacted() RedactedSecurity {
	out := RedactedSecurity{
		ObservedAt:     p.ObservedAt,
		Status:         p.Status,
		Firewall:       p.Firewall,
		FirewallSource: p.FirewallSource,
		SSH:            p.SSH,
		Sources:        make([]RedactedSource, 0, len(p.Sources)),
	}
	for _, source := range p.Sources {
		out.Sources = append(out.Sources, RedactedSource{Name: source.Name, Status: source.Status, Count: source.Count})
	}
	return out
}

// UniqueBanCount counts distinct addresses across every source.
func (p *PatrolSecurity) UniqueBanCount() int {
	seen := make(map[string]bool)
	for _, source := range p.Sources {
		for _, raw := range source.IPs {
			if addr, ok := canonicalIP(raw); ok {
				seen[addr] = true
			}
		}
	}
	return len(seen)
}

// AllComplete reports whether every source claims complete coverage.
func (p *PatrolSecurity) AllComplete() bool {
	if p.Status != "complete" {
		return false
	}
	for _, source := range p.Sources {
		if source.Status != "complete" {
			return false
		}
	}
	return len(p.Sources) > 0
}

// SortedAddresses returns the distinct addresses of all sources, IPv4 first
// by numeric value and then IPv6, which is the order the text export uses.
func (p *PatrolSecurity) SortedAddresses() []string {
	seen := make(map[netip.Addr]bool)
	for _, source := range p.Sources {
		for _, raw := range source.IPs {
			if addr, err := netip.ParseAddr(raw); err == nil {
				seen[addr.Unmap()] = true
			}
		}
	}
	addrs := make([]netip.Addr, 0, len(seen))
	for addr := range seen {
		addrs = append(addrs, addr)
	}
	sort.Slice(addrs, func(i, j int) bool { return lessAddress(addrs[i], addrs[j]) })
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.String())
	}
	return out
}

func lessAddress(a, b netip.Addr) bool {
	// IPv4 sorts before IPv6; inside a family, compare the raw bytes.
	if a.Is4() != b.Is4() {
		return a.Is4()
	}
	ab, bb := a.AsSlice(), b.AsSlice()
	for i := range min(len(ab), len(bb)) {
		if ab[i] != bb[i] {
			return ab[i] < bb[i]
		}
	}
	return len(ab) < len(bb)
}

// canonicalIP accepts only a bare IPv4 or IPv6 literal and returns its
// canonical text. CIDR blocks, zone identifiers and whitespace all fail.
func canonicalIP(raw string) (string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		// netip accepts a zone suffix; a ban list entry never has one.
		return "", false
	}
	return addr.String(), true
}
