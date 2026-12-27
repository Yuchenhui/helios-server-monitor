package protocol

// Patrol is the optional host digest produced by a root-owned local timer and
// re-read by the unprivileged agent from fixed files. It is deliberately a
// closed vocabulary: labels, enums and bounded counts only. No free text, no
// command lines, no paths, no environment and no URLs can pass validation.
//
// The object is optional both as a whole and per section. A node that does not
// run the timer simply never sends it, and every consumer must keep working.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"time"
)

const (
	// PatrolFastMaxBytes and PatrolDailyMaxBytes bound each source file on
	// disk, independently of the 64 KiB transport ceiling.
	PatrolFastMaxBytes  = 24 << 10
	PatrolDailyMaxBytes = 20 << 10

	// Caps on repeated sections.
	MaxPatrolContainers = 64
	MaxPatrolServices   = 32
	MaxPatrolUpdates    = 50
	MaxPatrolEvents     = 50
	MaxPatrolRepos      = 32
)

// Patrol kinds as stored and returned by the server.
const (
	PatrolKindFast  = "fast"
	PatrolKindDaily = "daily"
)

var (
	// containerNamePattern covers Docker and Compose names.
	containerNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	// imagePattern is a repository reference: an optional registry host with a
	// port, an optional path, and an optional tag. A scheme, credentials or
	// whitespace cannot appear, so it can never smuggle a URL or a command.
	imagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,190}(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._/-]{0,190})?(:[A-Za-z0-9._-]{1,128})?$`)
	// packagePattern accepts Debian and RPM package names.
	packagePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
	// versionPattern accepts Debian epochs, upstream tildes, revisions, an
	// appended architecture and RPM/EL8 release numbers with underscores,
	// e.g. 1:2.3.4~rc1-1+deb12u1, 1.2-1:amd64 and 2.9.1-1.el8_9.
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$`)
	// unitPattern accepts systemd unit names including templates.
	unitPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$`)
	// repoPattern is a short alias, never a URL.
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

const zTimeLayout = "2006-01-02T15:04:05Z"

// ZTime is a UTC RFC3339 timestamp with whole seconds and a literal Z suffix.
// Offsets and fractions are rejected so two producers cannot disagree about
// what "the same instant" looks like on the wire.
type ZTime struct{ time.Time }

// UnmarshalJSON enforces the wire format.
func (t *ZTime) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return errors.New("patrol: timestamp must be a string")
	}
	// time.Parse accepts fractional seconds even when the layout omits them,
	// so the exact wire form is checked by length as well.
	if len(text) != len(zTimeLayout) {
		return fmt.Errorf("patrol: timestamp %q must be UTC RFC3339 with whole seconds", text)
	}
	parsed, err := time.Parse(zTimeLayout, text)
	if err != nil {
		return fmt.Errorf("patrol: timestamp %q must be UTC RFC3339 with whole seconds", text)
	}
	t.Time = parsed
	return nil
}

// MarshalJSON always emits the canonical form.
func (t ZTime) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.Time.UTC().Format(zTimeLayout))
}

// Patrol carries zero or more sections. Each is versioned by its own
// observed_at; neither may stand in for the other.
type Patrol struct {
	Fast  *PatrolFast  `json:"fast,omitempty"`
	Daily *PatrolDaily `json:"daily,omitempty"`
	// Security carries ban coverage. It is separate from fast and daily: only
	// the newest snapshot is kept, and it never feeds the sample history.
	Security *PatrolSecurity `json:"security,omitempty"`
}

// PatrolFast is the short-lived view (containers, units, failures).
type PatrolFast struct {
	ObservedAt  ZTime              `json:"observed_at"`
	Docker      string             `json:"docker"`
	Containers  *[]PatrolContainer `json:"containers"`
	Services    *[]PatrolService   `json:"services"`
	FailedUnits *int               `json:"failed_units"`
}

// PatrolContainer is one container as the timer saw it.
type PatrolContainer struct {
	Name        string   `json:"name"`
	Image       string   `json:"image"`
	State       string   `json:"state"`
	Health      string   `json:"health"`
	Restarts    *int     `json:"restarts"`
	OOM         *bool    `json:"oom"`
	MemoryBytes *float64 `json:"memory_bytes"`
	CPUPct      *float64 `json:"cpu_pct"`
}

// PatrolService is one configured unit.
type PatrolService struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// PatrolDaily is the slow view (package, certificate, backup, security).
type PatrolDaily struct {
	ObservedAt         ZTime           `json:"observed_at"`
	Manager            string          `json:"manager"`
	IndexState         string          `json:"index_state"`
	IndexAgeHours      *float64        `json:"index_age_hours"`
	Pending            *int            `json:"pending"`
	Updates            *[]PatrolUpdate `json:"updates"`
	Events             *[]PatrolEvent  `json:"events"`
	CertDays           *float64        `json:"cert_days"`
	LastBackupAgeHours *float64        `json:"last_backup_age_hours"`
	SSHFailed          *int            `json:"ssh_failed"`
	Banned             *int            `json:"banned"`
	Firewall           *string         `json:"firewall"`
	RebootRequired     *bool           `json:"reboot_required"`
	Repositories       *[]PatrolRepo   `json:"repositories"`
}

// PatrolUpdate is one pending package.
type PatrolUpdate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// PatrolEvent is one package-manager history entry.
type PatrolEvent struct {
	At      ZTime  `json:"at"`
	Action  string `json:"action"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// PatrolRepo is one configured repository alias and its index age.
type PatrolRepo struct {
	Name     string   `json:"name"`
	State    string   `json:"state"`
	AgeHours *float64 `json:"age_hours"`
}

// ParsePatrolFast decodes and validates one fast section.
func ParsePatrolFast(body []byte) (*PatrolFast, error) {
	if len(body) > PatrolFastMaxBytes {
		return nil, fmt.Errorf("protocol: fast patrol is %d bytes, over the %d byte limit", len(body), PatrolFastMaxBytes)
	}
	var v PatrolFast
	if err := decodeStrict(body, &v); err != nil {
		return nil, fmt.Errorf("protocol: malformed fast patrol: %w", err)
	}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return &v, nil
}

// ParsePatrolDaily decodes and validates one daily section.
func ParsePatrolDaily(body []byte) (*PatrolDaily, error) {
	if len(body) > PatrolDailyMaxBytes {
		return nil, fmt.Errorf("protocol: daily patrol is %d bytes, over the %d byte limit", len(body), PatrolDailyMaxBytes)
	}
	var v PatrolDaily
	if err := decodeStrict(body, &v); err != nil {
		return nil, fmt.Errorf("protocol: malformed daily patrol: %w", err)
	}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return &v, nil
}

func decodeStrict(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return errors.New("trailing data after object")
	}
	return nil
}

// Validate checks one fast section.
func (p *PatrolFast) Validate() error {
	if p.ObservedAt.IsZero() {
		return errors.New("patrol: fast observed_at is required")
	}
	if !oneOf(p.Docker, "ok", "absent", "unknown") {
		return fmt.Errorf("patrol: unsupported docker state %q", p.Docker)
	}
	if p.FailedUnits != nil && *p.FailedUnits < 0 {
		return errors.New("patrol: failed_units must not be negative")
	}
	if p.Containers != nil {
		if len(*p.Containers) > MaxPatrolContainers {
			return fmt.Errorf("patrol: %d containers, limit %d", len(*p.Containers), MaxPatrolContainers)
		}
		seen := make(map[string]bool, len(*p.Containers))
		for i := range *p.Containers {
			c := &(*p.Containers)[i]
			if err := c.validate(); err != nil {
				return fmt.Errorf("patrol: container %d: %w", i, err)
			}
			if seen[c.Name] {
				return fmt.Errorf("patrol: duplicate container %q", c.Name)
			}
			seen[c.Name] = true
		}
	}
	if p.Services != nil {
		if len(*p.Services) > MaxPatrolServices {
			return fmt.Errorf("patrol: %d services, limit %d", len(*p.Services), MaxPatrolServices)
		}
		seen := make(map[string]bool, len(*p.Services))
		for i := range *p.Services {
			s := &(*p.Services)[i]
			if !unitPattern.MatchString(s.Name) {
				return fmt.Errorf("patrol: service %d has an invalid unit name", i)
			}
			if !oneOf(s.State, "active", "inactive", "failed", "activating", "deactivating", "reloading", "unknown") {
				return fmt.Errorf("patrol: service %d has unsupported state %q", i, s.State)
			}
			if seen[s.Name] {
				return fmt.Errorf("patrol: duplicate service %q", s.Name)
			}
			seen[s.Name] = true
		}
	}
	return nil
}

func (c *PatrolContainer) validate() error {
	if !containerNamePattern.MatchString(c.Name) {
		return errors.New("invalid name")
	}
	if !imagePattern.MatchString(c.Image) {
		return fmt.Errorf("container %q has an invalid image reference", c.Name)
	}
	if !oneOf(c.State, "created", "running", "paused", "restarting", "removing", "exited", "dead", "unknown") {
		return fmt.Errorf("container %q has unsupported state %q", c.Name, c.State)
	}
	if !oneOf(c.Health, "none", "starting", "healthy", "unhealthy", "unknown") {
		return fmt.Errorf("container %q has unsupported health %q", c.Name, c.Health)
	}
	if c.Restarts != nil && *c.Restarts < 0 {
		return fmt.Errorf("container %q has negative restarts", c.Name)
	}
	if err := boundedNumber(c.MemoryBytes, 0, 1<<50); err != nil {
		return fmt.Errorf("container %q memory_bytes: %w", c.Name, err)
	}
	// CPU is per core on this contract: one full core is 100.
	if err := boundedNumber(c.CPUPct, 0, 1e6); err != nil {
		return fmt.Errorf("container %q cpu_pct: %w", c.Name, err)
	}
	return nil
}

// Validate checks one daily section.
func (p *PatrolDaily) Validate() error {
	if p.ObservedAt.IsZero() {
		return errors.New("patrol: daily observed_at is required")
	}
	if !oneOf(p.Manager, "apt", "yum", "unknown") {
		return fmt.Errorf("patrol: unsupported package manager %q", p.Manager)
	}
	if !oneOf(p.IndexState, "ok", "stale", "unknown") {
		return fmt.Errorf("patrol: unsupported index state %q", p.IndexState)
	}
	if p.Firewall != nil && !oneOf(*p.Firewall, "active", "inactive", "unknown") {
		return fmt.Errorf("patrol: unsupported firewall state %q", *p.Firewall)
	}
	for name, value := range map[string]*float64{
		"index_age_hours":       p.IndexAgeHours,
		"last_backup_age_hours": p.LastBackupAgeHours,
	} {
		if err := boundedNumber(value, 0, 1e6); err != nil {
			return fmt.Errorf("patrol: %s: %w", name, err)
		}
	}
	// A certificate that expired yesterday reports a negative day count. That
	// is a fact worth showing, not a malformed field, so the lower bound is
	// symmetric with the upper one.
	if err := boundedNumber(p.CertDays, -1e6, 1e6); err != nil {
		return fmt.Errorf("patrol: cert_days: %w", err)
	}
	for name, value := range map[string]*int{
		"pending":    p.Pending,
		"ssh_failed": p.SSHFailed,
		"banned":     p.Banned,
	} {
		if value != nil && *value < 0 {
			return fmt.Errorf("patrol: %s must not be negative", name)
		}
	}
	if p.Updates != nil {
		if len(*p.Updates) > MaxPatrolUpdates {
			return fmt.Errorf("patrol: %d updates, limit %d", len(*p.Updates), MaxPatrolUpdates)
		}
		for i := range *p.Updates {
			u := &(*p.Updates)[i]
			if !packagePattern.MatchString(u.Name) {
				return fmt.Errorf("patrol: update %d has an invalid package name", i)
			}
			if !versionPattern.MatchString(u.Version) {
				return fmt.Errorf("patrol: update %d has an invalid version", i)
			}
		}
	}
	if p.Events != nil {
		if len(*p.Events) > MaxPatrolEvents {
			return fmt.Errorf("patrol: %d events, limit %d", len(*p.Events), MaxPatrolEvents)
		}
		for i := range *p.Events {
			e := &(*p.Events)[i]
			if e.At.IsZero() {
				return fmt.Errorf("patrol: event %d is missing at", i)
			}
			if !oneOf(e.Action, "install", "upgrade", "remove") {
				return fmt.Errorf("patrol: event %d has unsupported action %q", i, e.Action)
			}
			if !packagePattern.MatchString(e.Name) {
				return fmt.Errorf("patrol: event %d has an invalid package name", i)
			}
			if e.Version != "" && !versionPattern.MatchString(e.Version) {
				return fmt.Errorf("patrol: event %d has an invalid version", i)
			}
		}
	}
	if p.Repositories != nil {
		if len(*p.Repositories) > MaxPatrolRepos {
			return fmt.Errorf("patrol: %d repositories, limit %d", len(*p.Repositories), MaxPatrolRepos)
		}
		seen := make(map[string]bool, len(*p.Repositories))
		for i := range *p.Repositories {
			r := &(*p.Repositories)[i]
			if !repoPattern.MatchString(r.Name) {
				return fmt.Errorf("patrol: repository %d has an invalid alias", i)
			}
			if !oneOf(r.State, "ok", "stale", "unknown") {
				return fmt.Errorf("patrol: repository %d has unsupported state %q", i, r.State)
			}
			if err := boundedNumber(r.AgeHours, 0, 1e6); err != nil {
				return fmt.Errorf("patrol: repository %d age_hours: %w", i, err)
			}
			if seen[r.Name] {
				return fmt.Errorf("patrol: duplicate repository %q", r.Name)
			}
			seen[r.Name] = true
		}
	}
	return nil
}

// Validate checks whichever sections are present.
func (p *Patrol) Validate() error {
	if p.Fast != nil {
		if err := p.Fast.Validate(); err != nil {
			return err
		}
	}
	if p.Daily != nil {
		if err := p.Daily.Validate(); err != nil {
			return err
		}
	}
	if p.Security != nil {
		if err := p.Security.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func boundedNumber(value *float64, min, max float64) error {
	if value == nil {
		return nil
	}
	if math.IsNaN(*value) || math.IsInf(*value, 0) {
		return errors.New("must be finite")
	}
	if *value < min || *value > max {
		return fmt.Errorf("out of range: %v", *value)
	}
	return nil
}
