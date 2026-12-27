package main

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/collector"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

var nodeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)

// Config is the complete local configuration. Nothing here can be changed by
// the server: there is no remote configuration channel.
type Config struct {
	NodeID     string              `json:"node_id"`
	Endpoint   string              `json:"endpoint"`
	KeyFile    string              `json:"key_file"`
	Interval   int                 `json:"interval_seconds"`
	ProcRoot   string              `json:"proc_root"`
	SysRoot    string              `json:"sys_root"`
	Mounts     []string            `json:"mounts"`
	Interfaces []string            `json:"interfaces"`
	Devices    []string            `json:"devices"`
	Services   []collector.Service `json:"services"`
	// PatrolDir points at the fixed two-file directory written by a local
	// root timer. Empty disables patrol; no other path is ever read.
	PatrolDir   string `json:"patrol_dir"`
	QueueBytes  int    `json:"queue_max_bytes"`
	QueueAge    int    `json:"queue_max_age_seconds"`
	TLSCAFile   string `json:"tls_ca_file"`
	reportURL   string
	intervalDur time.Duration
	queueAgeDur time.Duration
}

// Load reads and validates the config, then reads the node key. The key is
// returned separately so it is never part of a printable struct.
func Load(path string) (*Config, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, nil, err
	}
	key, err := readKey(cfg.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	return &cfg, key, nil
}

func (c *Config) validate() error {
	if !nodeIDPattern.MatchString(c.NodeID) {
		return fmt.Errorf("node_id %q must match %s", c.NodeID, nodeIDPattern)
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return fmt.Errorf("endpoint: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("endpoint must use https")
	}
	if u.Host == "" || u.User != nil {
		return errors.New("endpoint must be a plain https host without credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("endpoint must not carry a query or fragment")
	}
	if strings.HasSuffix(u.Path, protocol.Path) {
		return errors.New("endpoint is a base URL; the report path is added automatically")
	}
	c.reportURL = strings.TrimSuffix(c.Endpoint, "/") + protocol.Path
	if _, err := url.Parse(c.reportURL); err != nil {
		return fmt.Errorf("endpoint: %w", err)
	}

	c.intervalDur = 15 * time.Second
	if c.Interval != 0 {
		if c.Interval < 5 || c.Interval > 300 {
			return errors.New("interval_seconds must be between 5 and 300")
		}
		c.intervalDur = time.Duration(c.Interval) * time.Second
	}
	if c.ProcRoot == "" {
		c.ProcRoot = "/proc"
	}
	if c.SysRoot == "" {
		c.SysRoot = "/sys"
	}
	if len(c.Mounts) == 0 {
		c.Mounts = []string{"/"}
	}
	c.queueAgeDur = 30 * time.Minute
	if c.QueueAge != 0 {
		if c.QueueAge < 60 || c.QueueAge > 48*3600 {
			return errors.New("queue_max_age_seconds must be between 60 and 172800")
		}
		c.queueAgeDur = time.Duration(c.QueueAge) * time.Second
	}
	if c.QueueBytes == 0 {
		c.QueueBytes = 1 << 20
	}
	if c.QueueBytes < protocol.MaxBodyBytes || c.QueueBytes > 64<<20 {
		return fmt.Errorf("queue_max_bytes must be between %d and %d", protocol.MaxBodyBytes, 64<<20)
	}
	if c.PatrolDir != "" {
		cleaned := filepath.Clean(c.PatrolDir)
		if !filepath.IsAbs(cleaned) || cleaned != c.PatrolDir {
			return fmt.Errorf("patrol_dir %q must be an absolute, clean path", c.PatrolDir)
		}
	}
	for _, svc := range c.Services {
		if err := svc.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func readKey(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("key_file is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat key file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %s must not be readable by group or others", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	text := strings.TrimSpace(string(raw))
	key, err := hex.DecodeString(text)
	if err != nil {
		return nil, errors.New("key file must contain lowercase hex")
	}
	if len(key) != auth.KeySize {
		return nil, fmt.Errorf("key file must hold %d bytes, got %d", auth.KeySize, len(key))
	}
	return key, nil
}

// NewSampleID returns 32 lowercase hex characters from crypto/rand.
func NewSampleID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// NewNonce returns a 32-character lowercase hex nonce.
func NewNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func caPool(path string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if path == "" {
		return pool, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tls_ca_file: %w", err)
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("tls_ca_file contains no PEM certificate")
	}
	return pool, nil
}
