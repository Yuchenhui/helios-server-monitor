package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/api"
	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
)

// Config is the server's local configuration. There is no remote administration
// surface: every field is read from this file at startup.
type Config struct {
	Listen             string               `json:"listen"`
	DBPath             string               `json:"db_path"`
	AdminHashFile      string               `json:"admin_hash_file"`
	EdgeTokenSHA256    string               `json:"edge_token_sha256,omitempty"`
	MaintenanceSeconds int                  `json:"maintenance_seconds"`
	Inventory          map[string]api.Asset `json:"inventory,omitempty"`
	// SecurityNodes names the nodes whose ban lists may be exported. An empty
	// list disables the export: an unconfigured server answers 409 rather than
	// serving an empty file that would read as "nothing banned anywhere".
	SecurityNodes []string `json:"security_nodes,omitempty"`
}

var nodeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8080"
	}
	if err := api.ValidateListen(cfg.Listen); err != nil {
		return nil, err
	}
	if cfg.DBPath == "" {
		return nil, errors.New("db_path is required")
	}
	if cfg.AdminHashFile == "" {
		return nil, errors.New("admin_hash_file is required")
	}
	if cfg.MaintenanceSeconds == 0 {
		cfg.MaintenanceSeconds = 60
	}
	if cfg.MaintenanceSeconds < 10 || cfg.MaintenanceSeconds > 3600 {
		return nil, errors.New("maintenance_seconds must be between 10 and 3600")
	}
	seen := make(map[string]bool, len(cfg.SecurityNodes))
	nodes := make([]string, 0, len(cfg.SecurityNodes))
	for _, nodeID := range cfg.SecurityNodes {
		if !nodeIDPattern.MatchString(nodeID) {
			return nil, fmt.Errorf("security_nodes: invalid node id %q", nodeID)
		}
		if seen[nodeID] {
			continue
		}
		seen[nodeID] = true
		nodes = append(nodes, nodeID)
	}
	sort.Strings(nodes)
	cfg.SecurityNodes = nodes
	return &cfg, nil
}

func readAdminHash(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read admin hash: %w", err)
	}
	hash := strings.TrimSpace(string(raw))
	if err := auth.ValidatePasswordHash(hash); err != nil {
		return "", fmt.Errorf("admin hash file: %w", err)
	}
	return hash, nil
}

func readNodeKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("key file must contain lowercase hex")
	}
	if len(key) != auth.KeySize {
		return nil, fmt.Errorf("key file must hold %d bytes", auth.KeySize)
	}
	return key, nil
}

func parseDurationSeconds(seconds int) time.Duration {
	return time.Duration(seconds) * time.Second
}
