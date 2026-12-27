package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeServerConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// security_nodes is the allowlist that decides whether a ban list may be
// exported at all, so it is validated like any other credential-adjacent input.
func TestSecurityNodesConfig(t *testing.T) {
	path := writeServerConfig(t, `{
		"listen": "127.0.0.1:8080",
		"db_path": "helios.db",
		"admin_hash_file": "admin.hash",
		"security_nodes": ["node-bravo", "node-alpha", "node-bravo"]
	}`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if len(cfg.SecurityNodes) != 2 || cfg.SecurityNodes[0] != "node-alpha" || cfg.SecurityNodes[1] != "node-bravo" {
		t.Fatalf("security_nodes: %v", cfg.SecurityNodes)
	}

	bad := writeServerConfig(t, `{
		"listen": "127.0.0.1:8080",
		"db_path": "helios.db",
		"admin_hash_file": "admin.hash",
		"security_nodes": ["Node Alpha"]
	}`)
	if _, err := loadConfig(bad); err == nil {
		t.Fatal("invalid node id accepted")
	}

	empty := writeServerConfig(t, `{
		"listen": "127.0.0.1:8080",
		"db_path": "helios.db",
		"admin_hash_file": "admin.hash"
	}`)
	cfg, err = loadConfig(empty)
	if err != nil {
		t.Fatalf("config without security_nodes: %v", err)
	}
	if len(cfg.SecurityNodes) != 0 {
		t.Fatalf("unexpected allowlist: %v", cfg.SecurityNodes)
	}
}
