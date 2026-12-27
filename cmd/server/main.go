// Command server accepts signed node reports and serves the private console.
// It binds loopback only and has no command, restart or shell capability.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/api"
	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/inspection"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
	"github.com/Yuchenhui/helios-server-monitor/web"
)

// printPatrolSummary answers one authorised local question without touching
// the store: it opens the database read-only, never migrates it, and prints a
// JSON document that contains no addresses, no assets and no key material.
func printPatrolSummary(path string) error {
	return writePatrolSummary(os.Stdout, path)
}

func writePatrolSummary(out io.Writer, path string) error {
	store, err := storage.OpenReadOnly(path)
	if err != nil {
		return err
	}
	defer store.Close()
	summary, err := store.PatrolSummary(context.Background())
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(summary)
}

func main() {
	configPath := flag.String("config", "", "path to the server config file")
	hashPassword := flag.Bool("hash-password", false, "read a password from stdin and print its encoded hash")
	registerNode := flag.String("register-node", "", "node ID to register with a new key")
	revokeNode := flag.String("revoke-node", "", "node ID to revoke")
	keyFile := flag.String("key-file", "", "path to the hex key file used with -register-node")
	importPath := flag.String("import-inspection", "", "sanitized daily inspection summary (JSON) to import")
	dryRun := flag.Bool("dry-run", false, "with -import-inspection: validate and report without writing")
	patrolSummary := flag.Bool("patrol-summary", false, "print a read-only JSON summary (state, patrol, security) and exit")
	flag.Parse()

	logger := log.New(os.Stderr, "helios-server ", log.LstdFlags|log.LUTC)

	if *hashPassword {
		if err := printPasswordHash(); err != nil {
			logger.Fatalf("hash password: %v", err)
		}
		return
	}
	if *configPath == "" {
		logger.Fatal("missing -config")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		logger.Fatalf("config: %v", err)
	}
	if *patrolSummary {
		if err := printPatrolSummary(cfg.DBPath); err != nil {
			logger.Fatalf("patrol summary: %v", err)
		}
		return
	}
	store, err := storage.Open(cfg.DBPath)
	if err != nil {
		logger.Fatalf("storage: %v", err)
	}
	defer store.Close()

	if *registerNode != "" || *revokeNode != "" {
		if err := adminNodeChange(context.Background(), store, *registerNode, *revokeNode, *keyFile); err != nil {
			logger.Fatalf("node admin: %v", err)
		}
		return
	}
	if *importPath != "" {
		result, err := importInspections(context.Background(), store, *importPath, *dryRun)
		if err != nil {
			logger.Fatalf("import inspection: %v", err)
		}
		if *dryRun {
			logger.Printf("dry run: %d would be inserted, %d already present", result.Inserted, result.Skipped)
		} else {
			logger.Printf("imported: %d inserted, %d already present", result.Inserted, result.Skipped)
		}
		return
	}
	if *dryRun {
		logger.Fatal("-dry-run requires -import-inspection")
	}

	adminHash, err := readAdminHash(cfg.AdminHashFile)
	if err != nil {
		logger.Fatalf("admin: %v", err)
	}
	verifier := &auth.Verifier{Keys: store, Window: auth.ReplayWindow}
	srv, err := api.New(api.Config{
		Store:           store,
		Verifier:        verifier,
		Admin:           adminHash,
		EdgeTokenSHA256: cfg.EdgeTokenSHA256,
		Sessions:        auth.NewSessionManager(auth.SessionIdle, auth.SessionAbsolute),
		Inventory:       cfg.Inventory,
		SecurityNodes:   cfg.SecurityNodes,
		LogoDir:         filepath.Join(filepath.Dir(*configPath), "logos"),
		Assets:          web.Handler(),
	})
	if err != nil {
		logger.Fatalf("api: %v", err)
	}

	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		logger.Fatalf("listen: %v", err)
	}
	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      0, // SSE connections are long lived
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.RunMaintenance(ctx, parseDurationSeconds(cfg.MaintenanceSeconds), logger.Printf)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	logger.Printf("listening on %s (loopback only)", listener.Addr().String())
	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatalf("serve: %v", err)
	}
}

// importInspections is the only way an inspection enters the server: a local
// file read by the operator. There is no HTTP route for this data.
func importInspections(ctx context.Context, store *storage.Store, path string, dryRun bool) (storage.ImportResult, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return storage.ImportResult{}, fmt.Errorf("read summary: %w", err)
	}
	summaries, err := inspection.ParseFile(raw)
	if err != nil {
		return storage.ImportResult{}, err
	}
	return store.ImportInspections(ctx, summaries, inspectionSource, dryRun)
}

// inspectionSource labels imported records so the read API can state where a
// summary came from without storing anything else about the operator.
const inspectionSource = "daily-inspection-import"

func printPasswordHash() error {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 4096), 4096)
	if !scanner.Scan() {
		return errors.New("no password on stdin")
	}
	hash, err := auth.HashPassword(strings.TrimRight(scanner.Text(), "\r\n"))
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

func adminNodeChange(ctx context.Context, store *storage.Store, register, revoke, keyFile string) error {
	switch {
	case register != "":
		if keyFile == "" {
			return errors.New("-key-file is required with -register-node")
		}
		key, err := readNodeKey(keyFile)
		if err != nil {
			return err
		}
		if err := store.RegisterNode(ctx, register, key); err != nil {
			return err
		}
		fmt.Printf("registered %s\n", register)
		return nil
	case revoke != "":
		if err := store.RevokeNode(ctx, revoke); err != nil {
			return err
		}
		fmt.Printf("revoked %s\n", revoke)
		return nil
	default:
		return errors.New("nothing to do")
	}
}
