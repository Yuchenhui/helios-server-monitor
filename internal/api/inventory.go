package api

import (
	"bytes"
	"errors"
	"image/png"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
)

// Asset is private operator data. It is never part of a telemetry report.
type Asset struct {
	Name     string   `json:"name,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Logo     string   `json:"logo,omitempty"`
	Region   string   `json:"region,omitempty"`
	CPU      string   `json:"cpu,omitempty"`
	VCPUs    int      `json:"vcpus,omitempty"`
	RAMMiB   int      `json:"ram_mib,omitempty"`
	DiskGiB  float64  `json:"disk_gib,omitempty"`
	IPs      []string `json:"ips,omitempty"`
}

var inventoryID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)
var logoSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)

func (s *Server) loadInventory() error {
	s.logos = make(map[string][]byte)
	for id, asset := range s.cfg.Inventory {
		if !inventoryID.MatchString(id) || asset.VCPUs < 0 || asset.RAMMiB < 0 || asset.DiskGiB < 0 {
			return errors.New("invalid inventory node ID or capacity")
		}
		for _, ip := range asset.IPs {
			if addr, err := netip.ParseAddr(ip); err != nil || addr.Zone() != "" {
				return errors.New("invalid inventory IP address")
			}
		}
		slug := asset.Logo
		if slug == "" || s.logos[slug] != nil {
			continue
		}
		if !logoSlug.MatchString(slug) || s.cfg.LogoDir == "" {
			return errors.New("invalid inventory logo slug or directory")
		}
		f, err := os.Open(filepath.Join(s.cfg.LogoDir, slug+".png"))
		if errors.Is(err, os.ErrNotExist) {
			continue // The console falls back to initials.
		}
		if err != nil {
			return err
		}
		const maxSize = 256 << 10
		data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
		f.Close()
		cfg, decodeErr := png.DecodeConfig(bytes.NewReader(data))
		if err != nil || len(data) > maxSize || decodeErr != nil || cfg.Width > 512 || cfg.Height > 512 {
			return errors.New("inventory logo must be a PNG up to 512x512 and 256 KiB")
		}
		s.logos[slug] = data
	}
	return nil
}

func (s *Server) handleProviderLogo(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	data, ok := s.logos[r.PathValue("slug")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(data)
}
