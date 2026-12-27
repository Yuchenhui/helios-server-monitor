package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/collector"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

const collectorVersion = "0.3.0"

func main() {
	configPath := flag.String("config", "", "path to the local agent config file")
	checkOnly := flag.Bool("check-config", false, "validate the config and exit")
	flag.Parse()

	logger := log.New(os.Stderr, "helios-agent ", log.LstdFlags|log.LUTC)
	if runtime.GOOS != "linux" {
		logger.Fatalf("helios-agent targets Linux; host counters are unavailable on %s", runtime.GOOS)
	}
	if *configPath == "" {
		logger.Fatal("missing -config")
	}
	cfg, key, err := Load(*configPath)
	if err != nil {
		logger.Fatalf("config: %v", err)
	}
	if *checkOnly {
		fmt.Println("config ok")
		return
	}
	pool, err := caPool(cfg.TLSCAFile)
	if err != nil {
		logger.Fatalf("tls: %v", err)
	}
	sender := NewSender(cfg.reportURL, cfg.NodeID, key, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, sender, logger); err != nil && !errors.Is(err, context.Canceled) {
		logger.Fatalf("run: %v", err)
	}
}

// run samples on a fixed interval, queues reports in memory and drains the
// queue with jittered, capped exponential backoff. Sampling and delivery are
// decoupled so a slow receiver never delays host collection.
func run(ctx context.Context, cfg *Config, sender *Sender, logger *log.Logger) error {
	sampler := collector.New(cfg.ProcRoot)
	sampler.SysRoot = cfg.SysRoot
	sampler.Mounts = cfg.Mounts
	sampler.Interfaces = cfg.Interfaces
	sampler.Devices = cfg.Devices

	patrol := NewPatrolReader(cfg.PatrolDir, logger.Printf)
	if patrol.Enabled() {
		logger.Printf("patrol: reading %s/{fast,daily}.json", cfg.PatrolDir)
	}
	queue := NewQueue(cfg.QueueBytes, cfg.queueAgeDur)
	ticker := time.NewTicker(cfg.intervalDur)
	defer ticker.Stop()
	wake := make(chan struct{}, 1)
	var sampling atomic.Bool
	backoff := time.Second

	trigger := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if sampling.Swap(true) {
					continue // previous sample still running
				}
				go func() {
					defer sampling.Store(false)
					item, err := buildItem(cfg, sampler, patrol, logger.Printf)
					if err != nil {
						logger.Printf("sample: %v", err)
						return
					}
					if dropped := queue.Push(item); dropped > 0 {
						logger.Printf("queue: dropped %d oldest sample(s), %d evicted total", dropped, queue.Evicted())
					}
					trigger()
				}()
			}
		}
	}()

	retryTimer := time.NewTimer(time.Hour)
	if !retryTimer.Stop() {
		<-retryTimer.C
	}
	pending := false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
			pending = true
		case <-retryTimer.C:
			pending = true
		}
		if !pending {
			continue
		}
		if dropped := queue.Prune(time.Now()); dropped > 0 {
			logger.Printf("queue: expired %d sample(s)", dropped)
		}
		retrying := false
		for {
			item, ok := queue.Front()
			if !ok {
				pending = false
				backoff = time.Second
				break
			}
			outcome, status, err := sender.Send(ctx, item.Body)
			switch outcome {
			case OutcomeAccepted, OutcomeDuplicate:
				queue.DropFront()
				backoff = time.Second
			case OutcomeRejected:
				logger.Printf("delivery rejected status=%d sample=%s err=%v", status, item.SampleID, err)
				queue.DropFront()
			default:
				if err != nil {
					logger.Printf("delivery retry status=%d sample=%s err=%v", status, item.SampleID, err)
				} else {
					logger.Printf("delivery retry status=%d sample=%s", status, item.SampleID)
				}
				retrying = true
			}
			if retrying {
				break
			}
		}
		if retrying {
			wait := jitter(backoff)
			backoff *= 2
			if backoff > time.Minute {
				backoff = time.Minute
			}
			retryTimer.Reset(wait)
			continue
		}
		if queue.Len() > 0 {
			pending = true
		}
	}
}

// jitter spreads retries so a fleet does not reconnect in lockstep.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	half := int64(d / 2)
	return time.Duration(half + rand.Int64N(half+1))
}

// buildItem collects host counters, reads the optional patrol digest, probes
// configured services concurrently, and encodes one report body. Signing
// happens per delivery attempt.
func buildItem(cfg *Config, sampler *collector.Sampler, patrol *PatrolReader, logf func(string, ...any)) (Item, error) {
	observed, metrics := sampler.Sample()
	if len(cfg.Services) > 0 {
		probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		metrics = append(metrics, collector.ProbeServices(probeCtx, cfg.Services, 2*time.Second)...)
		cancel()
	}
	sampleID, err := NewSampleID()
	if err != nil {
		return Item{}, err
	}
	report := protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     cfg.NodeID,
		SampleID:   sampleID,
		ObservedAt: observed.UTC().Truncate(time.Second),
		Collector:  collectorVersion,
		Metrics:    metrics,
		Patrol:     patrol.Read(time.Now()),
	}
	body, err := encodeReport(&report, logf)
	if err != nil {
		return Item{}, err
	}
	return Item{SampleID: sampleID, ObservedAt: report.ObservedAt, Body: body, QueuedAt: time.Now()}, nil
}

// sanitizePatrol drops a section that no longer validates. A bad digest is
// never a reason to withhold the host counters: the sample is what the fleet
// page needs, the digest is a bonus.
func sanitizePatrol(patrol *protocol.Patrol, logf func(format string, args ...any)) *protocol.Patrol {
	if patrol == nil {
		return nil
	}
	if patrol.Fast != nil {
		if err := patrol.Fast.Validate(); err != nil {
			if logf != nil {
				logf("patrol: fast section dropped: %v", err)
			}
			patrol.Fast = nil
		}
	}
	if patrol.Daily != nil {
		if err := patrol.Daily.Validate(); err != nil {
			if logf != nil {
				logf("patrol: daily section dropped: %v", err)
			}
			patrol.Daily = nil
		}
	}
	if patrol.Security != nil {
		if err := patrol.Security.Validate(); err != nil {
			if logf != nil {
				logf("patrol: security section dropped: %v", err)
			}
			patrol.Security = nil
		}
	}
	if patrol.Fast == nil && patrol.Daily == nil && patrol.Security == nil {
		return nil
	}
	return patrol
}

// encodeReport serialises one report and guarantees the transport ceiling.
// A digest that would push the body over the limit is dropped, never the
// counters: losing a sample costs history, losing a snapshot costs one window.
func encodeReport(report *protocol.Report, logf func(format string, args ...any)) ([]byte, error) {
	report.Patrol = sanitizePatrol(report.Patrol, logf)
	body, err := json.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("encode report: %w", err)
	}
	if len(body) <= protocol.MaxBodyBytes {
		return body, nil
	}
	if report.Patrol == nil {
		return nil, fmt.Errorf("report is %d bytes, over the %d byte limit", len(body), protocol.MaxBodyBytes)
	}
	tooBig := len(body)
	report.Patrol = nil
	body, err = json.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("encode report: %w", err)
	}
	if len(body) > protocol.MaxBodyBytes {
		return nil, fmt.Errorf("report is %d bytes, over the %d byte limit", len(body), protocol.MaxBodyBytes)
	}
	if logf != nil {
		logf("patrol: dropped, report would have been %d bytes (limit %d)", tooBig, protocol.MaxBodyBytes)
	}
	return body, nil
}
