package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/client"
	"github.com/jyotirmoyb/kavach/agent/internal/collectors"
	"github.com/jyotirmoyb/kavach/agent/internal/config"
	"github.com/jyotirmoyb/kavach/agent/internal/daemon"
	"github.com/jyotirmoyb/kavach/agent/internal/logging"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
	"github.com/jyotirmoyb/kavach/agent/internal/spool"
)

var (
	buildCommit = "dev"
	buildDate   = "unknown"
)

func main() {
	var (
		configPath      string
		enrollTokenFile string
		showVersion     bool
		dryRun          bool
		runOnce         bool
		selfCheck       bool
	)

	flag.StringVar(&configPath, "config", config.DefaultConfigPath, "Path to 0600 JSON agent config file")
	flag.StringVar(&enrollTokenFile, "enroll-token-file", "", "Optional path to 0600 bootstrap enrollment token file")
	flag.BoolVar(&showVersion, "version", false, "Print agent version and protocol schema version")
	flag.BoolVar(&dryRun, "dry-run", false, "Run all collectors locally and print exact JSON payload to stdout without network or disk mutation")
	flag.BoolVar(&runOnce, "once", false, "Enroll (if needed), send one heartbeat + inventory cycle, and exit")
	flag.BoolVar(&selfCheck, "self-check", false, "Verify config permissions and local collector readiness")
	flag.Parse()

	if showVersion {
		fmt.Printf("kavach-agent %s (schema %s, commit %s, built %s)\n", protocol.AgentVersion, protocol.SchemaVersion, buildCommit, buildDate)
		return
	}

	explicitCfg := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicitCfg = true
		}
	})

	cfg, err := config.Load(configPath, explicitCfg)
	if err != nil {
		if !dryRun {
			fmt.Fprintf(os.Stderr, "kavach-agent config error: %v\n", err)
			os.Exit(1)
		}
		// Allow customer --dry-run inspection even before /etc/kavach-agent/agent.conf exists,
		// while still rejecting insecure permissions if an explicit --config was passed.
		if explicitCfg {
			fmt.Fprintf(os.Stderr, "kavach-agent config error: %v\n", err)
			os.Exit(1)
		}
		cfg = config.DefaultConfig()
	}

	log := logging.NewJournalLogger(logging.ParseLevel(cfg.LogLevel), os.Stderr)
	daemon.ApplyResourceLimits(cfg.MaxMemoryMB, cfg.MaxCPUPercent)

	env := collectors.DefaultEnv()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if dryRun {
		if err := daemon.DryRun(ctx, cfg, env, os.Stdout); err != nil {
			log.Error("dry-run collection failed", "err", err.Error())
			os.Exit(1)
		}
		return
	}

	if selfCheck {
		opts := collectors.DefaultOptions(cfg.EnableSnap, cfg.EnableFlatpak)
		if _, err := collectors.CollectAll(ctx, env, opts, 1); err != nil {
			log.Error("self-check failed", "err", err.Error())
			os.Exit(1)
		}
		log.Info("self-check passed", "version", protocol.AgentVersion)
		return
	}

	if err := cfg.NormalizeAndValidate(false); err != nil {
		log.Error("invalid agent configuration", "err", err.Error())
		os.Exit(1)
	}

	cl, err := client.NewClient(cfg.ServerURL, cfg.ProxyURL, cfg.CABundlePath, cfg.ServerSPKIPins)
	if err != nil {
		log.Error("failed to initialize outbound TLS client", "err", err.Error())
		os.Exit(1)
	}

	sp, err := spool.Open(cfg.SpoolDir, int64(cfg.MaxSpoolMB)*1024*1024, 7*24*time.Hour)
	if err != nil {
		log.Error("failed to open offline disk spool", "err", err.Error())
		os.Exit(1)
	}

	ag := daemon.New(cfg, env, cl, sp, log, enrollTokenFile)
	if runOnce {
		if err := ag.LoadOrEnroll(ctx); err != nil {
			log.Error("enrollment failed", "err", err.Error())
			os.Exit(1)
		}
		if err := ag.SendHeartbeat(ctx); err != nil {
			log.Error("heartbeat failed", "err", err.Error())
			os.Exit(1)
		}
		if err := ag.CollectAndUpload(ctx); err != nil {
			log.Error("inventory upload failed", "err", err.Error())
			os.Exit(1)
		}
		return
	}

	log.Info("starting kavach-agent daemon", "version", protocol.AgentVersion, "server_url", cfg.ServerURL, "max_memory_mb", cfg.MaxMemoryMB, "max_cpu_percent", cfg.MaxCPUPercent)
	if err := ag.Run(ctx); err != nil {
		log.Error("kavach-agent stopped with error", "err", err.Error())
		os.Exit(1)
	}
}
