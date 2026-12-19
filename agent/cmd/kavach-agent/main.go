package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/client"
	"github.com/jyotirmoyb/kavach/agent/internal/collectors"
	"github.com/jyotirmoyb/kavach/agent/internal/config"
	agentcrypto "github.com/jyotirmoyb/kavach/agent/internal/crypto"
	"github.com/jyotirmoyb/kavach/agent/internal/daemon"
	"github.com/jyotirmoyb/kavach/agent/internal/logging"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
	"github.com/jyotirmoyb/kavach/agent/internal/spool"
	"github.com/jyotirmoyb/kavach/agent/internal/winsvc"
)

var (
	buildCommit = "dev"
	buildDate   = "unknown"
)

func main() {
	var (
		configPath       string
		enrollTokenFile  string
		showVersion      bool
		dryRun           bool
		runOnce          bool
		selfCheck        bool
		provisionMode    bool
		uninstallCleanup bool
		purgeState       bool
		serverURL        string
		enrollTokenValue string
		proxyURL         string
		caBundlePath     string
		enableWUA        bool
	)

	flag.StringVar(&configPath, "config", config.DefaultConfigPath, "Path to restricted JSON agent config file")
	flag.StringVar(&enrollTokenFile, "enroll-token-file", "", "Optional path to restricted bootstrap enrollment token file")
	flag.BoolVar(&showVersion, "version", false, "Print agent version and protocol schema version")
	flag.BoolVar(&dryRun, "dry-run", false, "Run all collectors locally and print exact JSON payload to stdout without network or disk mutation")
	flag.BoolVar(&runOnce, "once", false, "Enroll (if needed), send one heartbeat + inventory cycle, and exit")
	flag.BoolVar(&selfCheck, "self-check", false, "Verify config permissions and local collector readiness")
	flag.BoolVar(&provisionMode, "provision", false, "Write installer configuration and enrollment token with restricted ACLs (used by MSI silent deploy)")
	flag.BoolVar(&uninstallCleanup, "uninstall-cleanup", false, "Shred enrollment token and remove installed configuration during uninstall")
	flag.BoolVar(&purgeState, "purge-state", false, "Also shred enrolled keys and offline spool during --uninstall-cleanup")
	flag.StringVar(&serverURL, "server-url", "", "Kavach API base URL for --provision")
	flag.StringVar(&enrollTokenValue, "enrollment-token", "", "One-time enrollment token for --provision")
	flag.StringVar(&proxyURL, "proxy-url", "", "Optional outbound HTTP/HTTPS proxy URL for --provision")
	flag.StringVar(&caBundlePath, "ca-bundle", "", "Optional custom CA bundle path for --provision")
	flag.BoolVar(&enableWUA, "enable-wua", false, "Enable optional read-only Windows Update Agent missing-update search during --provision or --dry-run")
	flag.Parse()

	if showVersion {
		fmt.Printf("kavach-agent %s (schema %s, os %s/%s, commit %s, built %s)\n",
			protocol.AgentVersion, protocol.SchemaVersion, runtime.GOOS, runtime.GOARCH, buildCommit, buildDate)
		return
	}

	if provisionMode {
		if err := runProvision(configPath, serverURL, enrollTokenValue, proxyURL, caBundlePath, enableWUA); err != nil {
			fmt.Fprintf(os.Stderr, "kavach-agent provision error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if uninstallCleanup {
		runUninstallCleanup(configPath, purgeState)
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
		if explicitCfg {
			fmt.Fprintf(os.Stderr, "kavach-agent config error: %v\n", err)
			os.Exit(1)
		}
		cfg = config.DefaultConfig()
	}
	if enableWUA {
		cfg.EnableWUA = true
	}

	daemon.ApplyResourceLimits(cfg.MaxMemoryMB, cfg.MaxCPUPercent)
	env := collectors.DefaultEnv()

	if dryRun {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		log := logging.NewJournalLogger(logging.ParseLevel(cfg.LogLevel), os.Stderr)
		if err := daemon.DryRun(ctx, cfg, env, os.Stdout); err != nil {
			log.Error("dry-run collection failed", "err", err.Error())
			os.Exit(1)
		}
		return
	}

	if selfCheck {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		log := logging.NewJournalLogger(logging.ParseLevel(cfg.LogLevel), os.Stderr)
		opts := collectors.DefaultOptions(cfg.EnableSnap, cfg.EnableFlatpak)
		opts.IncludeWUA = cfg.EnableWUA
		if _, err := collectors.CollectAll(ctx, env, opts, 1); err != nil {
			log.Error("self-check failed", "err", err.Error())
			os.Exit(1)
		}
		log.Info("self-check passed", "version", protocol.AgentVersion, "os", runtime.GOOS)
		return
	}

	if err := cfg.NormalizeAndValidate(false); err != nil {
		fmt.Fprintf(os.Stderr, "kavach-agent invalid configuration: %v\n", err)
		os.Exit(1)
	}

	cl, err := client.NewClient(cfg.ServerURL, cfg.ProxyURL, cfg.CABundlePath, cfg.ServerSPKIPins)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kavach-agent failed to initialize outbound TLS client: %v\n", err)
		os.Exit(1)
	}

	sp, err := spool.Open(cfg.SpoolDir, int64(cfg.MaxSpoolMB)*1024*1024, 7*24*time.Hour)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kavach-agent failed to open offline disk spool: %v\n", err)
		os.Exit(1)
	}

	if runOnce {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		log := logging.NewJournalLogger(logging.ParseLevel(cfg.LogLevel), os.Stderr)
		ag := daemon.New(cfg, env, cl, sp, log, enrollTokenFile)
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

	// Attempt Windows Service Control Manager dispatch first; falls back immediately on Linux or interactive CLI.
	handled, svcErr := winsvc.RunIfService("KavachAgent", func(svcCtx context.Context) error {
		logOut, closeLog := openServiceLogWriter(cfg.StateDir)
		defer closeLog()
		log := logging.NewJournalLogger(logging.ParseLevel(cfg.LogLevel), logOut)
		ag := daemon.New(cfg, env, cl, sp, log, enrollTokenFile)
		log.Info("starting kavach-agent windows service", "version", protocol.AgentVersion, "server_url", cfg.ServerURL)
		return ag.Run(svcCtx)
	})
	if handled {
		if svcErr != nil {
			if errors.Is(svcErr, daemon.ErrUpdateRestart) {
				os.Exit(42)
			}
			os.Exit(1)
		}
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	log := logging.NewJournalLogger(logging.ParseLevel(cfg.LogLevel), os.Stderr)
	ag := daemon.New(cfg, env, cl, sp, log, enrollTokenFile)
	log.Info("starting kavach-agent daemon", "version", protocol.AgentVersion, "os", runtime.GOOS, "server_url", cfg.ServerURL, "max_memory_mb", cfg.MaxMemoryMB, "max_cpu_percent", cfg.MaxCPUPercent)
	if err := ag.Run(ctx); err != nil {
		if errors.Is(err, daemon.ErrUpdateRestart) {
			log.Info("exiting with code 42 for service restart into updated binary")
			os.Exit(42)
		}
		log.Error("kavach-agent stopped with error", "err", err.Error())
		os.Exit(1)
	}
}

func runProvision(configPath, serverURL, enrollToken, proxyURL, caBundle string, enableWUA bool) error {
	cfg := config.DefaultConfig()
	if strings.TrimSpace(configPath) == "" {
		configPath = config.DefaultConfigPath
	}
	if loaded, err := config.Load(configPath, true); err == nil {
		cfg = loaded
	}
	if strings.TrimSpace(serverURL) != "" {
		cfg.ServerURL = strings.TrimSpace(serverURL)
	}
	if strings.TrimSpace(proxyURL) != "" {
		cfg.ProxyURL = strings.TrimSpace(proxyURL)
	}
	if strings.TrimSpace(caBundle) != "" {
		cfg.CABundlePath = strings.TrimSpace(caBundle)
	}
	cfg.EnableWUA = enableWUA
	if strings.TrimSpace(cfg.EnrollmentTokenFile) == "" {
		cfg.EnrollmentTokenFile = filepath.Join(filepath.Dir(configPath), "enrollment.token")
	}
	return config.ProvisionConfig(configPath, cfg, enrollToken)
}

func runUninstallCleanup(configPath string, purgeState bool) {
	if strings.TrimSpace(configPath) == "" {
		configPath = config.DefaultConfigPath
	}
	cfgDir := filepath.Dir(configPath)
	_ = agentcrypto.ShredFile(filepath.Join(cfgDir, "enrollment.token"))
	if purgeState {
		stateDir := config.DefaultStateDir
		spoolDir := config.DefaultSpoolDir
		if cfg, err := config.Load(configPath, true); err == nil {
			stateDir = cfg.StateDir
			spoolDir = cfg.SpoolDir
		}
		_ = os.Remove(configPath)
		for _, f := range []string{"agent.key", "agent.crt", "ca.crt", "pop.key", "state.json"} {
			_ = agentcrypto.ShredFile(filepath.Join(stateDir, f))
		}
		_ = os.RemoveAll(spoolDir)
	}
}

func openServiceLogWriter(stateDir string) (io.Writer, func()) {
	logPath := filepath.Join(stateDir, "kavach-agent.log")
	_ = os.MkdirAll(stateDir, 0o700)
	_ = config.EnsureRestrictedACL(stateDir, true)
	if info, err := os.Stat(logPath); err == nil && info.Size() > 10*1024*1024 {
		_ = os.Rename(logPath, logPath+".1")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return os.Stderr, func() {}
	}
	_ = config.EnsureRestrictedACL(logPath, false)
	return f, func() { _ = f.Close() }
}
