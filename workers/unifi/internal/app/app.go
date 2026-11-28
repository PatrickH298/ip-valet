// Package app wires the UniFi worker together and runs its commands.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/PatrickH298/ip-valet/workers/unifi/internal/config"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/healthcheck"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/ipvalet"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/tlsclient"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/unifi"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/worker"
)

// Build information, set with -ldflags -X.
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// Env is what Main needs from the process.
type Env struct {
	Stdout, Stderr io.Writer
	Getenv         config.Getenv
	Config         func() (config.Config, error)
}

// OS returns the real process environment.
func OS() Env {
	return Env{Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.LookupEnv, Config: config.FromEnvironment}
}

const usage = `usage: ipvalet-unifi [command]

commands:
  run          keep the UniFi lists in line with ip-valet (default)
  check        show what a run would change, changing nothing
  healthcheck  exit 0 if the worker running here is healthy (for the
               container's HEALTHCHECK)
  version      print the version
`

// Main runs a command and returns the exit code.
func Main(ctx context.Context, args []string, env Env) int {
	cmd := "run"
	if len(args) > 0 {
		cmd = args[0]
	}
	if len(args) > 1 {
		fmt.Fprint(env.Stderr, usage)
		return 2
	}
	switch cmd {
	case "version":
		fmt.Fprintf(env.Stdout, "ipvalet-unifi %s (commit %s, built %s)\n", Version, Commit, Date)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(env.Stdout, usage)
		return 0
	case "healthcheck":
		return healthCheck(env)
	case "run", "check":
	default:
		fmt.Fprint(env.Stderr, usage)
		return 2
	}
	cfg, err := env.Config()
	if err != nil {
		fmt.Fprintln(env.Stderr, "configuration:", err)
		return 1
	}
	logOut := env.Stdout
	if cmd == "check" {
		logOut = env.Stderr
	}
	log := slog.New(slog.NewJSONHandler(logOut, &slog.HandlerOptions{Level: cfg.LogLevel}))
	w, err := New(cfg, log)
	if err != nil {
		log.Error("starting", "error", err.Error())
		return 1
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cmd == "check" {
		if err := w.Check(ctx, env.Stdout); err != nil {
			fmt.Fprintln(env.Stderr, "check:", err)
			return 1
		}
		return 0
	}
	if cfg.DataDir != "" {
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			log.Warn("cannot use IPVALET_UNIFI_DATA_DIR; desired state is kept in memory only", "error", err.Error(),
				"uid", os.Getuid(), "gid", os.Getgid())
			cfg.DataDir = ""
		}
	}
	log.Info("starting", "version", Version, "instance", cfg.Instance, "rules", len(cfg.Rules), "rules_file", cfg.RulesFile,
		"api", cfg.APIURL.Redacted(), "controller", cfg.ControllerURL.Redacted(), "site", cfg.Site)
	if cfg.HealthAddr != "" {
		stopHealth, err := serveHealth(ctx, cfg.HealthAddr, w, log)
		if err != nil {
			log.Error("health endpoint", "addr", cfg.HealthAddr, "error", err.Error(),
				"hint", "set IPVALET_UNIFI_HEALTH_ADDR to a free address, or empty for no health endpoint")
			return 1
		}
		defer stopHealth()
	}
	if err := w.Run(ctx); err != nil {
		log.Error("stopped", "error", err.Error())
		return 1
	}
	log.Info("stopped")
	return 0
}

// serveHealth serves the worker's /healthz on addr until the returned
// function is called.
func serveHealth(ctx context.Context, addr string, w *worker.Worker, log *slog.Logger) (func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: w.HealthHandler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	log.Info("health endpoint", "addr", ln.Addr().String(), "path", "/healthz", "window", w.HealthWindow().String())
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			log.Error("health endpoint stopped", "error", err.Error())
		}
	}()
	return func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}, nil
}

// healthCheck asks the health endpoint of the worker running here. It reads
// only IPVALET_UNIFI_HEALTH_ADDR, so other settings never fail it.
func healthCheck(env Env) int {
	addr := config.DefaultHealthAddr
	if env.Getenv != nil {
		if v, ok := env.Getenv("IPVALET_UNIFI_HEALTH_ADDR"); ok {
			addr = strings.TrimSpace(v)
		}
	}
	if addr == "" {
		fmt.Fprintln(env.Stdout, "IPVALET_UNIFI_HEALTH_ADDR is empty: there is no health endpoint to ask")
		return 0
	}
	if err := healthcheck.Check(addr, "/healthz"); err != nil {
		fmt.Fprintln(env.Stderr, "unhealthy:", err)
		return 1
	}
	return 0
}

// New builds a worker from configuration.
func New(cfg config.Config, log *slog.Logger) (*worker.Worker, error) {
	tlsConf, err := tlsclient.Build(cfg.APITLS, log)
	if err != nil {
		return nil, fmt.Errorf("TLS for the API: %w", err)
	}
	return worker.New(worker.Options{
		Config:  cfg,
		API:     ipvalet.New(cfg.APIURL, cfg.APIKey, cfg.Timeout, tlsConf),
		UniFi:   unifi.New(cfg.ControllerURL, cfg.ControllerKey, cfg.VerifyTLS, cfg.Timeout, log),
		Log:     log,
		Version: Version,
	})
}
