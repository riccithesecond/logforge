// Command logforge serves the logforge UI and API on a loopback address.
//
//	logforge            # reads .env, listens on LOGFORGE_ADDR (127.0.0.1:8787)
//	logforge -env path  # alternate env file
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/riccithesecond/logforge/internal/agent"
	"github.com/riccithesecond/logforge/internal/cmdb"
	"github.com/riccithesecond/logforge/internal/config"
	"github.com/riccithesecond/logforge/internal/detection"
	"github.com/riccithesecond/logforge/internal/fpclient"
	"github.com/riccithesecond/logforge/internal/scenario"
	"github.com/riccithesecond/logforge/internal/schema"
	"github.com/riccithesecond/logforge/internal/server"
	"github.com/riccithesecond/logforge/internal/session"
	"github.com/riccithesecond/logforge/web"
)

func main() {
	envFile := flag.String("env", ".env", "path to the .env file (missing is fine)")
	debug := flag.Bool("debug", false, "verbose logging (never logs secrets)")
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	lg := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(lg)

	if err := run(*envFile, lg); err != nil {
		lg.Error("logforge stopped", "err", err)
		os.Exit(1)
	}
}

func run(envFile string, lg *slog.Logger) error {
	cfg, err := config.Load(envFile)
	if err != nil {
		return err
	}
	for _, w := range cfg.Warnings {
		lg.Warn(w)
	}

	schemas := schema.NewStore(filepath.Join(cfg.DataDir, "schema-cache.json"))
	if c := schemas.Current(); c != nil {
		lg.Info("schema cache loaded", "tables", len(c.Tables), "fetched_at", c.FetchedAt)
	}
	rules := detection.NewStore(filepath.Join(cfg.DataDir, "detections-cache.json"))
	store, err := session.OpenStore(filepath.Join(cfg.DataDir, "sessions"), lg)
	if err != nil {
		return fmt.Errorf("opening session store: %w", err)
	}

	cm := loadCMDB(cfg.CMDBPath, lg)
	cmdbState := func() server.CMDBState { return cm }

	fp := fpclient.New(cfg.FPBaseURL, cfg.FPUsername, cfg.FPPassword, fpclient.Options{UploadSpacing: cfg.FPUploadSpacing, Logger: lg})

	// Zero-argument client: the SDK resolves ANTHROPIC_API_KEY (exported from
	// .env by config) or an `ant auth login` profile. logforge never reads or
	// logs the key itself.
	client := anthropic.NewClient()
	if cfg.Provider == config.ProviderDeepSeek {
		client = agent.NewDeepSeekClient(agent.DeepSeekBaseURL, cfg.DeepSeekAPIKey)
	}
	runner := agent.NewRunner(agent.Config{
		Provider: cfg.Provider,
		Model:    cfg.Model, Effort: cfg.Effort, MaxContextTokens: cfg.MaxContextTokens, OutputDir: cfg.OutputDir,
	}, agent.Deps{
		Client:  client,
		Catalog: schemas.Current,
		Rules:   rules.Current,
		CMDB:    func() (*cmdb.Resolver, *cmdb.Summary) { return cm.Resolver, cm.Summary },
		Save:    store.SaveLocked,
		Log:     lg,
	})

	var ui fs.FS = web.FS()
	if ui == nil {
		ui = server.DiskFS(cfg.WebDir)
	}
	if ui == nil {
		lg.Warn("no built UI found; API only (run the Vite dev server or build the UI)")
	}

	srv := server.New(server.Options{
		Config: cfg, Logger: lg, Store: store, Schemas: schemas, Rules: rules, FP: fp, Runner: runner,
		Scenarios: scenario.Library{Dir: cfg.ScenarioDir}, CMDB: cmdbState, Web: ui,
	})

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: SSE streams are long-lived by design.
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Refresh the schema in the background; offline use falls back to cache.
	if fp.Configured() {
		go func() {
			rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			body, err := fp.FetchSchema(rctx)
			if err != nil {
				lg.Warn("initial schema refresh failed; using cache if present", "err", err)
				return
			}
			tables, err := schema.ParseTables(body)
			if err != nil {
				lg.Warn("schema response rejected", "err", err)
				return
			}
			if err := schemas.Replace(tables, time.Now()); err != nil {
				lg.Warn("schema cache write failed", "err", err)
			}
			lg.Info("schema loaded from fried-plantains", "tables", len(tables))
		}()
	}

	if fp.Configured() {
		go func() {
			rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			list, err := fp.FetchDetections(rctx)
			if err != nil {
				lg.Warn("initial detection rule refresh failed; using cache if present", "err", err)
				return
			}
			idx, err := detection.Index(list)
			if err != nil {
				lg.Warn("detection rule list rejected", "err", err)
				return
			}
			if err := rules.Replace(idx, time.Now()); err != nil {
				lg.Warn("detection rule cache write failed", "err", err)
			}
			lg.Info("detection rules loaded from fried-plantains", "rules", len(idx))
		}()
	}

	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	lg.Info("logforge listening", "url", "http://"+cfg.Addr, "model", cfg.Model, "effort", cfg.Effort)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	lg.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	return hs.Shutdown(sctx)
}

// loadCMDB prefers cmdb/environment.json and falls back to the committed
// example so a fresh clone works out of the box (flagged in the UI).
func loadCMDB(path string, lg *slog.Logger) server.CMDBState {
	try := func(p string) (server.CMDBState, error) {
		c, err := cmdb.Load(p)
		if err != nil {
			return server.CMDBState{}, err
		}
		sum := c.Summary()
		// Counts only: the CMDB may hold real names, emails and IPs.
		lg.Info("CMDB loaded", "users", sum.Users, "workstations", sum.Workstations, "servers", sum.Servers)
		return server.CMDBState{Resolver: cmdb.NewResolver(c), Summary: &sum, Source: p}, nil
	}
	st, err := try(path)
	if err == nil {
		return st
	}
	if !errors.Is(err, os.ErrNotExist) {
		lg.Error("CMDB invalid", "path", path, "err", err)
		return server.CMDBState{Error: "CMDB file is invalid: " + err.Error()}
	}
	example := filepath.Join(filepath.Dir(path), "environment.example.json")
	st, err = try(example)
	if err != nil {
		return server.CMDBState{Error: "no CMDB found; copy cmdb/environment.example.json to cmdb/environment.json"}
	}
	st.Example = true
	lg.Warn("using the example CMDB; copy it to cmdb/environment.json and customise it")
	return st
}
