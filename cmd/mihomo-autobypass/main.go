package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/config"
	"github.com/vitunne/mihomo-autobypass/internal/detector"
	"github.com/vitunne/mihomo-autobypass/internal/mihomo"
	"github.com/vitunne/mihomo-autobypass/internal/store"
	"github.com/vitunne/mihomo-autobypass/internal/web"
)

var (
	version = "0.1.0"
	commit  = "dev"
)

func main() {
	configPath := flag.String("config", "", "Path to YAML/JSON configuration file")
	showVersion := flag.Bool("version", false, "Print version and exit")
	printDefaultCfg := flag.Bool("print-default-config", false, "Print default YAML config and exit")
	probeTarget := flag.String("probe", "", "Probe a single domain/URL via DIRECT vs PROXY and exit")
	probeAdd := flag.Bool("add", false, "With -probe, add the domain to bypass rules if proxy succeeds")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mihomo-autobypass %s (%s)\n", version, commit)
		return
	}
	if *printDefaultCfg {
		fmt.Print(config.DefaultYAML())
		return
	}

	logger := log.New(os.Stdout, "[autobypass] ", log.LstdFlags)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatalf("config error: %v", err)
	}

	st, err := store.New(cfg.Storage.StateFile, cfg.Storage.RuleFile, cfg.Storage.RuleFormat)
	if err != nil {
		logger.Fatalf("store init error: %v", err)
	}

	client := mihomo.NewClient(cfg.Mihomo.APIURL, cfg.Mihomo.Secret)
	det := detector.New(cfg, client, st, logger)

	if *probeTarget != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, added, target, err := det.ManualProbe(ctx, *probeTarget, *probeAdd, cfg.Domain.CollapseToRoot)
		out := map[string]any{
			"result":        res,
			"added":         added,
			"target_domain": target,
		}
		if err != nil {
			out["error"] = err.Error()
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		if err != nil {
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Printf("starting mihomo-autobypass %s (mihomo=%s, provider=%s, rule_file=%s)",
		version, cfg.Mihomo.APIURL, cfg.Mihomo.RuleProvider, cfg.Storage.RuleFile)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := det.Run(ctx); err != nil {
			logger.Printf("detector stopped with error: %v", err)
		}
	}()

	if cfg.Web.Enabled {
		srv, err := web.NewServer(cfg, st, det, logger)
		if err != nil {
			logger.Fatalf("web server init error: %v", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.ListenAndServe(ctx); err != nil {
				logger.Printf("web server stopped with error: %v", err)
				stop()
			}
		}()
	}

	<-ctx.Done()
	logger.Println("shutting down...")
	wg.Wait()
}
