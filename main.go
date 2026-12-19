package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

//go:embed index.html
var embeddedIndexHTML []byte

//go:embed activity.html
var embeddedActivityHTML []byte

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: continuant <serve|device> [flags]")
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "device":
		err = runDevice(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\nusage: continuant <serve|device> [flags]\n", os.Args[1])
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "continuant: %v\n", err)
		os.Exit(1)
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listenAddr := fs.String("listen", "127.0.0.1:8080", "HTTP listen address")
	dataDir := fs.String("data", "./data", "persistent data directory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	ownerToken := os.Getenv("CONTINUANT_TOKEN")
	deviceToken := os.Getenv("CONTINUANT_DEVICE_TOKEN")
	if err := validateServerTokens(ownerToken, deviceToken); err != nil {
		return err
	}

	if _, err := brainLoadConfig(); err != nil {
		return err
	}

	store, err := openStore(*dataDir, time.Now)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := store.Close(); cerr != nil {
			log.Printf("continuant: close store: %v", cerr)
		}
	}()

	if err := store.Recover(deviceToken != ""); err != nil {
		return fmt.Errorf("recover store: %w", err)
	}

	trustProxyHeaders, err := parseBoolEnv("CONTINUANT_TRUST_PROXY_HEADERS")
	if err != nil {
		return err
	}
	allowExternalPush, err := parseBoolEnv("CONTINUANT_ALLOW_EXTERNAL_PUSH")
	if err != nil {
		return err
	}

	srv, err := newServer(store, ServerConfig{
		OwnerToken:        ownerToken,
		DeviceToken:       deviceToken,
		UIHTML:            embeddedIndexHTML,
		ActivityHTML:      embeddedActivityHTML,
		RPID:              os.Getenv("CONTINUANT_RP_ID"),
		RPOrigins:         splitCSVEnv(os.Getenv("CONTINUANT_RP_ORIGINS")),
		TrustProxyHeaders: trustProxyHeaders,
		AllowExternalPush: allowExternalPush,
		PushSubject:       strings.TrimSpace(os.Getenv("CONTINUANT_PUSH_SUBJECT")),
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *listenAddr, err)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	httpSrv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return sigCtx },
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	srv.Start()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("continuant: listening on %s", ln.Addr().String())
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			_ = httpSrv.Close()
			return fmt.Errorf("shut down HTTP server: %w", err)
		}
		return <-errCh
	}
}

func splitCSVEnv(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseBoolEnv(name string) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return false, nil
	}
	switch strings.ToLower(raw) {
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true, false, 1, or 0", name)
	}
}
