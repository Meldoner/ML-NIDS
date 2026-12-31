// Command ml-nids-analyzer serves the v2 pilot API. Without PostgreSQL, episodes go to stdout as NDJSON.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8081", "local HTTP address")
	web := flag.String("web", "build/web", "dashboard build directory when DATABASE_URL is set")
	admin := flag.String("init-admin", "", "create the first administrator using a password from stdin, then exit")
	export := flag.Bool("export-features", false, "read agent NDJSON on stdin and write model inputs on stdout")
	training := flag.Bool("export-training", false, "pair each offline batch with its model inputs")
	rules := flag.Bool("include-rules", false, "include rule matches in the offline training export")
	flag.Parse()
	if *rules && !*training {
		log.Fatal("-include-rules requires -export-training")
	}
	if *export || *training {
		if *admin != "" || (*export && *training) {
			log.Fatal("choose one mode")
		}
		if err := exportBatches(os.Stdin, os.Stdout, *training, *rules); err != nil {
			log.Fatal(err)
		}
		return
	}
	url := os.Getenv("DATABASE_URL")
	authURL := os.Getenv("AUTH_DATABASE_URL")
	if authURL == "" {
		authURL = url
	}
	if *admin != "" {
		if authURL == "" {
			log.Fatal("set DATABASE_URL or AUTH_DATABASE_URL")
		}
		h, err := openHistory(authURL)
		if err != nil {
			log.Fatal("cannot configure accounts")
		}
		defer h.db.Close()
		if err := initAdmin(context.Background(), h.db, *admin, os.Getenv("API_KEY"), os.Stdin); err != nil {
			log.Fatal(err)
		}
		log.Print("administrator created")
		return
	}
	key := os.Getenv("API_KEY")
	if key == "" {
		log.Fatal("set API_KEY before starting the analyzer")
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	if !listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
		listener.Close()
		log.Fatal("this pilot server only accepts loopback addresses")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a := newAnalyzer(key, os.Stdout)
	a.metricsToken = os.Getenv("METRICS_TOKEN")
	if a.metricsToken == key {
		log.Fatal("use a separate METRICS_TOKEN")
	}
	var handler http.Handler = a
	if url != "" {
		if os.Getenv("ANALYST_PASSWORD") != "" {
			log.Fatal("remove ANALYST_PASSWORD and initialize a personal account with -init-admin")
		}
		if _, err := os.Stat(filepath.Join(*web, "index.html")); err != nil {
			log.Fatal("build dashboard with make check or set -web")
		}
		h, err := openHistory(url)
		if err != nil {
			log.Fatal("cannot configure episode history")
		}
		flowsURL := os.Getenv("FLOW_DATABASE_URL")
		if flowsURL == "" {
			flowsURL = url
		}
		flows, err := openHistory(flowsURL)
		if err != nil {
			log.Fatal("cannot configure flow storage")
		}
		path := os.Getenv("SPOOL_DIR")
		if path == "" {
			path = "data/spool"
		}
		limit := int64(defaultLimit)
		if raw := os.Getenv("SPOOL_MAX_BYTES"); raw != "" {
			limit, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || limit < 4096 {
				log.Fatal("SPOOL_MAX_BYTES must be at least 4096")
			}
		}
		q, err := openSpool(path, limit)
		if err != nil {
			log.Fatal("cannot open result queue: ", err)
		}
		accounts := h
		if authURL != url {
			accounts, err = openHistory(authURL)
			if err != nil {
				log.Fatal("cannot configure accounts")
			}
			defer accounts.db.Close()
		}
		store := &storage{queue: q, history: h, flows: flows.db, accounts: accounts.db}
		a.storage, a.save = store, store.save
		ui := &dashboard{accounts: accounts.db, agentKey: key, store: store, read: h.read, status: a.status}
		handler = ui.routes(a, *web)
	}
	server := &http.Server{
		BaseContext: func(net.Listener) context.Context { return ctx },
		Handler:     handler, ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
	}
	done := make(chan error, 1)
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- server.Shutdown(deadline)
	}()
	log.Printf("listening on %s", listener.Addr())
	if a.storage != nil {
		a.storage.start(ctx)
		defer a.storage.close()
	}
	if addr := os.Getenv("ML_GRPC_ADDR"); addr != "" {
		closeML, err := a.startML(addr)
		if err != nil {
			log.Fatal(err)
		}
		defer closeML()
	}
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	if err := <-done; err != nil {
		log.Fatal(err)
	}
}
