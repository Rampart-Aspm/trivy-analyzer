// Command trivy-analyzer is a Rampart external analyzer: a gRPC service that Rampart calls with the components of an SBOM and that answers
// with the vulnerabilities Trivy knows for them. Trivy runs in the same container, with its own database, or somewhere else as a server.
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

// maxMessageBytes is what Rampart's client allows. A whole SBOM comes in one call, and gRPC's own limit is 4 MiB.
const maxMessageBytes = 64 << 20

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := loadConfig(nil)
	if err != nil {
		return err
	}
	opts := []grpc.ServerOption{grpc.MaxRecvMsgSize(maxMessageBytes), grpc.MaxSendMsgSize(maxMessageBytes)}
	if cfg.TLSCertFile != "" {
		creds, err := credentials.NewServerTLSFromFile(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return err
		}
		opts = append(opts, grpc.Creds(creds))
	} else {
		log.Warn("serving gRPC without TLS: do not expose this service outside the cluster")
	}
	lis, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var trivyEnded <-chan error // nil, and so never ready, when Trivy runs elsewhere
	if cfg.embedded() {
		stop, ended, err := startTrivyServer(cfg, log)
		if err != nil {
			return err
		}
		defer stop()
		trivyEnded = ended
	}

	t := &trivy{bin: cfg.Bin, server: cfg.server(), tokenFile: cfg.TokenFile, tmp: cfg.TmpDir, http: &http.Client{Timeout: 10 * time.Second}}
	srv := grpc.NewServer(opts...)
	analyzerv1.RegisterAnalyzerServiceServer(srv, newServer(t, cfg.Concurrency, log))
	// The standard health service is for the kubelet's probes. The empty name says the process runs; "ready" says Trivy answers with a database.
	hs := health.NewServer()
	hs.SetServingStatus("ready", healthv1.HealthCheckResponse_NOT_SERVING)
	healthv1.RegisterHealthServer(srv, hs)
	late := make(chan struct{})
	go watch(ctx, t, hs, log, cfg, late)

	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()
	log.Info("listening", "address", cfg.Listen, "version", version, "trivyServer", cfg.server(), "inside", cfg.embedded())

	select {
	case err = <-served:
	case err = <-trivyEnded: // without it every answer would be an error: end, and let Kubernetes start again
		log.Error("the Trivy server in this container ended", "error", err)
	case <-late:
		log.Error("the Trivy server in this container did not get ready in time", "timeout", cfg.StartTimeout.String())
		err = context.DeadlineExceeded
	case <-ctx.Done():
		log.Info("shutting down")
		hs.Shutdown()
		graceful := make(chan struct{})
		go func() { srv.GracefulStop(); close(graceful) }()
		select {
		case <-graceful:
		case <-time.After(20 * time.Second): // a scan is still running: Rampart asks again
		}
		err = nil
	}
	srv.Stop()
	return err
}

// watch keeps the readiness of the pod in step with the Trivy server, and gives up on a Trivy inside that never gets its database.
func watch(ctx context.Context, t *trivy, hs *health.Server, log *slog.Logger, cfg config, late chan<- struct{}) {
	start, wasReady, everReady := time.Now(), false, false
	for {
		i, err := t.info(ctx)
		if ready := err == nil; ready != wasReady {
			wasReady = ready
			if ready {
				everReady = true
				hs.SetServingStatus("ready", healthv1.HealthCheckResponse_SERVING)
				log.Info("ready", "trivy", i.Version, "database", i.VulnerabilityDB.UpdatedAt.UTC().Format(time.RFC3339))
			} else if ctx.Err() == nil {
				hs.SetServingStatus("ready", healthv1.HealthCheckResponse_NOT_SERVING)
				log.Error("the Trivy server does not answer", "error", err)
			}
		}
		if cfg.embedded() && !everReady && time.Since(start) > cfg.StartTimeout {
			close(late)
			return
		}
		wait := 15 * time.Second
		if !wasReady {
			wait = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
