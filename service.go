package main

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// staleAfter is when a database is worth a warning. Trivy takes a new one about once a day.
const staleAfter = 72 * time.Hour

// server implements the Rampart analyzer contract (pkg/api/analyzer/v1) on top of Trivy.
type server struct {
	analyzerv1.UnimplementedAnalyzerServiceServer
	trivy *trivy
	slots chan struct{} // how many Trivy processes run at once
	log   *slog.Logger
	now   func() time.Time
}

func newServer(t *trivy, concurrency int, log *slog.Logger) *server {
	return &server{trivy: t, slots: make(chan struct{}, concurrency), log: log, now: time.Now}
}

func (s *server) HealthCheck(ctx context.Context, _ *analyzerv1.HealthCheckRequest) (*analyzerv1.HealthCheckResponse, error) {
	i, err := s.trivy.info(ctx)
	if err != nil {
		return &analyzerv1.HealthCheckResponse{Status: analyzerv1.HealthCheckResponse_NOT_SERVING, Message: "the Trivy server is not ready: " + err.Error()}, nil
	}
	msg := fmt.Sprintf("Trivy %s, database of %s", i.Version, i.VulnerabilityDB.UpdatedAt.UTC().Format("2006-01-02 15:04 MST"))
	if s.now().Sub(i.VulnerabilityDB.UpdatedAt) > staleAfter {
		msg += ", which is old: Trivy cannot get a newer one"
	}
	return &analyzerv1.HealthCheckResponse{Status: analyzerv1.HealthCheckResponse_SERVING, Message: msg}, nil
}

// GetMetadata names the Trivy and the database it answers from, next to this service's own version: Rampart shows it when the analyzer is tested.
func (s *server) GetMetadata(ctx context.Context, _ *analyzerv1.GetMetadataRequest) (*analyzerv1.GetMetadataResponse, error) {
	types := make([]string, 0, len(libraryTypes)+len(osTypes))
	for _, m := range []map[string]bool{libraryTypes, osTypes} {
		for t := range m {
			types = append(types, t)
		}
	}
	sort.Strings(types)
	v := version
	if i, err := s.trivy.info(ctx); err == nil {
		v += fmt.Sprintf(" (Trivy %s, database of %s)", i.Version, i.VulnerabilityDB.UpdatedAt.UTC().Format("2006-01-02"))
	}
	return &analyzerv1.GetMetadataResponse{Name: "Trivy", Version: v, SupportedEcosystems: types}, nil
}

// Analyze fails as a whole when one scan fails: a partial or empty answer would be read as "fixed", and close findings that are not.
func (s *server) Analyze(ctx context.Context, req *analyzerv1.AnalyzeRequest) (*analyzerv1.AnalyzeResponse, error) {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	started := s.now()
	log := s.log.With("scan", req.GetScanId(), "components", len(req.GetComponents()))
	docs, n, err := buildDocuments(req.GetComponents())
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	res := &analyzerv1.AnalyzeResponse{ScanId: req.GetScanId()}
	info, err := s.trivy.info(ctx) // before the scans: a server with no database answers them with nothing
	if err != nil {
		return nil, s.failed(ctx, log, fmt.Errorf("the Trivy server is not ready: %w", err))
	}
	notRead := 0
	for _, d := range docs {
		r, err := s.trivy.scan(ctx, d.json)
		if err != nil {
			return nil, s.failed(ctx, log, err)
		}
		// A file Trivy took nothing from is a mistake of ours or a change of Trivy's, and looks like a clean one.
		left := unread(r, d.refs)
		if left == len(d.refs) {
			return nil, s.failed(ctx, log, fmt.Errorf("trivy read none of the %d components of %s", left, d.name))
		}
		if left > 0 {
			log.Warn("trivy did not read every component", "of", d.name, "sent", len(d.refs), "notRead", left)
		}
		notRead += left
		fs, err := findings(r, d.refs)
		if err != nil {
			return nil, s.failed(ctx, log, err)
		}
		res.Findings = append(res.Findings, fs...)
	}
	took := s.now().Sub(started).Round(time.Millisecond)
	res.ExecutionMetrics = map[string]string{
		"components_received":    strconv.Itoa(len(req.GetComponents())),
		"components_skipped":     strconv.Itoa(n.skipped),
		"components_unsupported": strconv.Itoa(n.unsupported),
		"components_no_module":   strconv.Itoa(n.noModule),
		"components_not_read":    strconv.Itoa(notRead),
		"vulnerabilities_found":  strconv.Itoa(len(res.Findings)),
		"trivy_scans":            strconv.Itoa(len(docs)),
		"trivy_version":          info.Version,
		"trivy_db_updated_at":    info.VulnerabilityDB.UpdatedAt.UTC().Format(time.RFC3339),
		"duration_ms":            strconv.FormatInt(took.Milliseconds(), 10),
	}
	log.Info("analysed", "skipped", n.skipped, "unsupported", n.unsupported, "noModule", n.noModule, "notRead", notRead, "scans", len(docs), "findings", len(res.Findings), "took", took.String())
	return res, nil
}

// failed logs a failure and gives it the gRPC code Rampart can act on.
func (s *server) failed(ctx context.Context, log *slog.Logger, err error) error {
	log.Error("the analysis failed; no finding is returned", "error", err)
	if ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	return status.Error(codes.Unavailable, err.Error())
}
