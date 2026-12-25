package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// startTrivyServer runs `trivy server` in this container. It downloads the vulnerability database before it listens, looks for a newer one every
// hour, and swaps it while no scan is reading it: that is Trivy's own code, so this service does not manage a database. The channel gives the
// reason when the process ends.
func startTrivyServer(c config, log *slog.Logger) (stop func(), ended <-chan error, err error) {
	tmp := c.CacheDir + "/tmp" // a new database is unpacked here before it replaces the old one: on the same volume, not in memory
	_ = os.RemoveAll(tmp)      // what a killed download left
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return nil, nil, fmt.Errorf("the cache directory: %w", err)
	}
	cmd := exec.Command(c.Bin, "server", "--listen", embeddedAddr, "--cache-dir", c.CacheDir, "--no-progress") // #nosec G204 -- the operator names the program
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "HOME="+tmp, "TMPDIR="+tmp)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	r, w := io.Pipe()
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	go func() { // Trivy's lines, inside this service's log
		s := bufio.NewScanner(r)
		s.Buffer(nil, 1<<20)
		for s.Scan() {
			log.Info("trivy", "line", s.Text())
		}
		_, _ = io.Copy(io.Discard, r)
	}()
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		_ = w.Close()
		if err == nil {
			err = fmt.Errorf("it stopped")
		}
		done <- err
	}()
	return func() { _ = cmd.Process.Signal(syscall.SIGTERM) }, done, nil
}

// serverInfo is what a Trivy server says about itself (GET /version).
type serverInfo struct {
	Version         string
	VulnerabilityDB *struct{ UpdatedAt, NextUpdate time.Time }
}

// info asks the Trivy server for its version and its database. A server without a database is an error: it would find nothing.
func (t *trivy) info(ctx context.Context) (serverInfo, error) {
	var i serverInfo
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.server+"/version", nil)
	if err != nil {
		return i, err
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return i, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return i, fmt.Errorf("it answered %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&i); err != nil {
		return i, fmt.Errorf("its answer is not a Trivy server's: %w", err)
	}
	if i.Version == "" || i.VulnerabilityDB == nil || i.VulnerabilityDB.UpdatedAt.IsZero() {
		return i, fmt.Errorf("it has no vulnerability database")
	}
	return i, nil
}
