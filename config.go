package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// embeddedAddr is where the Trivy server inside this container listens. Loopback: nothing outside the pod can reach it.
const embeddedAddr = "127.0.0.1:4954"

// config is everything the analyzer is told from outside. Trivy's own settings (TRIVY_...) are read by Trivy itself.
type config struct {
	Listen      string // ANALYZER_LISTEN, the gRPC address
	ServerURL   string // TRIVY_SERVER_URL: a Trivy server that runs elsewhere. Empty: Trivy runs in this container
	TokenFile   string // TRIVY_TOKEN_FILE: the token of that server, from a mounted Secret
	Bin         string // TRIVY_BIN
	CacheDir    string // TRIVY_CACHE_DIR: where the database of the Trivy inside is kept
	TmpDir      string // ANALYZER_TMP: the files of one scan
	Concurrency int    // ANALYZER_CONCURRENCY: how many scans run at once; the others wait
	TLSCertFile string // TLS_CERT_FILE and TLS_KEY_FILE serve gRPC over TLS
	TLSKeyFile  string
	// StartTimeout is how long the Trivy inside may take to download its database and answer (ANALYZER_START_TIMEOUT).
	StartTimeout time.Duration
}

func (c config) embedded() bool { return c.ServerURL == "" }

// server is the address the Trivy client is given.
func (c config) server() string {
	if c.embedded() {
		return "http://" + embeddedAddr
	}
	return c.ServerURL
}

// loadConfig reads the configuration and says everything that is wrong with it at once.
func loadConfig(getenv func(string) string) (config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	def := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}
	c := config{
		Listen:      def("ANALYZER_LISTEN", ":50051"),
		ServerURL:   strings.TrimRight(def("TRIVY_SERVER_URL", ""), "/"),
		TokenFile:   def("TRIVY_TOKEN_FILE", ""),
		Bin:         def("TRIVY_BIN", "trivy"),
		CacheDir:    def("TRIVY_CACHE_DIR", "/var/lib/trivy"),
		TmpDir:      def("ANALYZER_TMP", os.TempDir()),
		TLSCertFile: def("TLS_CERT_FILE", ""),
		TLSKeyFile:  def("TLS_KEY_FILE", ""),
	}
	var errs []error
	n, err := strconv.Atoi(def("ANALYZER_CONCURRENCY", "2"))
	if err != nil || n < 1 || n > 64 {
		errs = append(errs, fmt.Errorf("ANALYZER_CONCURRENCY: %q is not a number from 1 to 64", getenv("ANALYZER_CONCURRENCY")))
	}
	c.Concurrency = n
	if c.StartTimeout, err = time.ParseDuration(def("ANALYZER_START_TIMEOUT", "15m")); err != nil || c.StartTimeout <= 0 {
		errs = append(errs, fmt.Errorf("ANALYZER_START_TIMEOUT: %q is not a duration such as 15m", getenv("ANALYZER_START_TIMEOUT")))
	}
	if c.ServerURL != "" {
		u, err := url.Parse(c.ServerURL)
		switch {
		case err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https":
			errs = append(errs, fmt.Errorf("TRIVY_SERVER_URL: %q is not an http or https address", c.ServerURL))
		case u.User != nil:
			errs = append(errs, errors.New("TRIVY_SERVER_URL: it holds a password, and an address is written to the log: use TRIVY_TOKEN_FILE"))
		}
	} else if c.TokenFile != "" {
		errs = append(errs, errors.New("TRIVY_TOKEN_FILE is the token of an external Trivy server: set TRIVY_SERVER_URL too"))
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, errors.New("TLS_CERT_FILE and TLS_KEY_FILE go together"))
	}
	return c, errors.Join(errs...)
}
