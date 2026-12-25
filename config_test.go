package main

import (
	"strings"
	"testing"
)

func load(kv ...string) (config, error) {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return loadConfig(func(k string) string { return m[k] })
}

func TestConfig(t *testing.T) {
	c, err := load()
	if err != nil || !c.embedded() || c.server() != "http://127.0.0.1:4954" || c.Concurrency != 2 || c.Listen != ":50051" {
		t.Errorf("with nothing set Trivy runs inside: %+v %v", c, err)
	}
	c, err = load("TRIVY_SERVER_URL", "http://trivy.tools:4954/", "TRIVY_TOKEN_FILE", "/t", "ANALYZER_CONCURRENCY", "4")
	if err != nil || c.embedded() || c.server() != "http://trivy.tools:4954" || c.Concurrency != 4 {
		t.Errorf("an external server: %+v %v", c, err)
	}
	for want, kv := range map[string][]string{
		"ANALYZER_CONCURRENCY":   {"ANALYZER_CONCURRENCY", "0"},
		"ANALYZER_START_TIMEOUT": {"ANALYZER_START_TIMEOUT", "soon"},
		"not an http":            {"TRIVY_SERVER_URL", "trivy:4954"},
		"holds a password":       {"TRIVY_SERVER_URL", "http://a:b@trivy:4954"},
		"set TRIVY_SERVER_URL":   {"TRIVY_TOKEN_FILE", "/t"},
		"go together":            {"TLS_CERT_FILE", "/c"},
	} {
		if _, err := load(kv...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v, want %q", kv, err, want)
		}
	}
	if _, err := load("ANALYZER_CONCURRENCY", "x", "TLS_KEY_FILE", "/k"); err == nil || !strings.Contains(err.Error(), "CONCURRENCY") || !strings.Contains(err.Error(), "together") {
		t.Errorf("every mistake is said at once: %v", err)
	}
}
