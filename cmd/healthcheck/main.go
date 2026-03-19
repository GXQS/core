// Command healthcheck probes the gxqsd HTTP health endpoint.
//
// It exits with code 0 when /healthz returns HTTP 200, and code 1 otherwise.
// Intended for use as a Docker HEALTHCHECK CMD inside the distroless runner
// image (which has no shell or wget).
//
// Usage (Docker healthcheck):
//
//	HEALTHCHECK CMD ["/usr/local/bin/healthcheck"]
//
// The target address defaults to http://localhost:8080/healthz and can be
// overridden via GXQS_API_ADDR.  When gxqsd binds to 0.0.0.0 (all interfaces),
// 0.0.0.0 is automatically replaced with 127.0.0.1 so the probe reaches the
// loopback listener.
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	addr := os.Getenv("GXQS_API_ADDR")
	if addr == "" {
		addr = "localhost:8080"
	}
	// Replace a wildcard bind host with the loopback address so the probe can
	// reach the server when GXQS_API_ADDR is set to a listen-all address like
	// 0.0.0.0:8080 or [::]:8080.
	if host, port, err := net.SplitHostPort(addr); err == nil {
		switch host {
		case "0.0.0.0", "":
			addr = "127.0.0.1:" + port
		case "::":
			addr = "[::1]:" + port
		}
	}
	url := "http://" + addr + "/healthz"

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: %v\n", err)
		os.Exit(1)
	}
	if err := resp.Body.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: body close: %v\n", err)
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck: status %d\n", resp.StatusCode)
		os.Exit(1)
	}
}
