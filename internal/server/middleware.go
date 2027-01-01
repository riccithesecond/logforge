package server

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
)

// contentSecurityPolicy allows only same-origin resources. No inline script
// or style: the UI is a Vite bundle and React sets styles through the DOM,
// which CSP does not restrict. Fonts are self-hosted (logforge runs offline).
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; " +
	"img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// guard implements the localhost-app threat model:
//   - Host allowlist defeats DNS rebinding (evil.example resolving to
//     127.0.0.1 would otherwise be "same origin" with us).
//   - Origin must be ours on every state-changing request, and on any request
//     that carries one, so a malicious page in the user's browser cannot
//     drive the agent (CSRF) or read session data.
//   - Sec-Fetch-Site: cross-site is rejected outright when the browser sends it.
//   - Mutating API calls must be application/json, which a cross-site HTML
//     form cannot produce without a CORS preflight we never answer.
func guard(allowedHosts, allowedOrigins map[string]bool, lg *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !allowedHosts[strings.ToLower(r.Host)] {
				lg.Warn("rejected request with unexpected Host", "host", r.Host)
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
			origin := r.Header.Get("Origin")
			mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
			if origin != "" && !allowedOrigins[strings.TrimRight(origin, "/")] {
				lg.Warn("rejected request with foreign Origin", "method", r.Method, "path", r.URL.Path)
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
			if mutating && origin == "" {
				http.Error(w, "missing Origin", http.StatusForbidden)
				return
			}
			if r.Method == http.MethodOptions {
				// We never answer CORS preflights: no cross-origin access.
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if mutating && strings.HasPrefix(r.URL.Path, "/api/") {
				ct := r.Header.Get("Content-Type")
				if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
					http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}

func recoverer(lg *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				// Log internally; the client gets a generic message only.
				lg.Error("handler panic", "path", r.URL.Path, "panic", v)
				writeErr(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// hostsFor returns the Host header values that address our listener.
func hostsFor(addr string) map[string]bool {
	_, port, _ := net.SplitHostPort(addr)
	return map[string]bool{
		strings.ToLower(addr): true,
		"localhost:" + port:   true,
		"127.0.0.1:" + port:   true,
		"[::1]:" + port:       true,
	}
}

func originsFor(addr string, extra []string) map[string]bool {
	m := map[string]bool{}
	for h := range hostsFor(addr) {
		m["http://"+h] = true
	}
	for _, o := range extra {
		m[o] = true
	}
	return m
}
