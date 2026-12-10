package middleware

import (
	"net/http"
	"strings"
	"sync"
)

var (
	sensitiveHeadersMu sync.RWMutex
	sensitiveHeaders   = map[string]struct{}{
		"authorization":       {},
		"proxy-authorization": {},
		"cookie":              {},
		"set-cookie":          {},
		"x-api-key":           {},
	}
)

func ExtraSensitiveHeaders(names []string) {
	sensitiveHeadersMu.Lock()
	defer sensitiveHeadersMu.Unlock()
	for _, name := range names {
		if norm := strings.ToLower(strings.TrimSpace(name)); norm != "" {
			sensitiveHeaders[norm] = struct{}{}
		}
	}
}

func IsSensitiveHeader(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	sensitiveHeadersMu.RLock()
	_, ok := sensitiveHeaders[norm]
	sensitiveHeadersMu.RUnlock()
	return ok
}

func ScrubHeaders(h http.Header, extra ...string) http.Header {
	if h == nil {
		return nil
	}
	var extraSet map[string]struct{}
	if len(extra) > 0 {
		extraSet = make(map[string]struct{}, len(extra))
		for _, name := range extra {
			if norm := strings.ToLower(strings.TrimSpace(name)); norm != "" {
				extraSet[norm] = struct{}{}
			}
		}
	}
	out := make(http.Header, len(h))
	sensitiveHeadersMu.RLock()
	for k, vals := range h {
		norm := strings.ToLower(strings.TrimSpace(k))
		if _, ok := sensitiveHeaders[norm]; ok {
			continue
		}
		if _, ok := extraSet[norm]; ok {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	sensitiveHeadersMu.RUnlock()
	return out
}
