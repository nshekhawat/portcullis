// Package guard runs the per-request security checks around an admitted request:
// inspect it before it is served, refuse it when it carries an exploit payload
// and enforcement is on, and report what it was once the response is known.
package guard

import (
	"net/http"

	"github.com/nshekhawat/portcullis/internal/inspect"
	"github.com/nshekhawat/portcullis/internal/signals"
)

// Options configures a Guard.
type Options struct {
	Inspector *inspect.Inspector
	// Refuse reports whether a blockable request from an identity is refused
	// rather than only recorded. It is asked per request, so it follows a change
	// of judgment mode at once. Nil never refuses.
	Refuse func(identity string) bool
	// OnFinding is told about every finding. It must not block.
	OnFinding func(identity string, finding inspect.Finding, refused bool)
}

// Guard applies the inspector to requests. A nil Guard does nothing, so callers
// need no special case when inspection is disabled.
type Guard struct {
	opts Options
}

// New returns a Guard.
func New(opts Options) *Guard { return &Guard{opts: opts} }

// Check is what the guard made of one request before it was served.
type Check struct {
	// Refused means the request must not reach the application.
	Refused bool

	finding inspect.Finding
}

// Inspect examines a request before it is served. It may buffer the start of
// the body; the request can still be read in full afterwards.
func (g *Guard) Inspect(identity string, r *http.Request) Check {
	if g == nil {
		return Check{}
	}
	return g.check(identity, inspect.Capture(r, g.opts.Inspector.MaxBodyBytes()), true)
}

// Describe examines a request that is served elsewhere and only described to
// Portcullis, so it is never refused.
func (g *Guard) Describe(identity, method, target, userAgent string) Check {
	if g == nil {
		return Check{}
	}
	return g.check(identity, inspect.Describe(method, target, userAgent), false)
}

// check inspects a captured request.
func (g *Guard) check(identity string, view *inspect.View, refusable bool) Check {
	c := Check{finding: g.opts.Inspector.Inspect(view)}
	if refusable && c.finding.Threat.Blockable() && g.opts.Refuse != nil {
		c.Refused = g.opts.Refuse(identity)
	}
	if c.finding.Threat != signals.ThreatNone && g.opts.OnFinding != nil {
		g.opts.OnFinding(identity, c.finding, c.Refused)
	}
	return c
}

// Threat returns the threat level to record once the response status is known.
// A probed path that exists is just a page, so it only counts when the request
// failed.
func (c Check) Threat(status int) signals.Threat {
	if c.finding.Threat == signals.ThreatProbe && status < http.StatusBadRequest {
		return signals.ThreatNone
	}
	return c.finding.Threat
}
