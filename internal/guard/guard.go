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
	// Score is given every request that was served, once its status is known, to
	// look at in the background. It must not block or keep the view. May be nil.
	Score func(identity string, view *inspect.View, status int, threat signals.Threat)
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
	// guard, identity and view are only set when the request is to be scored.
	guard    *Guard
	identity string
	view     *inspect.View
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
	if g.opts.Score != nil && !c.Refused && !g.opts.Inspector.Exempt(view.Path) {
		c.guard, c.identity, c.view = g, identity, view
	}
	if c.finding.Threat != signals.ThreatNone && g.opts.OnFinding != nil {
		g.opts.OnFinding(identity, c.finding, c.Refused)
	}
	return c
}

// Finish completes the check once the response status is known, zero meaning
// unknown, and returns the threat level to record. Call it once per request.
//
// A probed path that exists is just a page, so it only counts when the request
// failed.
func (c *Check) Finish(status int) signals.Threat {
	threat := c.finding.Threat
	if threat == signals.ThreatProbe && status < http.StatusBadRequest {
		threat = signals.ThreatNone
	}
	if c.guard != nil {
		c.guard.opts.Score(c.identity, c.view, status, threat)
	}
	return threat
}
