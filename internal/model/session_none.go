//go:build nomodel || !((linux && (amd64 || arm64)) || darwin)

package model

import (
	"errors"
	"runtime"
)

const supported = false

var errUnsupported = errors.New("this build has no model support for " + runtime.GOOS + "/" + runtime.GOARCH)

// newSession is never reached: Load checks Supported first.
func newSession(string, []byte) (session, error) { return nil, errUnsupported }
