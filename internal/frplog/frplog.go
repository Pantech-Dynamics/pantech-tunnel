// Package frplog points the embedded tunnel transport's global logger at
// a writer, once per process: the logger is a package variable the
// transport reads from many goroutines, so it is set before any of them
// starts and never changed afterwards.
package frplog

import (
	"io"
	"sync"

	frplog "github.com/fatedier/frp/pkg/util/log"
	golog "github.com/fatedier/golib/log"
)

var once sync.Once

// Configure sends warnings and errors to w. Only the first call in a
// process has any effect.
func Configure(w io.Writer) {
	once.Do(func() {
		if w == nil {
			w = io.Discard
		}
		frplog.Logger = frplog.Logger.WithOptions(golog.WithOutput(w), golog.WithLevel(golog.WarnLevel), golog.WithCaller(false))
	})
}
