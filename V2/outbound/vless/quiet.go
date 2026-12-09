package vless

import "github.com/xtls/xray-core/common/log"

// Xray's default log handler writes every flow it carries (destination and all) to standard output; the extension's
// output is the system log, and flow logs hold metadata only. Importing Xray registers that handler in its package
// init, so ours is registered after it (a package's init runs after those of the packages it imports) and drops
// everything: AppRoute's own logging is the only logging. The handler is process-wide, which is the point.
//
// It also reports severity "unknown", below every real one: Xray's logging calls check the severity before they build
// the message (the caller, the prefix, the error value), so with this handler a call that would be thrown away costs the
// arguments' boxing only, not the message.
type discardLog struct{}

func (discardLog) Handle(log.Message)     {}
func (discardLog) Severity() log.Severity { return log.Severity_Unknown }

func init() { log.RegisterHandler(discardLog{}) }
