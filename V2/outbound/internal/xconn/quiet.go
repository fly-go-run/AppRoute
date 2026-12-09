package xconn

import "github.com/xtls/xray-core/common/log"

// Importing Xray registers a log handler that writes every flow it carries to standard output; the extension's output is
// the system log and flow logs hold metadata only. This replaces it with one that drops everything and reports the
// lowest severity, so Xray does not even build the messages (the same as V2/outbound/vless; the handler is
// process-wide and registering it twice is harmless).
type discardLog struct{}

func (discardLog) Handle(log.Message)     {}
func (discardLog) Severity() log.Severity { return log.Severity_Unknown }

func init() { log.RegisterHandler(discardLog{}) }
