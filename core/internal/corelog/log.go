// Package corelog writes the core's metadata diagnostics to its standard logger.
package corelog

import (
	"log"
	"sync/atomic"
)

const (
	DEBUG = iota
	INFO
	WARNING
)

var level atomic.Int32

func init()                             { level.Store(WARNING) }
func Level() int                        { return int(level.Load()) }
func SetLevel(v int)                    { level.Store(int32(v)) }
func Warnln(format string, args ...any) { log.Printf(format, args...) }
func Infoln(format string, args ...any) {
	if Level() <= INFO {
		log.Printf(format, args...)
	}
}
func Debugln(format string, args ...any) {
	if Level() <= DEBUG {
		log.Printf(format, args...)
	}
}
