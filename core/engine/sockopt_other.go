//go:build !darwin

package engine

// setNoSigPipe is a no-op outside Darwin (Linux has no SO_NOSIGPIPE; Go ignores SIGPIPE on sockets).
func setNoSigPipe(int) {}
