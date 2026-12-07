//go:build !linux

package pathprobe

// Start returns ErrUnsupported: only Linux has a path prober so far.
func Start(req Request) (*Session, error) { return nil, ErrUnsupported }
