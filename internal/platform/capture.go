package platform

import "time"

// CapturedPacket is a packet seen on an interface, from its IP header on.
type CapturedPacket struct {
	Data    []byte
	Ifindex int
	// Outgoing is true for packets this machine sent or forwarded out of
	// the interface, false for packets that arrived on it.
	Outgoing bool
	At       time.Time
}

// CaptureFilter says which packets a capture keeps: those to or from
// Port over Proto, poke-marked TCP SYNs and UDP datagrams to any port (so
// a forwarded copy is seen after DNAT changed its port), and all ICMP.
type CaptureFilter struct {
	Proto string
	Port  uint16
}

// Capturer captures packets on every interface.
type Capturer interface {
	Capture(f CaptureFilter) (CaptureSession, error)
}

// CaptureSession is a running capture.
type CaptureSession interface {
	Packets() <-chan CapturedPacket
	Close() error
}
