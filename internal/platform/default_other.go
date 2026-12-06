//go:build !linux

package platform

import "net/netip"

// Default returns the platform implementation for this OS.
func Default() Net { return unsupported{} }

type unsupported struct{}

func (unsupported) RouteGet(netip.Addr) (Route, error)         { return Route{}, ErrUnsupported }
func (unsupported) Rules(bool) ([]Rule, error)                 { return nil, ErrUnsupported }
func (unsupported) LinkByIndex(int) (Link, error)              { return Link{}, ErrUnsupported }
func (unsupported) Neighbor(int, netip.Addr) (Neighbor, error) { return Neighbor{}, ErrUnsupported }
func (unsupported) RPFilter(string) (int, error)               { return 0, ErrUnsupported }

func (unsupported) ConnectedLinks(netip.Addr) ([]Link, error) { return nil, ErrUnsupported }
