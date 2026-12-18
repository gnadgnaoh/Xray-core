//go:build !linux

package dns

import "errors"

// listIfaceAddrsFallback: only Linux (Android) needs a fallback for net.Interfaces.
func listIfaceAddrsFallback() ([]ifaceAddr, error) {
	return nil, errors.New("no interface address fallback on this platform")
}
