//go:build !windows && (darwin || !pcap || !cgo)

package rawlink

import "errors"

// OpenPcap returns an explanatory error when built without CGO + -tags pcap.
func OpenPcap(ifaceName, bpfFilter string) (RawLink, error) {
	return nil, errors.New("pcap support disabled: rebuild with CGO_ENABLED=1 and -tags pcap (requires libpcap-dev / Npcap SDK)")
}
