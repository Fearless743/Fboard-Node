//go:build !linux && !windows && !darwin && (!pcap || !cgo)

package rawlink

// OpenLive delegates to OpenPcap on non-Linux platforms (or returns stub error when built without pcap).
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	return OpenPcap(ifaceName, spec.BPFString())
}
