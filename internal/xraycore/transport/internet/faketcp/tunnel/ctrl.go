package tunnel

import (
	"encoding/binary"
	"io"
	"net"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

const (
	// CtrlMagic is the leading byte on a smux stream carrying tunnel control frames.
	// Legacy un-striped streams start with 0x01; striped pipes start with 0x02.
	CtrlMagic          byte = 0x03
	WarmStreamMagic    byte = 0x04
	ctrlOpBandwidth    byte = 0x01
	ctrlOpCaps         byte = 0x02
	ctrlOpMaxBandwidth byte = 0x03
	ctrlOpFEC          byte = 0x04
	ctrlOpResume       byte = 0x05
	ctrlBWFrameLen          = 6 // [0x03][op][4B payload]
	capStripeReinject  byte = 0x01
	capWarmStream      byte = 0x02
	capDynamicFEC      byte = 0x04
	capExtFEC          byte = 0x08
	capTailFEC         byte = 0x10
	capHARQ            byte = 0x20

	fecCtrlFlagHasMem  byte = 0x01
	fecCtrlFlagDynamic byte = 0x02
	fecPctUnknown      byte = 0xFF
)

// negotiateBandwidthMbps returns min(local, remote) when both are > 0, or whichever side
// specified a positive limit. Returns 0 when neither side configured pacing.
func negotiateBandwidthMbps(local, remote int) int {
	if local > 0 && remote > 0 {
		if local < remote {
			return local
		}
		return remote
	}
	if local > 0 {
		return local
	}
	return remote
}

func clampUint16Mbps(mbps int) uint16 {
	if mbps <= 0 {
		return 0
	}
	if mbps > 65535 {
		return 65535
	}
	return uint16(mbps)
}

// negotiateClientBandwidth opens a tiny encrypted smux control stream to inform the server
// of the client's desired download/upload bandwidth ceiling and applies the negotiated
// min(server, client) rate on both ends. Backwards-compatible with older servers (which
// simply reject 0x03 and close the control stream without disrupting the KCP/smux session).
func negotiateClientBandwidth(smuxSess *smux.Session, clientMbps int, onNegotiated func(effDownMbps, effUpMbps int)) {
	if smuxSess == nil {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpBandwidth
	v := clampUint16Mbps(clientMbps)
	binary.BigEndian.PutUint16(req[2:4], v) // requested server->client download Mbps
	binary.BigEndian.PutUint16(req[4:6], v) // requested client->server upload Mbps
	if _, err := stream.Write(req[:]); err != nil {
		return
	}

	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpBandwidth {
		return
	}
	effDown := int(binary.BigEndian.Uint16(resp[2:4]))
	effUp := int(binary.BigEndian.Uint16(resp[4:6]))
	if onNegotiated != nil {
		onNegotiated(effDown, effUp)
	}
}

// negotiateClientCapabilities probes the server for optional performance capabilities
// (such as stripe opportunistic reinject with stale-duplicate seq discard). Older v1.x
// servers simply ignore unknown op 0x02 and close the control stream harmlessly.
func negotiateClientCapabilities(smuxSess *smux.Session, caps byte, onCaps func(agreed byte)) {
	if smuxSess == nil || caps == 0 {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpCaps
	req[2] = caps
	if _, err := stream.Write(req[:]); err != nil {
		return
	}
	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpCaps {
		return
	}
	if onCaps != nil {
		onCaps(resp[2] & caps)
	}
}

// negotiateClientMaxBandwidth exchanges optional auto_tune max_bandwidth_mbps ceilings
// with the server. Older servers safely close unknown op 0x03 without disrupting the session.
func negotiateClientMaxBandwidth(smuxSess *smux.Session, clientMaxMbps int, onNegotiated func(effMaxMbps int)) {
	if smuxSess == nil {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpMaxBandwidth
	v := clampUint16Mbps(clientMaxMbps)
	binary.BigEndian.PutUint16(req[2:4], v)
	binary.BigEndian.PutUint16(req[4:6], v)
	if _, err := stream.Write(req[:]); err != nil {
		return
	}
	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpMaxBandwidth {
		return
	}
	effMax := int(binary.BigEndian.Uint16(resp[2:4]))
	if onNegotiated != nil && effMax > 0 {
		onNegotiated(effMax)
	}
}

// negotiateClientResume sends cached path resume hints (bandwidth Mbps, min RTT ms)
// to the server for Careful Resume during BBR Startup. Older servers ignore op 0x05 safely.
func negotiateClientResume(smuxSess *smux.Session, downBWMbps, minRTTMs int) {
	if smuxSess == nil || downBWMbps < 10 || minRTTMs <= 0 {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpResume
	binary.BigEndian.PutUint16(req[2:4], clampUint16Mbps(downBWMbps))
	binary.BigEndian.PutUint16(req[4:6], clampUint16Mbps(minRTTMs))
	if _, err := stream.Write(req[:]); err != nil {
		return
	}
	var resp [ctrlBWFrameLen]byte
	_, _ = io.ReadFull(stream, resp[:])
}

// negotiateClientFEC exchanges dynamic multi-tier FEC capability (0% <-> 10/3 <-> 20/8 <-> 20/12 <-> 40/x)
// and optional client-remembered initial (downPct, upPct) FEC percentages on connection startup.
// Older v1.x servers ignore unknown op 0x04 and close the control stream harmlessly.
func negotiateClientFEC(
	smuxSess *smux.Session,
	wantDynamic bool,
	hasMem bool,
	downPct, upPct int,
	onNegotiated func(dynamic bool, effDown, effUp, maxPct int),
) {
	if smuxSess == nil {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var flags byte
	if hasMem {
		flags |= fecCtrlFlagHasMem
	}
	if wantDynamic {
		flags |= fecCtrlFlagDynamic
	}
	clampByte := func(v int, known bool) byte {
		if !known {
			return fecPctUnknown
		}
		if v < 0 {
			return 0
		}
		if v > extMaxFECPct {
			return extMaxFECPct
		}
		return byte(v)
	}

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpFEC
	req[2] = flags
	req[3] = clampByte(downPct, hasMem)
	req[4] = clampByte(upPct, hasMem)
	if _, err := stream.Write(req[:]); err != nil {
		return
	}

	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpFEC {
		return
	}
	dynamic := (resp[2] & fecCtrlFlagDynamic) != 0
	effDown := int(resp[3])
	effUp := int(resp[4])
	maxPct := int(resp[5])
	if onNegotiated != nil {
		onNegotiated(dynamic, effDown, effUp, maxPct)
	}
}

func (s *Server) handleCtrlStream(stream net.Conn, peerAddr net.Addr, kcpSess *kcp.UDPSession) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var rest [ctrlBWFrameLen - 1]byte
	if _, err := io.ReadFull(stream, rest[:]); err != nil {
		return
	}
	switch rest[0] {
	case ctrlOpBandwidth:
		cliDown := int(binary.BigEndian.Uint16(rest[1:3]))
		cliUp := int(binary.BigEndian.Uint16(rest[3:5]))

		effDown := negotiateBandwidthMbps(s.cfg.KCP.BandwidthMbps, cliDown)
		effUp := negotiateBandwidthMbps(s.cfg.KCP.BandwidthMbps, cliUp)
		if s.paced != nil && effDown > 0 && peerAddr != nil {
			s.paced.SetHostTargetMbps(peerAddr, effDown)
		}

		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpBandwidth
		binary.BigEndian.PutUint16(resp[2:4], clampUint16Mbps(effDown))
		binary.BigEndian.PutUint16(resp[4:6], clampUint16Mbps(effUp))
		_, _ = stream.Write(resp[:])
	case ctrlOpCaps:
		supported := capStripeReinject | capWarmStream
		if s.cfg.KCP.AutoFECEnabled() {
			supported |= capDynamicFEC | capExtFEC | capTailFEC | capHARQ
		}
		agreed := rest[1] & supported
		if agreed&capStripeReinject != 0 && peerAddr != nil {
			s.setHostReinject(peerAddr, true)
		}
		if s.paced != nil && peerAddr != nil {
			s.paced.EnableSessionFECCaps(peerAddr, kcpSess, agreed&capDynamicFEC != 0, agreed&capExtFEC != 0, agreed&capTailFEC != 0)
		}
		if kcpSess != nil && agreed&capHARQ != 0 {
			kcpSess.SetHARQEnabled(true)
		}
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpCaps
		resp[2] = agreed
		_, _ = stream.Write(resp[:])
	case ctrlOpFEC:
		reqFlags := rest[1]
		reqDown := rest[2]
		reqUp := rest[3]
		hasMem := (reqFlags & fecCtrlFlagHasMem) != 0
		wantDyn := (reqFlags & fecCtrlFlagDynamic) != 0

		var respFlags byte
		effDown := s.cfg.KCP.DefaultBaseFECPct()
		effUp := effDown
		maxPct := effDown

		if s.paced != nil && peerAddr != nil && s.cfg.KCP.AutoFECEnabled() {
			if wantDyn {
				s.paced.EnableSessionFECCaps(peerAddr, kcpSess, true, false, false)
				respFlags |= fecCtrlFlagDynamic
			}
			maxPct = s.paced.SessionMaxFECPct(peerAddr, kcpSess)
			if hasMem && reqDown != fecPctUnknown {
				effDown = s.paced.SetHostInitialFECPct(peerAddr, int(reqDown), true)
				respFlags |= fecCtrlFlagHasMem
			} else {
				// Cold start: protect first packets at base FEC (e.g. 30%), enable fast 3s clean convergence.
				effDown = s.paced.SetHostInitialFECPct(peerAddr, s.cfg.KCP.DefaultBaseFECPct(), false)
			}
			if hasMem && reqUp != fecPctUnknown {
				effUp = int(reqUp)
				if effUp > maxPct {
					effUp = maxPct
				}
			} else {
				effUp = s.cfg.KCP.DefaultBaseFECPct()
				if effUp > maxPct {
					effUp = maxPct
				}
			}
		}

		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpFEC
		resp[2] = respFlags
		resp[3] = byte(effDown)
		resp[4] = byte(effUp)
		resp[5] = byte(maxPct)
		_, _ = stream.Write(resp[:])
	case ctrlOpMaxBandwidth:
		cliMax := int(binary.BigEndian.Uint16(rest[1:3]))
		effMax := negotiateBandwidthMbps(s.cfg.KCP.MaxBandwidthMbps, cliMax)
		if s.paced != nil && effMax > 0 && peerAddr != nil {
			s.paced.SetHostMaxTargetMbps(peerAddr, effMax)
		}
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpMaxBandwidth
		binary.BigEndian.PutUint16(resp[2:4], clampUint16Mbps(effMax))
		binary.BigEndian.PutUint16(resp[4:6], clampUint16Mbps(effMax))
		_, _ = stream.Write(resp[:])
	case ctrlOpResume:
		downBWMbps := int(binary.BigEndian.Uint16(rest[1:3]))
		minRTTMs := int(binary.BigEndian.Uint16(rest[3:5]))
		if s.paced != nil && peerAddr != nil && downBWMbps >= 10 && minRTTMs > 0 {
			s.paced.SeedHostResume(peerAddr, downBWMbps, minRTTMs)
		}
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpResume
		resp[2] = 1
		_, _ = stream.Write(resp[:])
	}
}
