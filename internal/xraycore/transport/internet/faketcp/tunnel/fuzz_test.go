package tunnel

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
)

type sliceConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *sliceConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *sliceConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *sliceConn) Close() error                     { return nil }
func (c *sliceConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *sliceConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *sliceConn) SetDeadline(time.Time) error      { return nil }
func (c *sliceConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sliceConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzTunnelWireFraming(f *testing.F) {
	// Seed valid ctrl frames (without leading CtrlMagic) and stripe pipe headers.
	f.Add([]byte{ctrlOpBandwidth, 0x00, 0xFA, 0x00, 0xFA})
	f.Add([]byte{ctrlOpCaps, capStripeReinject | capWarmStream, 0, 0, 0})
	f.Add([]byte{ctrlOpMaxBandwidth, 0x03, 0xE8, 0x03, 0xE8})
	var stripeSeed [10]byte
	binary.BigEndian.PutUint64(stripeSeed[0:8], 0x0102030405060708)
	stripeSeed[8] = 3
	stripeSeed[9] = 1
	f.Add(stripeSeed[:])
	f.Add([]byte{})

	srv := &Server{
		cfg:          &config.Config{},
		hostReinject: make(map[string]bool),
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Fuzz control stream handler.
		c1 := &sliceConn{r: bytes.NewReader(data)}
		srv.handleCtrlStream(c1, nil, nil)

		// 2. Fuzz stripe pipe header parser.
		c2 := &sliceConn{r: bytes.NewReader(data)}
		_, _, _, _ = readStripePipeHeaderRest(c2)
	})
}
