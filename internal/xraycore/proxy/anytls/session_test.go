package anytls

import (
	"context"
	"io"
	"sync"
	"testing"

	"github.com/fearless743/fboard-node/internal/xraycore/common/buf"
	"github.com/fearless743/fboard-node/internal/xraycore/transport"
)

type stubLinkWriter struct {
	closed bool
}

func (w *stubLinkWriter) WriteMultiBuffer(buf.MultiBuffer) error { return nil }

func (w *stubLinkWriter) Close() error {
	w.closed = true
	return nil
}

type stubLinkReader struct {
	closed bool
}

func (r *stubLinkReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return nil, io.EOF
}

func (r *stubLinkReader) Close() error {
	r.closed = true
	return nil
}

// 模拟 Process defer 先清空 streams map 的场景：pumpDownlink 仍必须关闭
// 传入的 link，否则 closeTrackingWriter.onClose() 不触发，设备 refcount 泄漏。
func TestPumpDownlinkClosesLinkWhenStreamAlreadyRemoved(t *testing.T) {
	w := &stubLinkWriter{}
	r := &stubLinkReader{}
	st := &stream{link: &transport.Link{Writer: w, Reader: r}}

	streams := map[uint32]*stream{}
	var mu sync.Mutex
	var sent []byte
	sendFrame := func(cmd byte, sid uint32, data []byte) error {
		sent = append(sent, cmd)
		return nil
	}

	(&Server{}).pumpDownlink(context.Background(), 7, st, &streams, &mu, sendFrame)

	if !w.closed {
		t.Fatal("link.Writer was not closed when stream was already removed from map")
	}
	if !r.closed {
		t.Fatal("link.Reader was not closed when stream was already removed from map")
	}
	if len(streams) != 0 {
		t.Fatalf("streams map changed unexpectedly: %v", streams)
	}
	if len(sent) != 1 || sent[0] != cmdFIN {
		t.Fatalf("expected FIN frame, got %v", sent)
	}
}

// 同一 sid 已被新 stream 复用时，旧 pumpDownlink 结束时不得误删新 stream，
// 也不得关闭新 stream 的 link。
func TestPumpDownlinkDoesNotDeleteReusedStream(t *testing.T) {
	w := &stubLinkWriter{}
	r := &stubLinkReader{}
	st := &stream{link: &transport.Link{Writer: w, Reader: r}}

	otherW := &stubLinkWriter{}
	otherR := &stubLinkReader{}
	other := &stream{link: &transport.Link{Writer: otherW, Reader: otherR}}

	streams := map[uint32]*stream{7: other}
	var mu sync.Mutex
	sendFrame := func(cmd byte, sid uint32, data []byte) error { return nil }

	(&Server{}).pumpDownlink(context.Background(), 7, st, &streams, &mu, sendFrame)

	if streams[7] != other {
		t.Fatal("pumpDownlink deleted a newer stream that reused the same sid")
	}
	if !w.closed || !r.closed {
		t.Fatal("old stream link was not closed")
	}
	if otherW.closed || otherR.closed {
		t.Fatal("new stream link must not be closed by old pumpDownlink")
	}
}
