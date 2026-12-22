package conf

import (
	"encoding/json"

	xerrors "github.com/fearless743/fboard-node/internal/xraycore/common/errors"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp"
	"google.golang.org/protobuf/proto"
)

// FakeTCPConfig accepts an arbitrary JSON object (the kcp-over-tcp settings
// schema: psk, cipher, tls, kcp, ...) and passes it through to the transport.
type FakeTCPConfig struct {
	Raw json.RawMessage
}

// UnmarshalJSON validates that the settings value is a JSON object.
func (c *FakeTCPConfig) UnmarshalJSON(data []byte) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return xerrors.New("faketcpSettings must be a JSON object").Base(err)
	}
	c.Raw = append(c.Raw[:0], data...)
	return nil
}

// Build implements Buildable.
func (c *FakeTCPConfig) Build() (proto.Message, error) {
	raw := c.Raw
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	return &faketcp.Config{SettingsJson: string(raw)}, nil
}
