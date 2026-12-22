package anytls

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/common"
	"github.com/fearless743/fboard-node/internal/xraycore/common/buf"
	"github.com/fearless743/fboard-node/internal/xraycore/common/errors"
	xnet "github.com/fearless743/fboard-node/internal/xraycore/common/net"
	"github.com/fearless743/fboard-node/internal/xraycore/common/protocol"
	"github.com/fearless743/fboard-node/internal/xraycore/common/session"
	"github.com/fearless743/fboard-node/internal/xraycore/core"
	"github.com/fearless743/fboard-node/internal/xraycore/features/policy"
	"github.com/fearless743/fboard-node/internal/xraycore/features/routing"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/stat"
)

// 常量定义在 frame.go 中

// anytlsIdleReadTimeout 是 anytls 入站连接的空闲读超时。
// 协议兼容：不改变 anytls 帧格式与心跳语义，标准客户端会按协议发送
// cmdHeartRequest（收到任意帧都会刷新 deadline）；只有失联的半开连接
// （无 FIN/RST、无心跳）会在超时后被关闭，从而释放 stream 与设备计数。
const anytlsIdleReadTimeout = 300 * time.Second

type Server struct {
	policyManager policy.Manager
	// lock-free read via atomic snapshot; writers use wmu and COW
	store atomic.Value // *userStoreSnapshot
	wmu   sync.Mutex
	// coalesced updates
	pendingAdds    map[string]*protocol.MemoryUser
	pendingRemoves map[string]struct{}
	pendingMu      sync.Mutex
	updateCh       chan struct{}
	stopCh         chan struct{}
	debounce       time.Duration
	paddingScheme  string
}

func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	v := core.MustFromContext(ctx)
	s := &Server{
		policyManager:  v.GetFeature(policy.ManagerType()).(policy.Manager),
		updateCh:       make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
		debounce:       200 * time.Millisecond,
		pendingAdds:    make(map[string]*protocol.MemoryUser),
		pendingRemoves: make(map[string]struct{}),
		paddingScheme:  config.PaddingScheme,
	}
	users := make(map[[32]byte]*protocol.MemoryUser)
	emailIndex := make(map[string][32]byte)
	for _, u := range config.Users {
		mu, err := u.ToMemoryUser()
		if err != nil {
			return nil, errors.New("anytls: bad user").Base(err)
		}
		acc, ok := mu.Account.(*MemoryAccount)
		if !ok {
			return nil, errors.New("anytls: user account type")
		}
		sum := sha256.Sum256([]byte(acc.Password))
		users[sum] = mu
		emailIndex[mu.Email] = sum
	}
	s.store.Store(&userStoreSnapshot{users: users, emailIndex: emailIndex})
	// start updater loop
	go s.userUpdaterLoop()
	return s, nil
}

func (s *Server) Network() []xnet.Network {
	return []xnet.Network{xnet.Network_TCP, xnet.Network_UNIX}
}

func (s *Server) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	sessPol := s.policyManager.ForLevel(0)
	_ = conn.SetReadDeadline(time.Now().Add(sessPol.Timeouts.Handshake))

	br := &buf.BufferedReader{Reader: buf.NewReader(conn)}
	// auth header: 32B sha256(password) + 2B padlen
	h := make([]byte, 34)
	if _, err := io.ReadFull(br, h); err != nil {
		return errors.New("anytls: read auth").Base(err)
	}
	var sum [32]byte
	copy(sum[:], h[:32])
	snap := s.loadStore()
	user := snap.users[sum]
	if user == nil {
		return errors.New("anytls: invalid user")
	}
	padlen := binary.BigEndian.Uint16(h[32:34])
	// padlen 为 uint16，天然上限 64KB(65535)，此处保留该上限不再放宽。
	// 单连接内存上限说明：本分支一次性分配 padlen 字节做填充丢弃，
	// 单连接最多持有 64KB padding 缓冲，随读完即释放，不跨连接累积。
	if padlen > 0 {
		if _, err := io.ReadFull(br, make([]byte, padlen)); err != nil {
			return errors.New("anytls: read padding0").Base(err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(anytlsIdleReadTimeout))

	inb := session.InboundFromContext(ctx)
	inb.Name = protocolName
	inb.User = user
	inb.CanSpliceCopy = 3

	bw := buf.NewBufferedWriter(buf.NewWriter(conn))
	// serialize all writes to the underlying connection
	var writeMu sync.Mutex
	streams := make(map[uint32]*stream)
	var smu sync.Mutex

	// 清理所有残留 stream，确保 closeTrackingWriter.onClose() 触发，
	// 从而正确递减 dispatcher 的 IP refcount，防止在线人数虚高。
	defer func() {
		smu.Lock()
		// 先收集再清空：直接清空后遍历 streams 将是空循环，
		// closeTrackingWriter.onClose() 不会触发，refcount 泄漏。
		leftover := make([]*stream, 0, len(streams))
		for sid, st := range streams {
			delete(streams, sid)
			leftover = append(leftover, st)
		}
		smu.Unlock()
		// 锁外关闭：Close 可能与 pumpDownlink 的 defer 抢 smu，
		// 且 onClose 内部会回调 dispatcher。
		for _, st := range leftover {
			if st != nil && st.link != nil {
				common.Close(st.link.Writer)
				common.Close(st.link.Reader)
			}
		}
	}()

	// Frame operations
	fr := newFrameReader(br, ctx)
	fw := newFrameWriter(bw)

	sendFrame := func(cmd byte, sid uint32, data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if err := fw.write(cmd, sid, data); err != nil {
			return err
		}
		return fw.flush()
	}

	// settings handshake: expect cmdSettings first
	var clientVersion int = 1
	var clientPaddingMD5 string
	for {
		c, _, data, err := fr.read()
		if err != nil {
			return err
		}
		if c == cmdWaste {
			continue
		}
		if c != cmdSettings {
			return errors.New("anytls: expect settings first")
		}
		// parse settings key=value per line
		if len(data) > 0 {
			lines := strings.Split(string(data), "\n")
			for _, line := range lines {
				if line == "" {
					continue
				}
				kv := strings.SplitN(line, "=", 2)
				if len(kv) != 2 {
					continue
				}
				k := kv[0]
				v := kv[1]
				switch k {
				case "v":
					if v == "2" {
						clientVersion = 2
					}
				case "padding-md5":
					clientPaddingMD5 = strings.ToLower(v)
				}
			}
		}
		// For v>=2 client, send server settings v=2
		if clientVersion >= 2 {
			if err := sendFrame(cmdServerSettings, 0, []byte("v=2")); err != nil {
				return err
			}
		}
		// If server has paddingScheme and md5 mismatches, request update
		if s.paddingScheme != "" && clientPaddingMD5 != "" {
			sum := md5.Sum([]byte(s.paddingScheme))
			localMD5 := strings.ToLower(hex.EncodeToString(sum[:]))
			if localMD5 != clientPaddingMD5 {
				if err := sendFrame(cmdUpdatePaddingScheme, 0, []byte(s.paddingScheme)); err != nil {
					return err
				}
			}
		}
		break
	}

	for {
		// 每帧刷新读 deadline：客户端断网后服务端不会无限阻塞在 read 上。
		_ = conn.SetReadDeadline(time.Now().Add(anytlsIdleReadTimeout))
		cmd, sid, body, err := fr.read()
		if err != nil {
			return err
		}

		switch cmd {
		case cmdWaste:
			continue
		case cmdHeartRequest:
			if err := sendFrame(cmdHeartResponse, 0, nil); err != nil {
				return err
			}
		case cmdSYN:
			if err := s.handleSYN(ctx, sid, body, &streams, &smu, dispatcher, sendFrame); err != nil {
				return err
			}
		case cmdPSH:
			if err := s.handlePSH(ctx, sid, body, &streams, &smu, dispatcher, sendFrame); err != nil {
				return err
			}
		case cmdFIN:
			s.handleFIN(ctx, sid, &streams, &smu, bw)
		default:
			// 单连接速率说明：未知 cmd 直接记日志并断开连接，
			// 恶意对端无法用非法帧堆积消耗资源；如需更细粒度限速
			// 可在此对未知 cmd 计数后按阈值断开，当前直接断开已是最严策略。
			errors.LogWarning(ctx, "anytls: unknown cmd=", cmd, " streamId=", sid)
			return errors.New("anytls: unknown cmd")
		}
	}
}
