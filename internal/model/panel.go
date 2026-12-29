package model

import (
	"github.com/fearless743/fboard-node/internal/config"
	"github.com/fearless743/fboard-node/internal/panel"
)

func NodeSpecFromPanel(nc *panel.NodeConfig) *NodeSpec {
	if nc == nil {
		return nil
	}

	var certCfg *config.CertConfig
	if nc.CertConfig != nil {
		certCfg = &config.CertConfig{
			CertMode:    nc.CertConfig.CertMode,
			Domain:      nc.CertConfig.Domain,
			Email:       nc.CertConfig.Email,
			DNSProvider: nc.CertConfig.DNSProvider,
			DNSEnv:      nc.CertConfig.DNSEnv,
			HTTPPort:    nc.CertConfig.HTTPPort,
			CertFile:    nc.CertConfig.CertFile,
			KeyFile:     nc.CertConfig.KeyFile,
			CertContent: nc.CertConfig.CertContent,
			KeyContent:  nc.CertConfig.KeyContent,
		}
	}

	var multiplex *MultiplexConfig
	if nc.Multiplex != nil {
		multiplex = &MultiplexConfig{
			Enabled:        nc.Multiplex.Enabled,
			Protocol:       nc.Multiplex.Protocol,
			MaxConnections: nc.Multiplex.MaxConnections,
			MinStreams:     nc.Multiplex.MinStreams,
			MaxStreams:     nc.Multiplex.MaxStreams,
			Padding:        nc.Multiplex.Padding,
		}
		if nc.Multiplex.Brutal != nil {
			multiplex.Brutal = &BrutalConfig{
				Enabled:  nc.Multiplex.Brutal.Enabled,
				UpMbps:   nc.Multiplex.Brutal.UpMbps,
				DownMbps: nc.Multiplex.Brutal.DownMbps,
			}
		}
	}

	routes := make([]RouteRule, 0, len(nc.Routes))
	for _, route := range nc.Routes {
		routes = append(routes, RouteRule{
			ID:          route.ID,
			Match:       route.Match,
			Action:      route.Action,
			ActionValue: route.ActionValue,
		})
	}

	outbounds := make([]OutboundConfig, 0, len(nc.CustomOutbounds))
	for _, outbound := range nc.CustomOutbounds {
		outbounds = append(outbounds, OutboundConfig{
			Tag:      outbound.Tag,
			Protocol: outbound.Protocol,
			Settings: outbound.Settings,
			ProxyTag: outbound.ProxyTag,
		})
	}

	customRouteRules := make([]CustomRouteRule, 0, len(nc.CustomRouteRules))
	for _, rule := range nc.CustomRouteRules {
		customRouteRules = append(customRouteRules, CustomRouteRule{
			Name:     rule.Name,
			Disabled: rule.Disabled,
			Match: RouteMatch{
				Domains:        rule.Match.Domains,
				DomainSuffixes: rule.Match.DomainSuffixes,
				IPCIDRs:        rule.Match.IPCIDRs,
				Ports:          rule.Match.Ports,
				Networks:       rule.Match.Networks,
				SourceCIDRs:    rule.Match.SourceCIDRs,
				SourcePorts:    rule.Match.SourcePorts,
			},
			Action: RouteAction{
				Type:   rule.Action.Type,
				Target: rule.Action.Target,
			},
		})
	}

	return &NodeSpec{
		Protocol:                       nc.Protocol,
		ListenIP:                       nc.ListenIP,
		ServerPort:                     nc.ServerPort,
		Network:                        nc.Network,
		NetworkSettings:                nc.NetworkSettings,
		Routes:                         routes,
		KernelLogLevel:                 nc.KernelLogLevel,
		CustomOutbounds:                outbounds,
		CustomRoutes:                   nc.CustomRoutes,
		CustomRouteRules:               customRouteRules,
		CertConfig:                     certCfg,
		AutoTLS:                        nc.AutoTLS,
		Domain:                         nc.Domain,
		Cipher:                         nc.Cipher,
		Plugin:                         nc.Plugin,
		PluginOpt:                      nc.PluginOpt,
		ServerKey:                      nc.ServerKey,
		TLS:                            nc.TLS,
		Flow:                           nc.Flow,
		Decryption:                     nc.Decryption,
		TLSSettings:                    nc.TLSSettings,
		Host:                           nc.Host,
		ServerName:                     nc.ServerName,
		Version:                        nc.Version,
		UpMbps:                         nc.UpMbps,
		DownMbps:                       nc.DownMbps,
		Obfs:                           nc.Obfs,
		ObfsPassword:                   nc.ObfsPassword,
		ListenPorts:                    nc.ListenPorts,
		Realm:                          nc.Realm,
		RealmInsecure:                  nc.RealmInsecure,
		CongestionControl:              nc.CongestionControl,
		PaddingScheme:                  string(nc.PaddingScheme),
		Transport:                      nc.Transport,
		TrafficPattern:                 nc.TrafficPattern,
		Multiplexing:                   nc.Multiplexing,
		JLSUpstream:                    nc.JLSUpstream,
		ZeroRTT:                        nc.ZeroRTT,
		ALPN:                           cloneStringSlice(nc.ALPN),
		SudokuConfig:                   sudokuConfigFromPanel(nc.SudokuConfig),
		TrustTunnelHostname:            nc.TrustTunnelHostname,
		TrustTunnelUpstreamProtocol:    nc.TrustTunnelUpstreamProtocol,
		TrustTunnelCustomSNI:           nc.TrustTunnelCustomSNI,
		TrustTunnelHasIPv6:             nc.TrustTunnelHasIPv6,
		TrustTunnelAntiDPI:             nc.TrustTunnelAntiDPI,
		TrustTunnelClientRandomPrefix:  nc.TrustTunnelClientRandomPrefix,
		TrustTunnelClientRandomAuthKey: nc.TrustTunnelClientRandomAuthKey,
		TrustTunnelDNSUpstreams:        cloneStringSlice(nc.TrustTunnelDNSUpstreams),
		TrustTunnelSkipVerification:    nc.TrustTunnelSkipVerification,
		MasqueAddresses:                cloneStringSlice(nc.MasqueAddresses),
		MasqueAdvertiseRoutes:          cloneStringSlice(nc.MasqueAdvertiseRoutes),
		MasquePath:                     nc.MasquePath,
		MasqueMTU:                      nc.MasqueMTU,
		MasqueServerName:               nc.MasqueServerName,
		MasqueAllowInsecure:            nc.MasqueAllowInsecure,
		MasqueEndpointPrivateKey:       nc.MasqueEndpointPrivateKey,
		SnellVersion:                   nc.SnellVersion,
		SnellPSK:                       nc.SnellPSK,
		SnellObfs:                      nc.SnellObfs,
		SnellV6Mode:                    nc.SnellV6Mode,
		TsubasaMode:                    nc.TsubasaMode,
		TsubasaUpstream:                nc.TsubasaUpstream,
		TsubasaTransport:               nc.TsubasaTransport,
		TsubasaMTU:                     nc.TsubasaMTU,
		TsubasaWindow:                  nc.TsubasaWindow,
		TsubasaPolicy:                  nc.TsubasaPolicy,
		TsubasaObfs:                    nc.TsubasaObfs,
		TsubasaObfsPrefix:              nc.TsubasaObfsPrefix,
		TsubasaLook:                    nc.TsubasaLook,
		TsubasaLookSite:                nc.TsubasaLookSite,
		TsubasaFEC:                     nc.TsubasaFEC,
		TsubasaFECGen:                  nc.TsubasaFECGen,
		TsubasaFECMin:                  nc.TsubasaFECMin,
		TsubasaFECTarget:               nc.TsubasaFECTarget,
		TsubasaHARQ:                    nc.TsubasaHARQ,
		TsubasaCC:                      nc.TsubasaCC,
		TsubasaCCCompete:               nc.TsubasaCCCompete,
		TsubasaReorder:                 nc.TsubasaReorder,
		TsubasaIdleSecs:                nc.TsubasaIdleSecs,
		TsubasaWorkers:                 nc.TsubasaWorkers,
		TsubasaTunName:                 nc.TsubasaTunName,
		TsubasaTunAddr:                 nc.TsubasaTunAddr,
		TsubasaTunMTU:                  nc.TsubasaTunMTU,
		TsubasaGateway:                 nc.TsubasaGateway,
		TsubasaMulti:                   nc.TsubasaMulti,
		TsubasaClientToClient:          nc.TsubasaClientToClient,
		Multiplex:                      multiplex,
		AcceptProxyProtocol:            nc.AcceptProxyProtocol,
	}
}

func NodeSpecFromPanelValidated(nc *panel.NodeConfig, kcfg config.KernelConfig) (*NodeSpec, error) {
	spec := NodeSpecFromPanel(nc)
	if err := ValidateNodeSpec(spec, kcfg); err != nil {
		return nil, err
	}
	return spec, nil
}

func sudokuConfigFromPanel(sc *panel.SudokuConfig) *SudokuConfig {
	if sc == nil {
		return nil
	}
	return &SudokuConfig{
		AEADMethod:         sc.AEADMethod,
		PaddingMin:         sc.PaddingMin,
		PaddingMax:         sc.PaddingMax,
		TableType:          sc.TableType,
		HandshakeTimeout:   sc.HandshakeTimeout,
		EnablePureDownlink: sc.EnablePureDownlink,
		CustomTable:        sc.CustomTable,
		CustomTables:       cloneStringSlice(sc.CustomTables),
		DisableHTTPMask:    sc.DisableHTTPMask,
		HTTPMaskMode:       sc.HTTPMaskMode,
		HTTPMaskTLS:        sc.HTTPMaskTLS,
		HTTPMaskHost:       sc.HTTPMaskHost,
		PathRoot:           sc.PathRoot,
		Fallback:           sc.Fallback,
		Multiplex:          sc.Multiplex,
	}
}

func UserSpecsFromPanel(users []panel.User) []UserSpec {
	if users == nil {
		return nil
	}
	out := make([]UserSpec, 0, len(users))
	for _, user := range users {
		out = append(out, UserSpec{ID: user.ID, UUID: user.UUID, SpeedLimit: user.SpeedLimit, DeviceLimit: user.DeviceLimit})
	}
	return out
}

func (n *NodeSpec) ToPanel() *panel.NodeConfig {
	if n == nil {
		return nil
	}

	var certCfg *panel.CertConfig
	if n.CertConfig != nil {
		certCfg = &panel.CertConfig{
			CertMode:    n.CertConfig.CertMode,
			Domain:      n.CertConfig.Domain,
			Email:       n.CertConfig.Email,
			DNSProvider: n.CertConfig.DNSProvider,
			DNSEnv:      n.CertConfig.DNSEnv,
			HTTPPort:    n.CertConfig.HTTPPort,
			CertFile:    n.CertConfig.CertFile,
			KeyFile:     n.CertConfig.KeyFile,
			CertContent: n.CertConfig.CertContent,
			KeyContent:  n.CertConfig.KeyContent,
		}
	}

	var multiplex *panel.MultiplexConfig
	if n.Multiplex != nil {
		multiplex = &panel.MultiplexConfig{
			Enabled:        n.Multiplex.Enabled,
			Protocol:       n.Multiplex.Protocol,
			MaxConnections: n.Multiplex.MaxConnections,
			MinStreams:     n.Multiplex.MinStreams,
			MaxStreams:     n.Multiplex.MaxStreams,
			Padding:        n.Multiplex.Padding,
		}
		if n.Multiplex.Brutal != nil {
			multiplex.Brutal = &panel.BrutalConfig{
				Enabled:  n.Multiplex.Brutal.Enabled,
				UpMbps:   n.Multiplex.Brutal.UpMbps,
				DownMbps: n.Multiplex.Brutal.DownMbps,
			}
		}
	}

	routes := make([]panel.RouteRule, 0, len(n.Routes))
	for _, route := range n.Routes {
		routes = append(routes, panel.RouteRule{
			ID:          route.ID,
			Match:       cloneStringSlice(route.Match),
			Action:      route.Action,
			ActionValue: route.ActionValue,
		})
	}

	outbounds := make([]panel.OutboundConfig, 0, len(n.CustomOutbounds))
	for _, outbound := range n.CustomOutbounds {
		outbounds = append(outbounds, panel.OutboundConfig{
			Tag:      outbound.Tag,
			Protocol: outbound.Protocol,
			Settings: cloneAnyMap(outbound.Settings),
			ProxyTag: outbound.ProxyTag,
		})
	}

	customRouteRules := make([]panel.CustomRouteRule, 0, len(n.CustomRouteRules))
	for _, rule := range n.CustomRouteRules {
		customRouteRules = append(customRouteRules, panel.CustomRouteRule{
			Name:     rule.Name,
			Disabled: rule.Disabled,
			Match: panel.RouteMatch{
				Domains:        cloneStringSlice(rule.Match.Domains),
				DomainSuffixes: cloneStringSlice(rule.Match.DomainSuffixes),
				IPCIDRs:        cloneStringSlice(rule.Match.IPCIDRs),
				Ports:          cloneStringSlice(rule.Match.Ports),
				Networks:       cloneStringSlice(rule.Match.Networks),
				SourceCIDRs:    cloneStringSlice(rule.Match.SourceCIDRs),
				SourcePorts:    cloneStringSlice(rule.Match.SourcePorts),
			},
			Action: panel.RouteAction{
				Type:   rule.Action.Type,
				Target: rule.Action.Target,
			},
		})
	}

	return &panel.NodeConfig{
		Protocol:                       n.Protocol,
		ListenIP:                       n.ListenIP,
		ServerPort:                     n.ServerPort,
		Network:                        n.Network,
		NetworkSettings:                cloneAnyMap(n.NetworkSettings),
		Routes:                         routes,
		KernelLogLevel:                 n.KernelLogLevel,
		CustomOutbounds:                outbounds,
		CustomRoutes:                   cloneMapSlice(n.CustomRoutes),
		CustomRouteRules:               customRouteRules,
		CertConfig:                     certCfg,
		AutoTLS:                        n.AutoTLS,
		Domain:                         n.Domain,
		Cipher:                         n.Cipher,
		Plugin:                         n.Plugin,
		PluginOpt:                      n.PluginOpt,
		ServerKey:                      n.ServerKey,
		TLS:                            n.TLS,
		Flow:                           n.Flow,
		Decryption:                     n.Decryption,
		TLSSettings:                    cloneAnyMap(n.TLSSettings),
		Host:                           n.Host,
		ServerName:                     n.ServerName,
		Version:                        n.Version,
		UpMbps:                         n.UpMbps,
		DownMbps:                       n.DownMbps,
		Obfs:                           n.Obfs,
		ObfsPassword:                   n.ObfsPassword,
		ListenPorts:                    n.ListenPorts,
		Realm:                          n.Realm,
		RealmInsecure:                  n.RealmInsecure,
		CongestionControl:              n.CongestionControl,
		PaddingScheme:                  panel.StringOrArray(n.PaddingScheme),
		Transport:                      n.Transport,
		TrafficPattern:                 n.TrafficPattern,
		Multiplexing:                   n.Multiplexing,
		JLSUpstream:                    n.JLSUpstream,
		ZeroRTT:                        n.ZeroRTT,
		ALPN:                           cloneStringSlice(n.ALPN),
		SudokuConfig:                   sudokuConfigToPanel(n.SudokuConfig),
		TrustTunnelHostname:            n.TrustTunnelHostname,
		TrustTunnelUpstreamProtocol:    n.TrustTunnelUpstreamProtocol,
		TrustTunnelCustomSNI:           n.TrustTunnelCustomSNI,
		TrustTunnelHasIPv6:             n.TrustTunnelHasIPv6,
		TrustTunnelAntiDPI:             n.TrustTunnelAntiDPI,
		TrustTunnelClientRandomPrefix:  n.TrustTunnelClientRandomPrefix,
		TrustTunnelClientRandomAuthKey: n.TrustTunnelClientRandomAuthKey,
		TrustTunnelDNSUpstreams:        cloneStringSlice(n.TrustTunnelDNSUpstreams),
		TrustTunnelSkipVerification:    n.TrustTunnelSkipVerification,
		MasqueAddresses:                cloneStringSlice(n.MasqueAddresses),
		MasqueAdvertiseRoutes:          cloneStringSlice(n.MasqueAdvertiseRoutes),
		MasquePath:                     n.MasquePath,
		MasqueMTU:                      n.MasqueMTU,
		MasqueServerName:               n.MasqueServerName,
		MasqueAllowInsecure:            n.MasqueAllowInsecure,
		MasqueEndpointPrivateKey:       n.MasqueEndpointPrivateKey,
		SnellVersion:                   n.SnellVersion,
		SnellPSK:                       n.SnellPSK,
		SnellObfs:                      n.SnellObfs,
		SnellV6Mode:                    n.SnellV6Mode,
		TsubasaMode:                    n.TsubasaMode,
		TsubasaUpstream:                n.TsubasaUpstream,
		TsubasaTransport:               n.TsubasaTransport,
		TsubasaMTU:                     n.TsubasaMTU,
		TsubasaWindow:                  n.TsubasaWindow,
		TsubasaPolicy:                  n.TsubasaPolicy,
		TsubasaObfs:                    n.TsubasaObfs,
		TsubasaObfsPrefix:              n.TsubasaObfsPrefix,
		TsubasaLook:                    n.TsubasaLook,
		TsubasaLookSite:                n.TsubasaLookSite,
		TsubasaFEC:                     n.TsubasaFEC,
		TsubasaFECGen:                  n.TsubasaFECGen,
		TsubasaFECMin:                  n.TsubasaFECMin,
		TsubasaFECTarget:               n.TsubasaFECTarget,
		TsubasaHARQ:                    n.TsubasaHARQ,
		TsubasaCC:                      n.TsubasaCC,
		TsubasaCCCompete:               n.TsubasaCCCompete,
		TsubasaReorder:                 n.TsubasaReorder,
		TsubasaIdleSecs:                n.TsubasaIdleSecs,
		TsubasaWorkers:                 n.TsubasaWorkers,
		TsubasaTunName:                 n.TsubasaTunName,
		TsubasaTunAddr:                 n.TsubasaTunAddr,
		TsubasaTunMTU:                  n.TsubasaTunMTU,
		TsubasaGateway:                 n.TsubasaGateway,
		TsubasaMulti:                   n.TsubasaMulti,
		TsubasaClientToClient:          n.TsubasaClientToClient,
		Multiplex:                      multiplex,
		AcceptProxyProtocol:            n.AcceptProxyProtocol,
	}
}

func sudokuConfigToPanel(sc *SudokuConfig) *panel.SudokuConfig {
	if sc == nil {
		return nil
	}
	return &panel.SudokuConfig{
		AEADMethod:         sc.AEADMethod,
		PaddingMin:         sc.PaddingMin,
		PaddingMax:         sc.PaddingMax,
		TableType:          sc.TableType,
		HandshakeTimeout:   sc.HandshakeTimeout,
		EnablePureDownlink: sc.EnablePureDownlink,
		CustomTable:        sc.CustomTable,
		CustomTables:       cloneStringSlice(sc.CustomTables),
		DisableHTTPMask:    sc.DisableHTTPMask,
		HTTPMaskMode:       sc.HTTPMaskMode,
		HTTPMaskTLS:        sc.HTTPMaskTLS,
		HTTPMaskHost:       sc.HTTPMaskHost,
		PathRoot:           sc.PathRoot,
		Fallback:           sc.Fallback,
		Multiplex:          sc.Multiplex,
	}
}
