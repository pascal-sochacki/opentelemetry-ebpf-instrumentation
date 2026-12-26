// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package xdp provides DNS message parsing functionality for the XDP-based DNS response tracker.
package xdp // import "go.opentelemetry.io/obi/pkg/internal/rdns/ebpf/xdp"

import (
	"errors"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"go.opentelemetry.io/obi/pkg/internal/rdns/store"
)

func parseDNSMessage(rawData []byte) *store.DNSEntry {
	var p dnsmessage.Parser
	if _, err := p.Start(rawData); err != nil {
		return nil
	}

	var host string
	// SkipAllQuestions would not validate compression pointers in later questions.
	for {
		q, err := p.Question()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil || q.Name.Length <= 1 {
			return nil
		}
		if host == "" {
			host = strings.TrimSuffix(q.Name.String(), ".")
		}
	}
	if host == "" {
		return nil
	}

	var ips []string
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil
		}
		if h.Type != dnsmessage.TypeA {
			if err := p.SkipAnswer(); err != nil {
				return nil
			}
			continue
		}
		if h.Length != net.IPv4len {
			return nil
		}
		a, err := p.AResource()
		if err != nil {
			return nil
		}
		ips = append(ips, net.IP(a.A[:]).String())
	}
	if len(ips) == 0 {
		return nil
	}
	return &store.DNSEntry{HostName: host, IPs: ips}
}
