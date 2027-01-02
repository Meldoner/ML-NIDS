package main

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type flowKey struct {
	src, dst     netip.Addr
	sport, dport uint16
	protocol     string
}

// No bytes from the capture buffer survive a call to decode.
type packet struct {
	flowKey
	at      int64
	payload uint32
	flags   uint16
}

var (
	errNonIPv4   = errors.New("not IPv4")
	errFragment  = errors.New("fragmented IPv4")
	errMalformed = errors.New("incomplete or malformed frame")
)

const (
	fin uint16 = 1 << iota
	syn
	rst
	psh
	ack
	urg
)

// A snapshot may omit payload. Require the complete headers and verify that
// the declared IP datagram would fit on the wire, excluding Ethernet padding.
func decode(data []byte, wire int) (packet, error) {
	var p packet
	if wire < len(data) {
		return p, errMalformed
	}
	var eth layers.Ethernet
	if err := eth.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err != nil {
		return p, errMalformed
	}
	kind, body := eth.EthernetType, eth.Payload
	for kind == layers.EthernetTypeDot1Q || kind == layers.EthernetTypeQinQ {
		var tag layers.Dot1Q
		if err := tag.DecodeFromBytes(body, gopacket.NilDecodeFeedback); err != nil {
			return p, errMalformed
		}
		kind, body = tag.Type, tag.Payload
	}
	if kind != layers.EthernetTypeIPv4 {
		return p, errNonIPv4
	}
	var ip layers.IPv4
	if err := ip.DecodeFromBytes(body, gopacket.NilDecodeFeedback); err != nil ||
		ip.Version != 4 || int(ip.Length) > wire-(len(data)-len(body)) || len(ip.Payload) > 65535 {
		return p, errMalformed
	}
	size := len(ip.Payload)
	if wire > len(data) {
		// With IPv4 length zero (offload) only the full buffer gives the size.
		if binary.BigEndian.Uint16(body[2:4]) == 0 {
			return p, errMalformed
		}
		size = int(ip.Length) - len(ip.Contents)
	}
	if ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0 {
		return p, errFragment
	}
	p.src = netip.AddrFrom4([4]byte(ip.SrcIP))
	p.dst = netip.AddrFrom4([4]byte(ip.DstIP))
	switch ip.Protocol {
	case layers.IPProtocolTCP:
		var tcp layers.TCP
		if err := tcp.DecodeFromBytes(ip.Payload, gopacket.NilDecodeFeedback); err != nil {
			return p, errMalformed
		}
		p.protocol = "TCP"
		p.sport, p.dport = uint16(tcp.SrcPort), uint16(tcp.DstPort)
		p.payload = uint32(size - len(tcp.Contents))
		p.flags = binary.BigEndian.Uint16(tcp.Contents[12:14]) & 0x1ff // NS through FIN
	case layers.IPProtocolUDP:
		var udp layers.UDP
		if err := udp.DecodeFromBytes(ip.Payload, gopacket.NilDecodeFeedback); err != nil ||
			udp.Length == 0 || int(udp.Length) > size {
			return p, errMalformed
		}
		p.protocol = "UDP"
		p.sport, p.dport = uint16(udp.SrcPort), uint16(udp.DstPort)
		p.payload = uint32(udp.Length) - 8
	case layers.IPProtocolICMPv4:
		var icmp layers.ICMPv4
		if err := icmp.DecodeFromBytes(ip.Payload, gopacket.NilDecodeFeedback); err != nil {
			return p, errMalformed
		}
		p.protocol = "ICMP"
		p.payload = uint32(size - len(icmp.Contents))
	default:
		p.protocol = "OTHER"
	}
	return p, nil
}
