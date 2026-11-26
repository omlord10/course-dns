package main

import (
	"bytes"
	"context"
	"coursework/dns/internal/resolver"
	"encoding/binary"
	d "golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fixture struct{}

func (fixture) Clear()                     {}
func (fixture) Stats() resolver.Statistics { return resolver.Statistics{} }
func (fixture) HandleWithSource(packet []byte) ([]byte, string) {
	var msg d.Message
	if msg.Unpack(packet) != nil {
		return nil, "policy"
	}
	msg.Response = true
	q := msg.Questions[0]
	msg.Answers = []d.Resource{{Header: d.ResourceHeader{Name: q.Name, Type: d.TypeTXT, Class: d.ClassINET, TTL: 30}, Body: &d.TXTResource{TXT: []string{strings.Repeat("a", 240), strings.Repeat("b", 240), strings.Repeat("c", 150)}}}}
	response, _ := msg.Pack()
	return response, "upstream"
}
func TestACL(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "127.0.0.1/7", "10.0.0.1/7", "::/0", "fc00::/6", ""} {
		if _, e := parseACL(s); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
	acl, e := parseACL("10.0.0.0/8,::1/128")
	if e != nil {
		t.Fatal(e)
	}
	s := server{acl: acl}
	if !s.allowed(netip.MustParseAddr("10.4.2.1")) || s.allowed(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("client selection")
	}
}
func TestClientBudget(t *testing.T) {
	s := server{byIP: make(map[netip.Addr]int)}
	ip := netip.MustParseAddr("127.0.0.1")
	for range 64 {
		if !s.budget(ip) {
			t.Fatal("early denial")
		}
	}
	if s.budget(ip) {
		t.Fatal("limit not enforced")
	}
	s.window = s.window.Add(-time.Second)
	if !s.budget(ip) {
		t.Fatal("window did not reset")
	}
}
func TestListenerFallbackAndMultipleFrames(t *testing.T) {
	acl, _ := parseACL("127.0.0.1/32")
	s, err := openServer(netip.MustParseAddrPort("127.0.0.1:0"), acl, fixture{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	})
	msg := d.Message{Header: d.Header{ID: 17}, Questions: []d.Question{{Name: d.MustNewName("some.test."), Type: d.TypeTXT, Class: d.ClassINET}}}
	q, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.Dial("udp", s.tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = udp.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := udp.Read(buf)
	var answer d.Message
	if err != nil || answer.Unpack(buf[:n]) != nil || !answer.Truncated || len(answer.Questions) != 1 {
		t.Fatal("missing UDP fallback", err)
	}
	msg.Additionals = []d.Resource{{Header: d.ResourceHeader{Name: d.MustNewName("."), Type: d.TypeOPT, Class: d.Class(512)}, Body: &d.OPTResource{}}}
	ednsQuery, e := msg.Pack()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := udp.Write(ednsQuery); e != nil {
		t.Fatal(e)
	}
	n, err = udp.Read(buf)
	if err != nil || answer.Unpack(buf[:n]) != nil || !answer.Truncated || len(answer.Additionals) != 1 || answer.Additionals[0].Header.Type != d.TypeOPT {
		t.Fatal("truncated response lacks OPT", err)
	}
	tcp, err := net.Dial("tcp", s.tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(2 * time.Second))
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	framed = append(framed, q...)
	for range 2 {
		for _, part := range [][]byte{framed[:1], framed[1:6], framed[6:]} {
			if _, err = tcp.Write(part); err != nil {
				t.Fatal(err)
			}
		}
		var length [2]byte
		if _, err = io.ReadFull(tcp, length[:]); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err = io.ReadFull(tcp, resp); err != nil {
			t.Fatal(err)
		}
		if answer.Unpack(resp) != nil || len(answer.Answers) != 1 || answer.Truncated {
			t.Fatal("TCP fallback incomplete")
		}
	}
	var out bytes.Buffer
	panelCtx, quit := context.WithCancel(ctx)
	dashboard(panelCtx, s, strings.NewReader(":r\n:c\n:q\n"), &out, quit)
	if !strings.Contains(out.String(), "some.test.") || !strings.Contains(out.String(), "Кэш очищен") {
		t.Fatal("dashboard history or clear missing")
	}
}
