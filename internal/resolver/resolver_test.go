package resolver

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	d "golang.org/x/net/dns/dnsmessage"
)

func question(t *testing.T, name string, typ d.Type, id uint16) []byte {
	t.Helper()
	msg := d.Message{Header: d.Header{ID: id, RecursionDesired: true}, Questions: []d.Question{{Name: d.MustNewName(name), Type: typ, Class: d.ClassINET}}}
	b, e := msg.Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func decode(t *testing.T, b []byte) d.Message {
	t.Helper()
	var m d.Message
	if e := m.Unpack(b); e != nil {
		t.Fatal(e)
	}
	return m
}

func testSource(t *testing.T) (*Resolver, *atomic.Int64) {
	t.Helper()
	// Use the standard library's loopback test certificate with a DNS-framed TLS listener.
	https := httptest.NewTLSServer(nil)
	cfg := https.TLS.Clone()
	cfg.NextProtos = nil
	crt := https.Certificate()
	https.Close()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int64
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				var n [2]byte
				if _, e := io.ReadFull(conn, n[:]); e != nil {
					return
				}
				b := make([]byte, binary.BigEndian.Uint16(n[:]))
				if _, e := io.ReadFull(conn, b); e != nil {
					return
				}
				var m d.Message
				if m.Unpack(b) != nil {
					return
				}
				requests.Add(1)
				q := m.Questions[0]
				m.Response = true
				m.AuthenticData = true
				h := d.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 15}
				switch q.Name.String() {
				case "missing.test.", "empty.test.":
					if q.Name.String() == "missing.test." {
						m.RCode = d.RCodeNameError
					}
					h.Name = d.MustNewName("test.")
					h.Type = d.TypeSOA
					m.Authorities = []d.Resource{{Header: h, Body: &d.SOAResource{NS: d.MustNewName("ns.test."), MBox: d.MustNewName("admin.test."), MinTTL: 5}}}
				case "chain.test.":
					// Deliberately return the RRsets out of chain order.
					m.Answers = []d.Resource{aRR("end.test.", 17), aliasRR("mid.test.", "end.test.", 7), aliasRR("chain.test.", "mid.test.", 11), aRR("end.test.", 13)}
				case "absent-alias.test.", "empty-alias.test.":
					if q.Name.String() == "absent-alias.test." {
						m.RCode = d.RCodeNameError
					}
					m.Answers = []d.Resource{aliasRR(q.Name.String(), "terminal-"+q.Name.String(), 11)}
					h.Name = d.MustNewName("test.")
					h.Type = d.TypeSOA
					m.Authorities = []d.Resource{{Header: h, Body: &d.SOAResource{NS: d.MustNewName("ns.test."), MBox: d.MustNewName("admin.test."), MinTTL: 5}}}
				case "bad-nx.test.":
					m.RCode = d.RCodeNameError
					if q.Type == d.TypeCNAME {
						m.Answers = []d.Resource{aliasRR(q.Name.String(), "target.test.", 5)}
					} else {
						m.Answers = []d.Resource{aRR(q.Name.String(), 5)}
					}
				case "mismatch.test.":
					m.ID++
				default:
					m.Answers = []d.Resource{{Header: h, Body: &d.AResource{A: [4]byte{192, 0, 2, 1}}}}
				}
				b, e := m.Pack()
				if e != nil {
					return
				}
				conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
			}()
		}
	}()
	t.Cleanup(func() { l.Close() })
	r, err := New(l.Addr().String(), "127.0.0.1", path)
	if err != nil {
		t.Fatal(err)
	}
	return r, &requests
}

func TestPositive(t *testing.T) {
	r, n := testSource(t)
	now := time.Now()
	r.now = func() time.Time { return now }
	for i, tc := range []struct {
		age   time.Duration
		ttl   uint32
		calls int64
	}{{0, 15, 1}, {3 * time.Second, 12, 1}, {16 * time.Second, 15, 2}} {
		if i == 0 {
			now = time.Unix(0, 0)
		} else {
			now = time.Unix(0, 0).Add(tc.age)
		}
		name := "a.test."
		if i == 1 {
			name = "A.test."
		}
		m := decode(t, r.Handle(question(t, name, d.TypeA, uint16(i))))
		if m.RCode != d.RCodeSuccess || m.ID != uint16(i) || m.AuthenticData || m.Questions[0].Name.String() != name || len(m.Answers) != 1 || m.Answers[0].Header.TTL != tc.ttl || n.Load() != tc.calls {
			t.Fatalf("at step %d: %+v, calls %d", i, m, n.Load())
		}
	}
	r.Clear()
	r.Handle(question(t, "a.test.", d.TypeA, 3))
	if n.Load() != 3 {
		t.Fatal("clear retained cache")
	}
}

func TestNegative(t *testing.T) {
	r, n := testSource(t)
	now := time.Now()
	r.now = func() time.Time { return now }
	for _, typ := range []d.Type{d.TypeA, d.TypeAAAA} {
		m := decode(t, r.Handle(question(t, "missing.test.", typ, 15)))
		if m.RCode != d.RCodeNameError || m.Questions[0].Type != typ || len(m.Authorities) != 1 || m.Authorities[0].Header.TTL != 5 || n.Load() != 1 {
			t.Fatalf("name-wide NXDOMAIN: %+v", m)
		}
	}
	now = now.Add(5 * time.Second)
	r.Handle(question(t, "missing.test.", d.TypeAAAA, 3))
	for _, typ := range []d.Type{d.TypeA, d.TypeA, d.TypeAAAA} {
		r.Handle(question(t, "empty.test.", typ, 4))
	}
	if n.Load() != 4 {
		t.Fatalf("unexpected upstream count %d", n.Load())
	}
}
func TestFailClosed(t *testing.T) {
	r, n := testSource(t)
	if m := decode(t, r.Handle(question(t, "mismatch.test.", d.TypeA, 1))); m.RCode != d.RCodeServerFailure {
		t.Fatal(m)
	}
	r.config.ServerName = "other.invalid"
	if m := decode(t, r.Handle(question(t, "a.test.", d.TypeA, 2))); m.RCode != d.RCodeServerFailure || n.Load() != 1 {
		t.Fatal(m)
	}
	if r.Stats().Entries != 0 {
		t.Fatal(r.Stats())
	}
}
func TestInvalidAndUnsupported(t *testing.T) {
	r, n := testSource(t)
	if r.Handle([]byte{1}) != nil {
		t.Fatal("short response")
	}
	b := question(t, "example.test.", d.TypeA, 1)
	b[5] = 2
	if m := decode(t, r.Handle(b)); m.RCode != d.RCodeFormatError {
		t.Fatal(m)
	}
	if m := decode(t, r.Handle(question(t, "example.test.", 252, 1))); m.RCode != d.RCodeNotImplemented || n.Load() != 0 {
		t.Fatal(m)
	}
}

func TestEDNS(t *testing.T) {
	r, _ := testSource(t)
	req := decode(t, question(t, "a.test.", d.TypeA, 1))
	req.Additionals = []d.Resource{{Header: d.ResourceHeader{Name: d.MustNewName("."), Class: 4096, Type: d.TypeOPT}, Body: &d.OPTResource{}}}
	for i, src := range []string{"upstream", "cache", "policy"} {
		if i == 2 {
			req.Additionals[0].Header.TTL = 1 << 16
		}
		b, err := req.Pack()
		if err != nil {
			t.Fatal(err)
		}
		ans, source := r.HandleWithSource(b)
		m := decode(t, ans)
		if source != src || len(m.Additionals) != 1 || m.Additionals[0].Header.Class != 1232 || (i == 2 && m.Additionals[0].Header.TTL != 1<<24) {
			t.Fatal(source, m)
		}
	}
}

func TestCacheLimitAndClearInFlight(t *testing.T) {
	r, _ := testSource(t)
	msg := d.Message{Answers: []d.Resource{{Header: d.ResourceHeader{Class: d.ClassINET, Type: d.TypeA, TTL: 60}, Body: &d.AResource{}}}}
	first := key{}
	for i := 0; i <= maxEntries; i++ {
		name := fmt.Sprintf("n%d.test.", i)
		k := key{name, d.TypeA}
		if i == 0 {
			first = k
		}
		msg.Answers[0].Header.Name = d.MustNewName(name)
		r.remember(k, &msg, 0)
	}
	if len(r.records) != maxEntries || r.records[first] != nil {
		t.Fatal("cache eviction")
	}
	r.Clear()
	r.remember(key{msg.Answers[0].Header.Name.String(), d.TypeA}, &msg, 0)
	if len(r.records) != 0 {
		t.Fatal("in-flight lookup repopulated cleared cache")
	}
}

func TestAliasOwnership(t *testing.T) {
	q := d.Question{Name: d.MustNewName("a.test."), Type: d.TypeA, Class: d.ClassINET}
	alias := func(from, to string) d.Resource {
		return d.Resource{Header: d.ResourceHeader{Name: d.MustNewName(from), Class: q.Class, Type: d.TypeCNAME}, Body: &d.CNAMEResource{CNAME: d.MustNewName(to)}}
	}
	address := func(name string) d.Resource {
		return d.Resource{Header: d.ResourceHeader{Name: d.MustNewName(name), Type: q.Type, Class: q.Class}, Body: &d.AResource{}}
	}
	for _, tc := range []struct {
		answers []d.Resource
		want    bool
	}{
		{[]d.Resource{address("c.test."), alias("b.test.", "c.test."), alias("a.test.", "b.test.")}, true},
		{[]d.Resource{alias("a.test.", "b.test."), alias("b.test.", "a.test.")}, false},
		{[]d.Resource{alias("a.test.", "b.test."), address("unrelated.test.")}, false},
	} {
		if relatedAnswers(q, tc.answers) != tc.want {
			t.Fatal(tc)
		}
	}
}

func TestNoStorageForTransientResults(t *testing.T) {
	r, _ := testSource(t)
	k := key{"a.test.", d.TypeA}
	rr := d.Resource{Header: d.ResourceHeader{Name: d.MustNewName(k.name), Type: k.typ, Class: d.ClassINET}, Body: &d.AResource{}}
	for _, m := range []d.Message{
		{Answers: []d.Resource{rr}},
		{Header: d.Header{RCode: d.RCodeNameError}},
		{Header: d.Header{RCode: d.RCodeServerFailure}},
	} {
		r.remember(k, &m, 0)
	}
	if len(r.records) != 0 {
		t.Fatalf("cached %d transient results", len(r.records))
	}
}
