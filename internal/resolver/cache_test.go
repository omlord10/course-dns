package resolver

import (
	d "golang.org/x/net/dns/dnsmessage"
	"testing"
	"time"
)

func aliasRR(from, to string, ttl uint32) d.Resource {
	return d.Resource{Header: d.ResourceHeader{Name: d.MustNewName(from), Type: d.TypeCNAME, Class: d.ClassINET, TTL: ttl}, Body: &d.CNAMEResource{CNAME: d.MustNewName(to)}}
}
func aRR(owner string, ttl uint32) d.Resource {
	return d.Resource{Header: d.ResourceHeader{Name: d.MustNewName(owner), Type: d.TypeA, Class: d.ClassINET, TTL: ttl}, Body: &d.AResource{A: [4]byte{192, 0, 2, 1}}}
}

func TestChainReassemblyAndIndependentExpiry(t *testing.T) {
	r, calls := testSource(t)
	now := time.Unix(0, 0)
	r.now = func() time.Time { return now }
	lookup := func(name string, typ d.Type, id uint16, source string) d.Message {
		t.Helper()
		b, s := r.HandleWithSource(question(t, name, typ, id))
		m := decode(t, b)
		if m.ID != id || m.Questions[0].Name.String() != name || s != source || m.RCode != d.RCodeSuccess {
			t.Fatalf("lookup %s: %s, %+v", name, s, m)
		}
		return m
	}
	first := lookup("chain.test.", d.TypeA, 100, "upstream")
	if len(first.Answers) != 4 || first.Answers[0].Header.TTL != 13 || first.Answers[3].Header.TTL != 13 {
		t.Fatal(first)
	}
	now = now.Add(3 * time.Second)
	m := lookup("ChAiN.test.", d.TypeA, 200, "cache")
	if len(m.Answers) != 4 {
		t.Fatal(m)
	}
	for i, want := range []uint32{8, 4, 10, 10} {
		if m.Answers[i].Header.TTL != want {
			t.Fatal(m)
		}
	}
	now = now.Add(4 * time.Second)
	lookup("end.test.", d.TypeA, 201, "cache")
	lookup("chain.test.", d.TypeCNAME, 202, "cache")
	lookup("chain.test.", d.TypeA, 203, "upstream")
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}

func TestNegativeAtChainTerminal(t *testing.T) {
	for _, tc := range []struct {
		name string
		code d.RCode
	}{{"absent-alias.test.", d.RCodeNameError}, {"empty-alias.test.", d.RCodeSuccess}} {
		t.Run(tc.name, func(t *testing.T) {
			r, n := testSource(t)
			r.Handle(question(t, tc.name, d.TypeA, 1))
			for _, lookup := range []struct {
				name     string
				typ      d.Type
				code     d.RCode
				nanswers int
			}{
				{tc.name, d.TypeCNAME, d.RCodeSuccess, 1}, {tc.name, d.TypeA, tc.code, 1}, {"terminal-" + tc.name, d.TypeA, tc.code, 0},
			} {
				b, src := r.HandleWithSource(question(t, lookup.name, lookup.typ, 2))
				m := decode(t, b)
				if src != "cache" || m.RCode != lookup.code || len(m.Answers) != lookup.nanswers {
					t.Fatal(src, m)
				}
			}
			_, _, ok := r.cached(key{"terminal-" + tc.name, d.TypeAAAA})
			if ok != (tc.code == d.RCodeNameError) || r.records[key{tc.name, 0}] != nil || n.Load() != 1 {
				t.Fatal("incorrect negative scope")
			}
		})
	}
}

func TestAliasConflictAndCycles(t *testing.T) {
	r, _ := testSource(t)
	k := key{"alias.test.", d.TypeA}
	put := func(k key, rrs ...d.Resource) { m := d.Message{Answers: rrs}; r.remember(k, &m, 0) }
	put(k, aRR(k.name, 50))
	put(k, aliasRR(k.name, "target.test.", 30), aRR("target.test.", 2))
	if r.records[k] != nil {
		t.Fatal("stale direct address at alias owner")
	}
	now := r.now().Add(3 * time.Second)
	r.now = func() time.Time { return now }
	if _, _, ok := r.cached(k); ok {
		t.Fatal("chain outlived its address")
	}
	if _, _, ok := r.cached(key{k.name, d.TypeCNAME}); !ok {
		t.Fatal("live alias expired with address")
	}
	put(key{"target.test.", d.TypeCNAME}, aliasRR("target.test.", k.name, 50))
	if _, _, ok := r.cached(k); ok {
		t.Fatal("cache returned a circular chain")
	}
	put(k, aRR(k.name, 0))
	if r.records[key{k.name, d.TypeCNAME}] != nil || r.records[k] != nil {
		t.Fatal("uncacheable replacement left stale data")
	}
}

func TestUncacheableNegativeSupersedesTarget(t *testing.T) {
	r, _ := testSource(t)
	target := key{"end.test.", d.TypeA}
	m := d.Message{Answers: []d.Resource{aRR(target.name, 60)}}
	r.remember(target, &m, 0)
	alias := key{"alias.test.", d.TypeA}
	m = d.Message{Header: d.Header{RCode: d.RCodeNameError}, Answers: []d.Resource{aliasRR(alias.name, target.name, 15)}}
	r.remember(alias, &m, 0)
	if _, _, ok := r.cached(alias); ok {
		t.Fatal("reused invalidated target with unproven negative")
	}
	if r.records[target] != nil || r.records[key{target.name, 0}] != nil {
		t.Fatal("unexpected terminal cache entries")
	}
}

func TestNoCNAMECoexistsWithAddress(t *testing.T) {
	r, _ := testSource(t)
	name := "end.test."
	a := key{name, d.TypeA}
	cname := key{name, d.TypeCNAME}
	soa := d.Resource{Header: d.ResourceHeader{Name: d.MustNewName("test."), Class: d.ClassINET, Type: d.TypeSOA, TTL: 5}, Body: &d.SOAResource{NS: d.MustNewName("ns.test."), MBox: d.MustNewName("admin.test."), MinTTL: 5}}
	negative := d.Message{Authorities: []d.Resource{soa}}
	positive := d.Message{Answers: []d.Resource{aRR(name, 5)}}
	r.remember(a, &positive, 0)
	r.remember(cname, &negative, 0)
	if _, _, ok := r.cached(a); !ok {
		t.Fatal("NODATA(CNAME) evicted A")
	}
	r.remember(a, &positive, 0)
	if _, _, ok := r.cached(cname); !ok {
		t.Fatal("A evicted NODATA(CNAME)")
	}
	transient := d.Message{Answers: []d.Resource{aliasRR(name, "target.test.", 0)}}
	r.remember(cname, &transient, 0)
	if _, _, ok := r.cached(a); ok {
		t.Fatal("TTL=0 alias left stale A")
	}
}
func TestRejectNXDOMAINWithRequestedData(t *testing.T) {
	r, _ := testSource(t)
	for _, typ := range []d.Type{d.TypeA, d.TypeCNAME} {
		m := decode(t, r.Handle(question(t, "bad-nx.test.", typ, 123)))
		if m.RCode != d.RCodeServerFailure || len(m.Answers) != 0 {
			t.Fatal(m)
		}
	}
}
