package resolver

import (
	"strings"
	"time"

	d "golang.org/x/net/dns/dnsmessage"
)

const maxAliases = 16

// cached assembles a fresh answer from still-live RRsets. All lookups share a
// timestamp and lock, so expiry or a simultaneous replacement cannot split a chain.
func (r *Resolver) cached(k key) (d.Message, uint64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var chain []d.Resource
	seen := make(map[string]bool)
	for !seen[k.name] && len(chain) <= maxAliases {
		seen[k.name] = true
		for _, candidate := range []key{k, {k.name, 0}} {
			if m, ok := r.readRecord(candidate, now); ok {
				m.Answers = append(chain, m.Answers...)
				return m, r.generation, true
			}
		}
		if k.typ == d.TypeCNAME {
			break
		}
		alias, ok := r.readRecord(key{k.name, d.TypeCNAME}, now)
		if !ok || len(alias.Answers) != 1 {
			break
		}
		cname, ok := alias.Answers[0].Body.(*d.CNAMEResource)
		if !ok {
			break
		}
		chain = append(chain, alias.Answers[0])
		k.name = foldASCII(cname.CNAME.String())
	}
	return d.Message{}, r.generation, false
}

// Called under r.mu. Each entry contains a single RRset or a negative SOA.
func (r *Resolver) readRecord(k key, now time.Time) (d.Message, bool) {
	var m d.Message
	e := r.records[k]
	if e == nil {
		return m, false
	}
	v := e.Value.(record)
	if !now.Before(v.expires) || m.Unpack(v.wire) != nil {
		delete(r.records, k)
		r.lru.Remove(e)
		return m, false
	}
	age := uint32(now.Sub(v.inserted) / time.Second)
	for _, rrs := range [][]d.Resource{m.Answers, m.Authorities} {
		for i := range rrs {
			rrs[i].Header.TTL -= age
		}
	}
	r.lru.MoveToFront(e)
	return m, true
}

func covers(zone, name string) bool {
	z := foldASCII(zone)
	return z == "." || z == name || strings.HasSuffix(name, "."+z)
}

func boundedTTL(ttl uint32) uint32 {
	if ttl >= 1<<31 {
		return 0
	}
	return min(ttl, maxTTL)
}

// remember is called after validating the upstream response and its alias chain.
// Commit the related RRsets together under the lock, but expire each independently.
func (r *Resolver) remember(k key, m *d.Message, epoch uint64) {
	if m.RCode != d.RCodeSuccess && m.RCode != d.RCodeNameError {
		return
	}
	terminal := k
	groups := make(map[key][]d.Resource)
	next := make(map[string]string)
	for _, rr := range m.Answers {
		owner := key{foldASCII(rr.Header.Name.String()), rr.Header.Type}
		groups[owner] = append(groups[owner], rr)
		if alias, ok := rr.Body.(*d.CNAMEResource); ok && k.typ != d.TypeCNAME {
			next[owner.name] = foldASCII(alias.CNAME.String())
		}
	}
	for range len(next) {
		terminal.name = next[terminal.name]
	}
	if m.RCode == d.RCodeNameError && len(groups[terminal]) != 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generation != epoch {
		return
	}
	now := r.now()
	// Update the client copy too, so the first reply observes the same RRset TTL policy.
	ttls := make(map[key]uint32, len(groups))
	for owner, set := range groups {
		ttl := uint32(maxTTL)
		for _, rr := range set {
			ttl = min(ttl, boundedTTL(rr.Header.TTL))
		}
		ttls[owner] = ttl
		for i := range set {
			set[i].Header.TTL = ttl
		}
		cached := d.Message{Header: d.Header{Response: true, RecursionAvailable: true}, Answers: set}
		r.store(owner, cached, ttl, now)
	}
	for i, rr := range m.Answers {
		m.Answers[i].Header.TTL = ttls[key{foldASCII(rr.Header.Name.String()), rr.Header.Type}]
	}
	if len(groups[terminal]) != 0 {
		return
	}
	if m.RCode == d.RCodeNameError {
		terminal.typ = 0
	}
	// Even an uncacheable negative answer supersedes conflicting terminal data.
	var ttl uint32
	if len(m.Authorities) == 1 {
		rr := &m.Authorities[0]
		if soa, ok := rr.Body.(*d.SOAResource); ok && covers(rr.Header.Name.String(), terminal.name) {
			ttl = min(boundedTTL(soa.MinTTL), boundedTTL(rr.Header.TTL))
			rr.Header.TTL = ttl
		}
	}
	cached := d.Message{Header: d.Header{Response: true, RecursionAvailable: true, RCode: m.RCode}, Authorities: m.Authorities}
	r.store(terminal, cached, ttl, now)
}

// A CNAME excludes positive data of other types at its owner. Removing all
// entries there also invalidates negatives that had been proved before the change.
func (r *Resolver) store(k key, m d.Message, ttl uint32, now time.Time) {
	positiveAlias := k.typ == d.TypeCNAME && len(m.Answers) > 0
	for existing, e := range r.records {
		if existing.name == k.name && (existing == k || existing.typ == 0 || k.typ == 0 || e.Value.(record).positiveAlias || positiveAlias) {
			delete(r.records, existing)
			r.lru.Remove(e)
		}
	}
	// TTL zero and oversize RRsets still supersede stale conflicting cache entries.
	if ttl == 0 {
		return
	}
	wire, err := m.Pack()
	if err != nil || len(wire) > maxRecordBytes {
		return
	}
	if len(r.records) >= maxEntries {
		e := r.lru.Back()
		delete(r.records, e.Value.(record).key)
		r.lru.Remove(e)
	}
	v := record{key: k, wire: wire, inserted: now, expires: now.Add(time.Duration(ttl) * time.Second), positiveAlias: positiveAlias}
	r.records[k] = r.lru.PushFront(v)
}
