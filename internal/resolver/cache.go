/** @file
 * @brief Хранение RRset, отрицательные ответы и обход CNAME.
 */
package resolver

import (
	"strings"
	"time"

	d "golang.org/x/net/dns/dnsmessage"
)

const maxAliases = 16

/**
 * @brief Собирает ответ из действующих RRset. Для всей цепочки время проверяется один раз.
 * @param[in] k Ключ исходного вопроса.
 * @return Ответ, поколение кэша и признак попадания.
 */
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

/**
 * @brief Читает запись и вычитает её возраст из TTL. Вызывается под блокировкой кэша.
 * @param[in] k Ключ записи.
 * @param[in] now Время проверки.
 * @return Сообщение и признак действующей записи.
 */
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

/**
 * @brief Проверяет, входит ли имя в зону SOA, с учётом границ меток.
 * @param[in] zone Нормализованное при сравнении имя зоны.
 * @param[in] name Имя узла в нижнем ASCII-регистре.
 * @return true для самой зоны и её поддоменов.
 */
func covers(zone, name string) bool {
	z := foldASCII(zone)
	return z == "." || z == name || strings.HasSuffix(name, "."+z)
}

/**
 * @brief Ограничивает срок хранения записи. Старший бит TTL означает нулевой срок.
 * @param[in] ttl TTL источника в секундах.
 * @return TTL для локального кэша.
 */
func boundedTTL(ttl uint32) uint32 {
	if ttl >= 1<<31 {
		return 0
	}
	return min(ttl, maxTTL)
}

/**
 * @brief Сохраняет проверенную цепочку целиком. Каждый RRset истекает отдельно.
 * @param[in] k Ключ вопроса.
 * @param[in,out] m Ответ источника. TTL в нём также приводятся к локальным значениям.
 * @param[in] epoch Поколение на момент поиска.
 */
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
	// Первый ответ клиенту получает тот же TTL, что и запись в кэше.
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
	// Отрицательный ответ отменяет старые данные даже при нулевом TTL.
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

/**
 * @brief Убирает несовместимые записи и помещает новый RRset в начало списка LRU.
 * @param[in] k Ключ записи.
 * @param[in] m Сообщение с одним RRset или отрицательным ответом.
 * @param[in] ttl Срок хранения в секундах. При нуле старые данные только вытесняются.
 * @param[in] now Время вставки.
 */
func (r *Resolver) store(k key, m d.Message, ttl uint32, now time.Time) {
	positiveAlias := k.typ == d.TypeCNAME && len(m.Answers) > 0
	for existing, e := range r.records {
		if existing.name == k.name && (existing == k || existing.typ == 0 || k.typ == 0 || e.Value.(record).positiveAlias || positiveAlias) {
			delete(r.records, existing)
			r.lru.Remove(e)
		}
	}
	// При нулевом TTL достаточно убрать прежнюю запись.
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
	v := record{
		key: k, wire: wire,
		inserted:      now,
		expires:       now.Add(time.Duration(ttl) * time.Second),
		positiveAlias: positiveAlias,
	}
	r.records[k] = r.lru.PushFront(v)
}
