/** @file
 * @brief Проверка DNS-сообщений и запросы к источнику по TLS.
 */
package resolver

import (
	"container/list" // порядок вытеснения записей кэша
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"     // корневые сертификаты для DoT
	"encoding/binary" // сетевой порядок байтов
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	d "golang.org/x/net/dns/dnsmessage"
)

const (
	maxEntries     = 256
	maxRecordBytes = 8192
	maxTTL         = 3600
)

type key struct {
	name string
	typ  d.Type
}
type record struct {
	key               key
	wire              []byte
	inserted, expires time.Time
	positiveAlias     bool
}

// Resolver хранит общий кэш для UDP и TCP.
type Resolver struct {
	endpoint               string
	config                 *tls.Config
	slots                  chan struct{}
	mu                     sync.Mutex
	records                map[key]*list.Element
	lru                    list.List
	generation             uint64
	now                    func() time.Time
	hits, misses, failures atomic.Uint64
}

/**
 * @brief Создаёт резолвер с проверкой сертификата источника.
 * @param[in] upstreamAddr Адрес DoT в формате IP:порт.
 * @param[in] tlsName Имя из сертификата сервера.
 * @param[in] caFile Путь к PEM. Пустая строка выбирает системные корни.
 * @return Резолвер или ошибка настройки TLS.
 */
func New(upstreamAddr, tlsName, caFile string) (*Resolver, error) {
	ap, err := netip.ParseAddrPort(upstreamAddr)
	if err != nil || ap.Port() == 0 || strings.TrimSpace(tlsName) == "" {
		return nil, errors.New("upstream requires an IP:port and TLS server name")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: tlsName}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no certificates")
		}
	}
	return &Resolver{
		endpoint: upstreamAddr,
		config:   cfg,
		slots:    make(chan struct{}, 32),
		records:  make(map[key]*list.Element),
		now:      time.Now,
	}, nil
}

/**
 * @brief Очищает кэш и меняет его поколение. Запросы, начатые до очистки, уже не смогут заполнить кэш.
 */
func (r *Resolver) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.records)
	r.lru.Init()
	r.generation++
}

// Statistics содержит накопленные счётчики и текущий размер кэша.
type Statistics struct {
	Hits, Misses, Errors uint64
	Entries              int
}

/**
 * @brief Форматирует счётчики резолвера для панели.
 * @return Строка для вывода.
 */
func (s Statistics) String() string {
	return fmt.Sprintf("hits=%d misses=%d errors=%d entries=%d", s.Hits, s.Misses, s.Errors, s.Entries)
}

/**
 * @brief Удаляет просроченные записи и снимает показания счётчиков.
 * @return Статистика и число действующих записей.
 */
func (r *Resolver) Stats() Statistics {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for k, e := range r.records {
		if !now.Before(e.Value.(record).expires) {
			delete(r.records, k)
			r.lru.Remove(e)
		}
	}
	return Statistics{Hits: r.hits.Load(), Misses: r.misses.Load(), Errors: r.failures.Load(), Entries: len(r.records)}
}

/**
 * @brief Проверяет тип записи по списку, который поддерживает сервер.
 * @param[in] t Тип из вопроса DNS.
 * @return true для поддерживаемого типа.
 */
func supported(t d.Type) bool {
	switch t {
	case d.TypeA, d.TypeAAAA, d.TypeNS, d.TypePTR, d.TypeMX, d.TypeTXT, d.TypeSOA, d.TypeCNAME:
		return true
	}
	return false
}

/**
 * @brief Приводит буквы A–Z к нижнему регистру. Остальные байты имени сохраняются.
 * @param[in] name Доменное имя.
 * @return Имя для сравнения и поиска.
 */
func foldASCII(name string) string {
	b := []byte(name)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

/**
 * @brief Составляет ключ кэша из имени и типа записи.
 * @param[in] q Вопрос клиента.
 * @return Ключ с нормализованным именем.
 */
func keyFor(q d.Question) key {
	return key{name: foldASCII(q.Name.String()), typ: q.Type}
}

/**
 * @brief Собирает ответ с заданным кодом DNS.
 * @param[in] h Заголовок запроса.
 * @param[in] qs Вопросы для ответа.
 * @param[in] code Код результата.
 * @param[in] opt Запись EDNS, если она нужна.
 * @return Ответ в сетевом формате.
 */
func response(h d.Header, qs []d.Question, code d.RCode, opt ...d.Resource) []byte {
	m := d.Message{
		Header: d.Header{
			ID:                 h.ID,
			Response:           true,
			OpCode:             h.OpCode,
			RecursionAvailable: true,
			RecursionDesired:   h.RecursionDesired,
			RCode:              code,
		},
		Questions:   qs,
		Additionals: opt,
	}
	b, _ := m.Pack()
	return b
}

/**
 * @brief Обрабатывает DNS-запрос. Ограничение размера UDP применяет транспорт.
 * @param[in] packet DNS-сообщение без префикса длины.
 * @return Полный ответ или nil, если пакет нужно пропустить.
 */
func (r *Resolver) Handle(packet []byte) []byte {
	wire, _ := r.HandleWithSource(packet)
	return wire
}

/**
 * @brief Ищет ответ в кэше и при промахе обращается к источнику по TLS.
 * @param[in] packet Исходное DNS-сообщение.
 * @return Ответ и метка для журнала (cache, upstream, policy или error).
 */
func (r *Resolver) HandleWithSource(packet []byte) ([]byte, string) {
	if len(packet) < 12 || packet[2]&0x80 != 0 {
		return nil, "error"
	}
	basic := d.Header{ID: binary.BigEndian.Uint16(packet), RecursionDesired: packet[2]&1 != 0}
	if len(packet) > 4096 || binary.BigEndian.Uint16(packet[4:]) != 1 || binary.BigEndian.Uint32(packet[6:]) != 0 || binary.BigEndian.Uint16(packet[10:]) > 1 {
		return response(basic, nil, d.RCodeFormatError), "error"
	}
	var req d.Message
	if req.Unpack(packet) != nil {
		return response(basic, nil, d.RCodeFormatError), "error"
	}
	h, qs := req.Header, req.Questions
	// EDNS действует на одном участке. Источнику параметры клиента не передаём.
	var opt []d.Resource
	if len(req.Additionals) > 0 {
		a := req.Additionals[0].Header
		if a.Type != d.TypeOPT || a.Name.String() != "." {
			return response(h, qs, d.RCodeFormatError), "policy"
		}
		opt = []d.Resource{{Header: d.ResourceHeader{Name: d.MustNewName("."), Type: d.TypeOPT, Class: 1232}, Body: &d.OPTResource{}}}
		if (a.TTL>>16)&255 != 0 {
			opt[0].Header.TTL = 1 << 24
			return response(h, qs, d.RCodeSuccess, opt...), "policy"
		} // BADVERS
		if a.TTL != 0 {
			return response(h, qs, d.RCodeNotImplemented, opt...), "policy"
		}
	}
	if h.OpCode != 0 || h.CheckingDisabled {
		return response(h, qs, d.RCodeNotImplemented, opt...), "policy"
	}
	if !h.RecursionDesired {
		return response(h, qs, d.RCodeRefused, opt...), "policy"
	}
	q := qs[0]
	if q.Class != d.ClassINET || !supported(q.Type) {
		return response(h, qs, d.RCodeNotImplemented, opt...), "policy"
	}
	k := keyFor(q)
	source := "upstream"
	m, epoch, ok := r.cached(k)
	if ok {
		source = "cache"
		r.hits.Add(1)
	} else {
		r.misses.Add(1)
		select {
		case r.slots <- struct{}{}:
			defer func() { <-r.slots }()
		default:
			r.failures.Add(1)
			return response(h, qs, d.RCodeServerFailure, opt...), "error"
		}
		var err error
		m, err = r.fetch(q)
		if err != nil {
			r.failures.Add(1)
			return response(h, qs, d.RCodeServerFailure, opt...), "error"
		}
		r.remember(k, &m, epoch)
	}
	m.ID = h.ID
	m.Questions = qs
	m.Additionals = opt
	m.RecursionDesired = h.RecursionDesired
	wire, err := m.Pack()
	if err != nil {
		return response(h, qs, d.RCodeServerFailure, opt...), "error"
	}
	return wire, source
}

/**
 * @brief Запрашивает одну запись по TLS и проверяет, что ответ соответствует вопросу.
 * @param[in] q Вопрос для источника.
 * @return Проверенное сообщение или ошибка обмена.
 */
func (r *Resolver) fetch(q d.Question) (d.Message, error) {
	var out d.Message
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return out, err
	}
	msg := d.Message{Header: d.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []d.Question{q}}
	b, err := msg.Pack()
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: r.config}
	c, err := dialer.DialContext(ctx, "tcp", r.endpoint)
	if err != nil {
		return out, err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return out, err
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(b)))
	frame = append(frame, b...)
	if _, err = c.Write(frame); err != nil {
		return out, err
	}
	var size [2]byte
	if _, err = io.ReadFull(c, size[:]); err != nil {
		return out, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err = io.ReadFull(c, payload); err != nil {
		return out, err
	}
	if len(payload) < 12 || binary.BigEndian.Uint16(payload[4:]) != 1 {
		return out, errors.New("invalid question count")
	}
	if err = out.Unpack(payload); err != nil {
		return out, err
	}
	if !out.Response || out.Truncated || out.ID != msg.ID || out.OpCode != 0 || out.Questions[0].Class != q.Class || keyFor(out.Questions[0]) != keyFor(q) {
		return out, errors.New("invalid upstream response")
	}
	if out.RCode == d.RCodeNameError {
		for _, rr := range out.Answers {
			if rr.Header.Type == q.Type {
				return out, errors.New("NXDOMAIN response contains the requested RRset")
			}
		}
	}
	if !relatedAnswers(q, out.Answers) {
		return out, errors.New("unexpected answer owner, type or CNAME chain")
	}
	auth := out.Authorities[:0]
	for _, rr := range out.Authorities {
		if rr.Header.Type == d.TypeSOA && rr.Header.Class == d.ClassINET {
			auth = append(auth, rr)
		}
	}
	out.Header = d.Header{Response: true, RecursionAvailable: true, RCode: out.RCode}
	out.Authorities = auth
	out.Additionals = nil
	return out, nil
}

/**
 * @brief Проверяет, что записи образуют ответ на вопрос или одну цепочку CNAME без циклов.
 * @param[in] q Исходный вопрос.
 * @param[in] answers Секция ответов источника.
 * @return true, если все записи относятся к вопросу.
 */
func relatedAnswers(q d.Question, answers []d.Resource) bool {
	if q.Type == d.TypeCNAME && len(answers) > 1 {
		return false
	}
	aliases := make(map[string]string)
	owner := foldASCII(q.Name.String())
	for _, rr := range answers {
		if rr.Header.Class != q.Class {
			return false
		}
		if alias, ok := rr.Body.(*d.CNAMEResource); ok && foldASCII(alias.CNAME.String()) == foldASCII(rr.Header.Name.String()) {
			return false
		}
		if alias, ok := rr.Body.(*d.CNAMEResource); ok && q.Type != d.TypeCNAME {
			name := foldASCII(rr.Header.Name.String())
			if _, dup := aliases[name]; dup {
				return false
			}
			aliases[name] = foldASCII(alias.CNAME.String())
		} else if rr.Header.Type != q.Type {
			return false
		}
	}
	if len(aliases) > maxAliases {
		return false
	}
	for steps := 0; steps < len(aliases); steps++ {
		target, ok := aliases[owner]
		if !ok {
			return false
		}
		owner = target
	}
	if _, cycle := aliases[owner]; cycle {
		return false
	}
	for _, rr := range answers {
		if rr.Header.Type == q.Type && foldASCII(rr.Header.Name.String()) != owner {
			return false
		}
	}
	return true
}
