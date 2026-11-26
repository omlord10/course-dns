/** @file
 * @brief Учебная зона, локальный кэш и терминал для демонстрации TTL.
 */
package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"
	"unicode"

	d "golang.org/x/net/dns/dnsmessage"
)

const zone = "www.example.test."
const ttl = 10 * time.Second

type entry struct {
	address [4]byte
	expires time.Time
}
type cache struct {
	sync.Mutex
	rows                   map[string]entry
	hits, misses, upstream int
}

/**
 * @brief Отправляет запрос демонстрационному серверу по UDP.
 * @param[in] target Адрес получателя.
 * @param[in] packet Готовый DNS-запрос.
 * @return Прочитанные байты и ошибка обмена, если она возникла.
 */
func exchange(target string, packet []byte) ([]byte, error) {
	c, e := net.DialTimeout("udp4", target, time.Second)
	if e != nil {
		return nil, e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, e = c.Write(packet); e != nil {
		return nil, e
	}
	b := make([]byte, 512)
	n, e := c.Read(b)
	return b[:n], e
}

/**
 * @brief Запускает локальный UDP-узел демонстрационного стенда.
 * @param[in] handler Обработчик входящего пакета.
 * @return Открытый сокет или ошибка привязки.
 */
func listen(handler func([]byte) []byte) (net.PacketConn, error) {
	c, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := c.ReadFrom(b)
			if e != nil {
				return
			}
			if r := handler(b[:n]); len(r) > 0 {
				c.WriteTo(r, a)
			}
		}
	}()
	return c, nil
}

/**
 * @brief Строит DNS-ответ для учебной зоны.
 * @param[in] packet Запрос клиента.
 * @param[in] lookup Функция поиска A-записи.
 * @return Пакет ответа или nil для пропущенного сообщения.
 */
func reply(packet []byte, lookup func(d.Question) (entry, d.RCode)) []byte {
	var m d.Message
	if m.Unpack(packet) != nil || m.Response {
		return nil
	}
	r := d.Message{Header: d.Header{ID: m.ID, Response: true, RecursionDesired: m.RecursionDesired, RecursionAvailable: true}}
	switch {
	case m.OpCode != 0:
		r.RCode = d.RCodeNotImplemented
	case len(m.Questions) != 1:
		r.RCode = d.RCodeFormatError
	default:
		q := m.Questions[0]
		r.Questions = m.Questions
		if q.Type != d.TypeA || q.Class != d.ClassINET {
			r.RCode = d.RCodeNotImplemented
			break
		}
		v, code := lookup(q)
		r.RCode = code
		if code == d.RCodeSuccess {
			left := time.Until(v.expires)
			if left < 0 {
				left = 0
			}
			// Округляем вверх, пока у записи остаётся хотя бы доля секунды.
			remainingTTL := uint32((left + time.Second - 1) / time.Second)
			r.Answers = []d.Resource{{
				Header: d.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: remainingTTL},
				Body:   &d.AResource{A: v.address},
			}}
		}
	}
	b, _ := r.Pack()
	return b
}

/**
 * @brief Готовит A-запрос класса IN для демонстрационного стенда.
 * @param[in] name Полное доменное имя.
 * @return Сериализованный запрос или ошибка упаковки.
 */
func query(name d.Name) ([]byte, error) {
	m := d.Message{Header: d.Header{ID: 1, RecursionDesired: true}, Questions: []d.Question{{Name: name, Type: d.TypeA, Class: d.ClassINET}}}
	return m.Pack()
}

/**
 * @brief Ищет A-запись в демонстрационном кэше и при промахе запрашивает источник.
 * @param[in] target UDP-адрес источника.
 * @param[in] q Вопрос клиента.
 * @return Запись и код DNS.
 */
func (c *cache) lookup(target string, q d.Question) (entry, d.RCode) {
	k := strings.ToLower(q.Name.String())
	c.Lock()
	defer c.Unlock()
	if v, ok := c.rows[k]; ok && time.Now().Before(v.expires) {
		c.hits++
		return v, d.RCodeSuccess
	}
	delete(c.rows, k)
	c.misses++
	b, e := query(q.Name)
	if e != nil {
		return entry{}, d.RCodeServerFailure
	}
	c.upstream++
	b, e = exchange(target, b)
	var m d.Message
	if e != nil || m.Unpack(b) != nil || !m.Response || m.ID != 1 || len(m.Questions) != 1 || m.Questions[0] != q {
		return entry{}, d.RCodeServerFailure
	}
	if m.RCode != d.RCodeSuccess {
		return entry{}, m.RCode
	}
	if len(m.Answers) != 1 {
		return entry{}, d.RCodeServerFailure
	}
	rr := m.Answers[0]
	a, ok := rr.Body.(*d.AResource)
	if !ok || rr.Header.Name != q.Name || rr.Header.Class != q.Class {
		return entry{}, d.RCodeServerFailure
	}
	v := entry{a.A, time.Now().Add(time.Duration(rr.Header.TTL) * time.Second)}
	if rr.Header.TTL > 0 {
		c.rows[k] = v
	}
	return v, d.RCodeSuccess
}

/**
 * @brief Запускает учебную зону и интерактивный терминал.
 * @return Ошибка подготовки или работы программы.
 */
func run() error {
	upstream, e := listen(func(b []byte) []byte {
		return reply(b, func(q d.Question) (entry, d.RCode) {
			if !strings.EqualFold(q.Name.String(), zone) {
				return entry{}, d.RCodeNameError
			}
			return entry{[4]byte{192, 0, 2, 10}, time.Now().Add(ttl)}, d.RCodeSuccess
		})
	})
	if e != nil {
		return e
	}
	defer upstream.Close()
	c := cache{rows: make(map[string]entry)}
	server, e := listen(func(b []byte) []byte {
		return reply(b, func(q d.Question) (entry, d.RCode) { return c.lookup(upstream.LocalAddr().String(), q) })
	})
	if e != nil {
		return e
	}
	defer server.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	lines := make(chan string)
	go func() {
		defer close(lines)
		s := bufio.NewScanner(os.Stdin)
		for s.Scan() {
			select {
			case lines <- s.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	info, _ := os.Stdout.Stat()
	interactive := info != nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
	status := "Готов к запросу"
	for {
		if interactive {
			fmt.Print("\033[2J\033[H")
		}
		fmt.Printf("DNS  /  Локальный стенд\n\nКлиент → %s → %s (UDP)\n", server.LocalAddr(), upstream.LocalAddr())
		c.Lock()
		fmt.Printf("Попадания %d   Промахи %d   Запросы к источнику %d\n", c.hits, c.misses, c.upstream)
		if v := c.rows[zone]; time.Now().Before(v.expires) {
			fmt.Printf("Кэш   %s   %s   TTL %d с\n", zone, net.IP(v.address[:]), (time.Until(v.expires)+time.Second-1)/time.Second)
		} else {
			fmt.Println("Кэш пуст")
		}
		c.Unlock()
		fmt.Printf("\n%s\n\nEnter — запрос %s   r — обновить   c — очистить   q — выход\nИмя для A-запроса или команда > ", status, zone)
		var line string
		select {
		case <-ctx.Done():
			return nil
		case s, ok := <-lines:
			if !ok {
				return nil
			}
			line = strings.TrimSpace(s)
		}
		switch line {
		case "q":
			return nil
		case "r":
			continue
		case "c":
			c.Lock()
			clear(c.rows)
			c.Unlock()
			status = "Кэш очищен"
			continue
		case "":
			line = zone
		}
		if strings.IndexFunc(line, unicode.IsControl) >= 0 {
			status = "Недопустимое имя"
			continue
		}
		name, e := d.NewName(strings.TrimSuffix(line, ".") + ".")
		if e != nil {
			status = "Недопустимое имя"
			continue
		}
		b, e := query(name)
		if e != nil {
			status = "Недопустимое имя"
			continue
		}
		b, e = exchange(server.LocalAddr().String(), b)
		var m d.Message
		if e != nil || m.Unpack(b) != nil {
			status = "Ошибка получения ответа"
			continue
		}
		status = fmt.Sprintf("%s   %s", name.String(), m.RCode)
		if len(m.Answers) == 1 {
			if a, ok := m.Answers[0].Body.(*d.AResource); ok {
				status += fmt.Sprintf("   %s   TTL %d с", net.IP(a.A[:]), m.Answers[0].Header.TTL)
			}
		}
	}
}

/**
 * @brief Запускает программу и сообщает об ошибке через stderr.
 */
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
