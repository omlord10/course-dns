/** @file
 * @brief Приём DNS-запросов по UDP и TCP, ограничения и журнал.
 */
package main

import (
	"context"
	"coursework/dns/internal/resolver"
	"encoding/binary" // сетевой порядок байтов
	"fmt"
	d "golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// backend объединяет операции, которыми пользуются сеть и обе панели.
type backend interface {
	HandleWithSource([]byte) ([]byte, string)
	Stats() resolver.Statistics
	Clear()
}

const (
	requestsPerSecond   = 512
	requestsPerClient   = 64
	workersPerTransport = 32
)

var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

/**
 * @brief Разбирает список разрешённых подсетей и проверяет границы каждого префикса.
 * @param[in] raw CIDR через запятую.
 * @return Подсети клиентов или ошибка конфигурации.
 */
func parseACL(raw string) ([]netip.Prefix, error) {
	var acl []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, fmt.Errorf("allow: %w", err)
		}
		p = p.Masked()
		ok := false
		for _, r := range privateRanges {
			if r.Contains(p.Addr()) && r.Bits() <= p.Bits() {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("allow: %s extends outside private/loopback ranges", p)
		}
		acl = append(acl, p)
	}
	return acl, nil
}

type historyEntry struct {
	Time, Transport, Name, Type, Status, Source string
}

/**
 * @brief Форматирует событие для терминальной истории.
 * @return Строка для вывода.
 */
func (e historyEntry) String() string {
	return fmt.Sprintf("%s  %s  %q  %s  %s", e.Time, e.Transport, strings.TrimSpace(e.Name+" "+e.Type), e.Status, e.Source)
}

type server struct {
	backend         backend
	tcp             *net.TCPListener
	udp             *net.UDPConn
	acl             []netip.Prefix
	mu              sync.Mutex
	recent          []historyEntry
	denied, limited uint64
	window          time.Time
	total           int
	byIP            map[netip.Addr]int
	workers         sync.WaitGroup
}

/**
 * @brief Открывает TCP и UDP на одном порту, в том числе при автоматическом выборе порта.
 * @param[in] addr Локальный адрес.
 * @param[in] acl Разрешённые сети.
 * @param[in] b Обработчик DNS-запросов.
 * @return Готовая служба или ошибка открытия сокета.
 */
func openServer(addr netip.AddrPort, acl []netip.Prefix, b backend) (*server, error) {
	network := "4"
	if addr.Addr().Is6() {
		network = "6"
	}
	tcp, err := net.ListenTCP("tcp"+network, net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp"+network, net.UDPAddrFromAddrPort(tcp.Addr().(*net.TCPAddr).AddrPort()))
	if err != nil {
		tcp.Close()
		return nil, err
	}
	return &server{backend: b, tcp: tcp, udp: udp, acl: acl, byIP: make(map[netip.Addr]int)}, nil
}

/**
 * @brief Проверяет адрес клиента по ACL и учитывает отказы.
 * @param[in] ip Адрес клиента.
 * @return true, если адрес разрешён.
 */
func (s *server) allowed(ip netip.Addr) bool {
	for _, p := range s.acl {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	s.mu.Lock()
	s.denied++
	s.mu.Unlock()
	return false
}

/**
 * @brief Учитывает запрос в секундном окне службы и клиента.
 * @param[in] ip Адрес клиента.
 * @return true, пока оба лимита допускают запрос.
 */
func (s *server) budget(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.window) >= time.Second {
		s.window = now
		s.total = 0
		clear(s.byIP)
	}
	if s.total >= requestsPerSecond || s.byIP[ip] >= requestsPerClient {
		s.limited++
		return false
	}
	s.total++
	s.byIP[ip]++
	return true
}

/**
 * @brief Пытается занять место для обработчика без ожидания.
 * @param[in] slots Канал занятых мест.
 * @return true, если место получено.
 */
func (s *server) enter(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		s.mu.Lock()
		s.limited++
		s.mu.Unlock()
		return false
	}
}

/**
 * @brief Запускает UDP и TCP и дожидается обработчиков при остановке.
 * @param[in] ctx Контекст службы.
 * @return Ошибка слушателя или nil при отмене контекста.
 */
func (s *server) serve(ctx context.Context) error {
	results := make(chan error, 2)
	go func() { results <- s.readUDP() }()
	go func() { results <- s.readTCP(ctx) }()
	var err error
	done := 0
	select {
	case <-ctx.Done():
	case err = <-results:
		done++
	}
	s.udp.Close()
	s.tcp.Close()
	for ; done < 2; done++ {
		<-results
	}
	s.workers.Wait()
	return err
}

/**
 * @brief Принимает UDP-пакеты и отправляет ответы разрешённым клиентам.
 * @return Ошибка чтения из сокета.
 */
func (s *server) readUDP() error {
	slots := make(chan struct{}, workersPerTransport)
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		if !s.allowed(addr.Addr()) || !s.budget(addr.Addr()) || !s.enter(slots) {
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			defer func() { <-slots }()
			reply := s.handle("UDP", packet)
			if len(reply) > 512 {
				reply = udpReply(packet, reply)
			}
			if len(reply) > 0 {
				s.udp.WriteToUDPAddrPort(reply, addr)
			}
		}()
	}
}

/**
 * @brief При превышении лимита оставляет вопрос и выставляет флаг TC для повтора по TCP.
 * @param[in] request Запрос с параметрами EDNS.
 * @param[in] reply Полный ответ.
 * @return Подходящий по размеру пакет или nil при ошибке.
 */
func udpReply(request, reply []byte) []byte {
	limit := 512
	hasOPT := false
	var q d.Message
	if q.Unpack(request) == nil {
		for _, r := range q.Additionals {
			if r.Header.Type == d.TypeOPT {
				hasOPT = true
				limit = max(512, min(1232, int(r.Header.Class)))
				break
			}
		}
	}
	if len(reply) <= limit {
		return reply
	}
	var p d.Parser
	h, err := p.Start(reply)
	if err != nil {
		return nil
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	h.Truncated = true
	m := d.Message{Header: h, Questions: questions}
	if hasOPT {
		m.Additionals = []d.Resource{{Header: d.ResourceHeader{Name: d.MustNewName("."), Type: d.TypeOPT, Class: d.Class(1232)}, Body: &d.OPTResource{}}}
	}
	b, err := m.Pack()
	if err != nil || len(b) > limit {
		return nil
	}
	return b
}

/**
 * @brief Принимает соединения и читает DNS-сообщения с двухбайтовой длиной.
 * @param[in] ctx Контекст остановки службы.
 * @return Ошибка приёма соединения.
 */
func (s *server) readTCP(ctx context.Context) error {
	slots := make(chan struct{}, workersPerTransport)
	for {
		conn, err := s.tcp.AcceptTCP()
		if err != nil {
			return err
		}
		ip := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		if !s.allowed(ip) || !s.enter(slots) {
			conn.Close()
			continue
		}
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			defer func() { <-slots }()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			for range 64 {
				conn.SetDeadline(time.Now().Add(8 * time.Second))
				var header [2]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(header[:]))
				if n < 12 || !s.budget(ip) {
					return
				}
				packet := make([]byte, n)
				if _, err := io.ReadFull(conn, packet); err != nil {
					return
				}
				reply := s.handle("TCP", packet)
				if len(reply) == 0 || len(reply) > 65535 {
					return
				}
				binary.BigEndian.PutUint16(header[:], uint16(len(reply)))
				buffers := net.Buffers{header[:], reply}
				if _, err := buffers.WriteTo(conn); err != nil {
					return
				}
			}
		}()
	}
}

/**
 * @brief Передаёт пакет резолверу и записывает результат в историю панели.
 * @param[in] proto Название транспорта.
 * @param[in] request Пакет от клиента.
 * @return DNS-ответ для отправки.
 */
func (s *server) handle(proto string, request []byte) []byte {
	reply, source := s.backend.HandleWithSource(request)
	var parser d.Parser
	entry := historyEntry{Time: time.Now().Format("15:04:05"), Transport: proto}
	if _, err := parser.Start(request); err == nil {
		if q, e := parser.Question(); e == nil {
			entry.Name, entry.Type = q.Name.String(), q.Type.String()
		}
	}
	status := "drop"
	if h, err := parser.Start(reply); err == nil {
		status = h.RCode.String()
	}
	// Обе панели читают одну и ту же запись журнала.
	switch source {
	case "cache":
		source = "кэш"
	case "upstream":
		source = "DoT"
	case "error":
		source = "ошибка"
	case "policy":
		source = "проверка запроса"
	}
	entry.Status, entry.Source = status, source
	s.mu.Lock()
	if len(s.recent) == 10 {
		s.recent = s.recent[1:]
	}
	s.recent = append(s.recent, entry)
	s.mu.Unlock()
	return reply
}
