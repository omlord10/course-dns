/** @file
 * @brief Терминальная панель оператора.
 */
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary" // сетевой порядок байтов
	"fmt"
	d "golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

/**
 * @brief Показывает статистику и читает команды оператора.
 * @param[in] ctx Контекст службы.
 * @param[in] s Работающий сервер.
 * @param[in] in Поток команд.
 * @param[in] out Поток вывода панели.
 * @param[in] quit Функция остановки при выходе.
 */
func dashboard(ctx context.Context, s *server, in io.Reader, out io.Writer, quit context.CancelFunc) {
	defer quit()
	clearScreen := false
	if f, ok := out.(*os.File); ok {
		if st, e := f.Stat(); e == nil {
			clearScreen = st.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
		}
	}
	scanner := bufio.NewScanner(in)
	status := "Введите имя или нажмите Enter для запроса www.example.test."
	for ctx.Err() == nil {
		if clearScreen {
			fmt.Fprint(out, "\x1b[2J\x1b[H")
		}
		fmt.Fprintf(out, "DNS  /  Терминал оператора\n\nUDP и TCP  %s\n%s\n", s.tcp.Addr(), s.backend.Stats())
		s.mu.Lock()
		denied, limited := s.denied, s.limited
		recent := append([]historyEntry(nil), s.recent...)
		s.mu.Unlock()
		fmt.Fprintf(out, "Отклонено ACL  %d     Превышен лимит  %d\n\nПоследние запросы\n", denied, limited)
		for _, r := range recent {
			fmt.Fprintln(out, r)
		}
		fmt.Fprintf(out, "\n%s\n\n:r обновить   :c очистить кэш   :q выход\nA-запрос > ", status)
		if !scanner.Scan() {
			return
		}
		input := strings.TrimSpace(scanner.Text())
		switch input {
		case ":q":
			return
		case ":r":
			continue
		case ":c":
			s.backend.Clear()
			status = "Кэш очищен"
			continue
		case "":
			input = "www.example.test."
		}
		status = queryPanel(s.tcp.Addr().(*net.TCPAddr), input)
	}
}

/**
 * @brief Посылает локальный A-запрос от имени панели.
 * @param[in] addr Адрес службы.
 * @param[in] input Имя, введённое оператором.
 * @return Ответ или сообщение об ошибке для панели.
 */
func queryPanel(addr *net.TCPAddr, input string) string {
	name, err := d.NewName(strings.TrimSuffix(input, ".") + ".")
	if err != nil {
		return "Недопустимое имя"
	}
	var id [2]byte
	rand.Read(id[:])
	msg := d.Message{
		Header:    d.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []d.Question{{Name: name, Class: d.ClassINET, Type: d.TypeA}},
	}
	b, err := msg.Pack()
	if err != nil {
		return "Недопустимое имя"
	}
	target := &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone}
	if addr.IP.IsUnspecified() {
		target.IP = net.IPv6loopback
		if addr.IP.To4() != nil {
			target.IP = net.IPv4(127, 0, 0, 1)
		}
	}
	conn, err := net.DialUDP("udp", nil, target)
	if err != nil {
		return "Сбой подключения к UDP"
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write(b); err != nil {
		return "Сбой записи запроса"
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return "Сервер не ответил"
	}
	var reply d.Message
	if reply.Unpack(buf[:n]) != nil || reply.ID != msg.ID || !reply.Response {
		return "Некорректный ответ"
	}
	return formatAnswer(name, reply)
}

/**
 * @brief Приводит ASCII-буквы имени к одному регистру для поиска владельца записи.
 * @param[in] name Имя владельца.
 * @return Ключ для сравнения.
 */
func ownerKey(name d.Name) string {
	key := []byte(name.String())
	for i, c := range key {
		if c >= 'A' && c <= 'Z' {
			key[i] = c + ('a' - 'A')
		}
	}
	return string(key)
}

/**
 * @brief Собирает текст ответа, проходя цепочку псевдонимов по именам владельцев.
 * @param[in] name Имя из вопроса.
 * @param[in] reply Разобранный DNS-ответ.
 * @return Текст для оператора.
 */
func formatAnswer(name d.Name, reply d.Message) string {
	result := fmt.Sprintf("%q    %s", name.String(), reply.RCode)
	if reply.Truncated {
		return result + "    Усечённый ответ (повторите по TCP)"
	}
	aliases := make(map[string]d.Resource)
	var addresses []d.Resource
	for _, rr := range reply.Answers {
		switch rr.Body.(type) {
		case *d.CNAMEResource:
			aliases[ownerKey(rr.Header.Name)] = rr
		case *d.AResource:
			addresses = append(addresses, rr)
		}
	}
	owner := name
	var lines []string
	for {
		k := ownerKey(owner)
		rr, ok := aliases[k]
		if !ok {
			break
		}
		delete(aliases, k)
		next := rr.Body.(*d.CNAMEResource).CNAME
		lines = append(lines, fmt.Sprintf("  %q   CNAME   %q   TTL %d с", owner.String(), next.String(), rr.Header.TTL))
		owner = next
	}
	hasAlias := len(lines) > 0
	found := false
	for _, rr := range addresses {
		if ownerKey(rr.Header.Name) != ownerKey(owner) {
			continue
		}
		ip := net.IP(rr.Body.(*d.AResource).A[:])
		if !hasAlias && len(addresses) == 1 {
			return fmt.Sprintf("%s    %s    TTL %d с", result, ip, rr.Header.TTL)
		}
		lines = append(lines, fmt.Sprintf("  %q   A   %s   TTL %d с", owner.String(), ip, rr.Header.TTL))
		found = true
	}
	if hasAlias && !found {
		reason := reply.RCode.String()
		switch reply.RCode {
		case d.RCodeNameError:
			reason = "NXDOMAIN"
		case d.RCodeSuccess:
			reason = "NODATA (A)"
		}
		lines = append(lines, fmt.Sprintf("  %q   %s", owner.String(), reason))
	}
	if len(lines) == 0 {
		return result
	}
	return result + "\n" + strings.Join(lines, "\n")
}
