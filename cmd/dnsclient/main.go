/** @file
 * @brief Консольный клиент для запроса адреса у выбранного DNS-сервера.
 */
package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	d "golang.org/x/net/dns/dnsmessage"
)

/**
 * @brief Отправляет один DNS-пакет. В TCP длина сообщения передаётся перед пакетом.
 * @param[in] transport Протокол соединения (udp или tcp).
 * @param[in] endpoint Адрес сервера с портом.
 * @param[in] packet Упакованный DNS-запрос.
 * @return Сообщение сервера или ошибка обмена.
 */
func exchange(transport, endpoint string, packet []byte) (d.Message, error) {
	var reply d.Message
	deadline := time.Now().Add(8 * time.Second)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial(transport, endpoint)
	if err != nil {
		return reply, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return reply, err
	}
	if transport == "tcp" {
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	}
	if _, err := conn.Write(packet); err != nil {
		return reply, err
	}
	var wire []byte
	if transport == "tcp" {
		var size uint16
		if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
			return reply, err
		}
		wire = make([]byte, size)
		if _, err := io.ReadFull(conn, wire); err != nil {
			return reply, err
		}
	} else {
		buf := make([]byte, 65535)
		n, err := conn.Read(buf)
		if err != nil {
			return reply, err
		}
		wire = buf[:n]
	}
	err = reply.Unpack(wire)
	return reply, err
}

/**
 * @brief Отправляет A- или AAAA-запрос и выводит полученные адреса.
 * @return Ошибка аргументов, соединения или разрешения имени.
 */
func run() error {
	server := flag.String("server", "127.0.0.1:5300", "IP и порт DNS-сервера")
	recordType := flag.String("type", "A", "тип записи: A или AAAA")
	tcp := flag.Bool("tcp", false, "сразу использовать TCP")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Использование: dnsclient [параметры] имя")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		return fmt.Errorf("укажите одно доменное имя (см. -h)")
	}
	endpoint, err := netip.ParseAddrPort(*server)
	if err != nil || endpoint.Port() == 0 {
		return fmt.Errorf("для -server нужен IP:порт, для IPv6 — [IP]:порт")
	}
	name := strings.TrimSuffix(flag.Arg(0), ".")
	if name == "" || net.ParseIP(name) != nil {
		return fmt.Errorf("ожидается доменное имя")
	}
	typ := d.TypeA
	switch strings.ToUpper(*recordType) {
	case "A":
	case "AAAA":
		typ = d.TypeAAAA
	default:
		return fmt.Errorf("поддерживаются типы A и AAAA")
	}
	owner, err := d.NewName(name + ".")
	if err != nil {
		return err
	}
	question := d.Question{Name: owner, Type: typ, Class: d.ClassINET}
	var nonce [2]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	msg := d.Message{
		Header:    d.Header{ID: binary.BigEndian.Uint16(nonce[:]), RecursionDesired: true},
		Questions: []d.Question{question},
	}
	packet, err := msg.Pack()
	if err != nil {
		return err
	}
	transport := "udp"
	if *tcp {
		transport = "tcp"
	}
	for {
		reply, err := exchange(transport, endpoint.String(), packet)
		if err != nil {
			return err
		}
		if !reply.Response || reply.ID != msg.ID || len(reply.Questions) != 1 || reply.Questions[0] != question {
			return fmt.Errorf("ответ не соответствует запросу")
		}
		if reply.Truncated && transport == "udp" {
			transport = "tcp"
			continue
		}
		if reply.Truncated {
			return fmt.Errorf("усечённый ответ по TCP")
		}
		if reply.RCode != d.RCodeSuccess {
			return fmt.Errorf("сервер вернул %s", reply.RCode)
		}
		found := false
		for _, rr := range reply.Answers {
			if rr.Header.Type != typ || rr.Header.Class != d.ClassINET {
				continue
			}
			switch addr := rr.Body.(type) {
			case *d.AResource:
				fmt.Println(netip.AddrFrom4(addr.A))
			case *d.AAAAResource:
				fmt.Println(netip.AddrFrom16(addr.AAAA))
			}
			found = true
		}
		if !found {
			return fmt.Errorf("в ответе нет записей %s", *recordType)
		}
		break
	}
	return nil
}

/**
 * @brief Запускает клиент и сообщает об ошибке через stderr.
 */
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
