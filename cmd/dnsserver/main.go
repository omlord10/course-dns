/** @file
 * @brief Параметры запуска DNS-службы.
 */
package main

import (
	"context"
	"coursework/dns/internal/resolver"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
)

/**
 * @brief Читает флаги, проверяет настройки и запускает службу в выбранном режиме.
 * @return Ошибка подготовки или работы программы.
 */
func run() error {
	listen := flag.String("listen", "127.0.0.1:5300", "local UDP and TCP address (IP:port)")
	upstream := flag.String("upstream", "", "upstream DoT endpoint (IP:port)")
	name := flag.String("tls-name", "", "verified upstream TLS name")
	ca := flag.String("ca", "", "trusted CA in PEM (default: operating system)")
	allow := flag.String("allow", "127.0.0.0/8,::1/128", "allowed private or loopback client CIDRs")
	tui := flag.Bool("tui", false, "open terminal dashboard")
	gui := flag.Bool("gui", false, "serve the graphical dashboard on a free loopback port")
	check := flag.Bool("check", false, "validate configuration and exit")
	version := flag.Bool("version", false, "print development version")
	flag.Parse()
	if *version {
		fmt.Println("dnsserver dev")
		return nil
	}
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	local, err := netip.ParseAddrPort(*listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, err := netip.ParseAddrPort(*upstream); err != nil || *name == "" {
		return fmt.Errorf("specify -upstream IP:port and -tls-name NAME")
	}
	prefixes, err := parseACL(*allow)
	if err != nil {
		return err
	}
	backend, err := resolver.New(*upstream, *name, *ca)
	if err != nil {
		return err
	}
	if *check {
		fmt.Println("configuration OK")
		return nil
	}
	s, err := openServer(local, prefixes, backend)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fmt.Printf("DNS listening on %s (UDP/TCP)\n", s.tcp.Addr())
	if *gui {
		if err := s.serveGUI(ctx, cancel); err != nil {
			s.udp.Close()
			s.tcp.Close()
			return err
		}
	}
	if *tui {
		go dashboard(ctx, s, os.Stdin, os.Stdout, cancel)
	}
	return s.serve(ctx)
}

/**
 * @brief Запускает программу и сообщает об ошибке через stderr.
 */
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
