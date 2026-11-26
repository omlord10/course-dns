package main

import (
	d "golang.org/x/net/dns/dnsmessage"
	"strings"
	"testing"
)

func TestFormatAliasAnswers(t *testing.T) {
	initial := d.MustNewName("Short.test.")
	alias := func(from, to string, ttl uint32) d.Resource {
		return d.Resource{Header: d.ResourceHeader{Name: d.MustNewName(from), Type: d.TypeCNAME, Class: d.ClassINET, TTL: ttl}, Body: &d.CNAMEResource{CNAME: d.MustNewName(to)}}
	}
	address := func(from string, octet byte, ttl uint32) d.Resource {
		return d.Resource{Header: d.ResourceHeader{Name: d.MustNewName(from), Type: d.TypeA, Class: d.ClassINET, TTL: ttl}, Body: &d.AResource{A: [4]byte{192, 0, 2, octet}}}
	}
	msg := d.Message{Answers: []d.Resource{address("end.test.", 3, 20), alias("Mid.test.", "End.test.", 37), address("END.test.", 4, 20), alias("short.test.", "mid.test.", 51)}}
	expected := []string{
		`"Short.test."    RCodeSuccess`,
		`  "Short.test."   CNAME   "mid.test."   TTL 51 с`,
		`  "mid.test."   CNAME   "End.test."   TTL 37 с`,
		`  "End.test."   A   192.0.2.3   TTL 20 с`,
		`  "End.test."   A   192.0.2.4   TTL 20 с`,
	}
	if got := formatAnswer(initial, msg); got != strings.Join(expected, "\n") {
		t.Fatalf("unexpected path:\n%s", got)
	}
	msg.Answers = []d.Resource{alias("short.test.", "missing.test.", 11)}
	msg.RCode = d.RCodeNameError
	if got := formatAnswer(initial, msg); !strings.Contains(got, `CNAME   "missing.test."   TTL 11 с`) || !strings.HasSuffix(got, `"missing.test."   NXDOMAIN`) {
		t.Fatal(got)
	}
	msg.RCode = d.RCodeSuccess
	if got := formatAnswer(initial, msg); !strings.HasSuffix(got, `"missing.test."   NODATA (A)`) {
		t.Fatal(got)
	}
	msg.Answers = []d.Resource{address("short.test.", 10, 7)}
	if got := formatAnswer(initial, msg); got != `"Short.test."    RCodeSuccess    192.0.2.10    TTL 7 с` {
		t.Fatal(got)
	}
}
