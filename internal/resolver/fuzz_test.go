package resolver

import (
	"encoding/binary"
	"os"
	"testing"

	d "golang.org/x/net/dns/dnsmessage"
)

// Exercise the input boundary without opening sockets during the fuzz run.
func FuzzClientMessage(f *testing.F) {
	for _, name := range []string{"query-a.bin", "response-a.bin"} {
		wire, err := os.ReadFile("../../testdata/dns/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire)
	}
	f.Add([]byte{})
	r, err := New("127.0.0.1:853", "upstream.test", "")
	if err != nil {
		f.Fatal(err)
	}
	for i := 0; i < cap(r.slots); i++ {
		r.slots <- struct{}{}
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		wire := r.Handle(packet)
		if wire == nil {
			return
		}
		var response d.Message
		if err := response.Unpack(wire); err != nil {
			t.Fatalf("invalid DNS response: %v", err)
		}
		if !response.Response || response.ID != binary.BigEndian.Uint16(packet) {
			t.Fatal("response header does not match request")
		}
	})
}
