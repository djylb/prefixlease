package prefixlease_test

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/djylb/prefixlease"
)

func Example() {
	const name = "floor"
	now := time.Unix(100, 0)
	var p prefixlease.Publisher
	iface := prefixlease.Interface{Name: "eth2", Index: 9, Instance: 1}
	p.SetGrants([]prefixlease.Grant{{Name: name, Interface: iface.Name}}, now, nil)
	observed := prefixlease.Observation{
		Name: name, Interface: iface,
		Prefixes: []prefixlease.Prefix{{Network: netip.MustParsePrefix("fd00:17::/64"), ValidUntil: now.Add(10 * time.Second), PreferredUntil: now.Add(5 * time.Second)}},
	}
	updates, err := p.Observe([]prefixlease.Observation{observed}, now)
	if err != nil {
		panic(err)
	}
	body, err := prefixlease.Encode(updates[0], now)
	if err != nil {
		panic(err)
	}
	received := time.Unix(300, 0)
	snapshot, err := prefixlease.Decode(name, body, received)
	if err != nil {
		panic(err)
	}
	var r prefixlease.Receiver[string]
	if _, err := r.Accept("gateway-a", snapshot, received); err != nil {
		panic(err)
	}
	fmt.Println(r.Usable(received)["gateway-a"][0].Prefixes[0].Network)
	fmt.Println(len(r.Usable(received.Add(10 * time.Second))))
	// Output:
	// fd00:17::/64
	// 0
}
