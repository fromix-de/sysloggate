package syslogconf

import (
	"reflect"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/sysloggate/internal/store"
)

func TestPacketFilter(t *testing.T) {
	policy := store.Policy{
		Listeners: []store.Listener{{Transport: store.TransportUDP, Address: "0.0.0.0", Port: 5514},
			{Transport: store.TransportTLS, Address: "0.0.0.0", Port: 6514}, {Transport: store.TransportTCP, Address: "0.0.0.0", Port: 5514},
			{Transport: store.TransportTCP, Address: "127.0.0.1", Port: 7000}},
		Targets: []store.Target{{Host: "192.0.2.9", Port: 6514}, {Host: "192.0.2.1", Port: 514}, {Host: "192.0.2.1", Port: 6514}, {Host: "127.0.0.1", Port: 9999}},
	}
	if got, want := Listening(policy), (gatectl.Listen{TCP: "5514, 6514", UDP: "5514"}); got != want {
		t.Errorf("listening = %+v, want %+v", got, want)
	}
	if got, want := Outgoing(policy), (gatectl.Target{Hosts: []string{"192.0.2.1", "192.0.2.9"}, Ports: "514, 6514"}); !reflect.DeepEqual(got, want) {
		t.Errorf("outgoing = %+v, want %+v", got, want)
	}
	policy.Targets = append(policy.Targets, store.Target{Host: "2001:db8::9", Port: 6514}, store.Target{Host: "::1", Port: 9998})
	if got, want := Outgoing(policy), (gatectl.Target{Hosts: []string{"192.0.2.1", "192.0.2.9", "2001:db8::9"}, Ports: "514, 6514"}); !reflect.DeepEqual(got, want) {
		t.Errorf("with IPv6 = %+v, want %+v", got, want)
	}
	policy.Targets = append(policy.Targets, store.Target{Host: "siem.example.org", Port: 1514})
	if got, want := Outgoing(policy), (gatectl.Target{Any: true, Ports: "514, 1514, 6514"}); !reflect.DeepEqual(got, want) {
		t.Errorf("with a name = %+v, want %+v", got, want)
	}
	if got, want := Outgoing(store.Policy{}), (gatectl.Target{Ports: "514"}); !reflect.DeepEqual(got, want) {
		t.Errorf("without targets = %+v, want %+v", got, want)
	}
}
