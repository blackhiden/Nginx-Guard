package main

import "testing"

func TestDefaultListenAddressBindsAllIPv4Interfaces(t *testing.T) {
	if defaultListenAddress != "0.0.0.0:8080" {
		t.Fatalf("default listen address = %q, want 0.0.0.0:8080", defaultListenAddress)
	}
}

func TestListenerIsLoopback(t *testing.T) {
	for _, test := range []struct {
		listen string
		want   bool
	}{
		{listen: "127.0.0.1:8080", want: true},
		{listen: "[::1]:8080", want: true},
		{listen: "localhost:8080", want: true},
		{listen: "0.0.0.0:8080", want: false},
		{listen: "[::]:8080", want: false},
		{listen: "[fe80::1%lo]:8080", want: false},
		{listen: "192.0.2.10:8080", want: false},
	} {
		if got := listenerIsLoopback(test.listen); got != test.want {
			t.Errorf("listenerIsLoopback(%q) = %t, want %t", test.listen, got, test.want)
		}
	}
}
