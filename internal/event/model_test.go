package event

import "testing"

func TestNormalizeAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "ipv4", input: "203.0.113.20", want: "203.0.113.20"},
		{name: "ipv6", input: "2001:db8::20", want: "2001:db8::20"},
		{name: "mapped ipv6", input: "::ffff:203.0.113.20", want: "203.0.113.20"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := NormalizeAddress(test.input)
			if err != nil {
				t.Fatalf("NormalizeAddress(%q) returned an error: %v", test.input, err)
			}
			if got.String() != test.want {
				t.Fatalf("NormalizeAddress(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestNormalizeAddressRejectsMissingAndMalformedValues(t *testing.T) {
	t.Parallel()

	for _, input := range []string{"", "-", "not-an-address", "203.0.113.999"} {
		if _, err := NormalizeAddress(input); err == nil {
			t.Errorf("NormalizeAddress(%q) succeeded, want error", input)
		}
	}
}
