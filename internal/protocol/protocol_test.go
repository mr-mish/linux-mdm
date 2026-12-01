package protocol

import (
	"strings"
	"testing"
)

func TestEnrollmentRoundTrip(t *testing.T) {
	in := EnrollmentInfo{ServerURL: "https://mdm.example:8443", Token: "abc", CAFingerprint: strings.Repeat("a", 64)}
	out, err := ParseEnrollment("  " + in.Encode() + "\n")
	if err != nil || out != in {
		t.Fatalf("round trip: %+v %v", out, err)
	}
	for _, bad := range []string{"", "mdm1:!!!", "xyz:abc", EnrollmentInfo{ServerURL: "u"}.Encode()} {
		if _, err := ParseEnrollment(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}
