package marker

import (
	"strings"
	"testing"
)

func TestPayload(t *testing.T) {
	p := Payload("1.2.3")
	if !HasMagic(p) || !strings.HasSuffix(string(p), "poke/1.2.3") {
		t.Errorf("payload %q", p)
	}
	if HasMagic([]byte("POK")) || HasMagic([]byte("POKEX")) {
		t.Error("HasMagic accepts a non-marker")
	}
}

func TestSSHVersion(t *testing.T) {
	if got := SSHVersion("v0.1.0-dev 1"); got != "SSH-2.0-poke_v0.1.0_dev_1" {
		t.Errorf("SSHVersion = %q", got)
	}
}

func TestEDNSCodeIsExperimental(t *testing.T) {
	if EDNSOptionCode < 65001 || EDNSOptionCode > 65534 {
		t.Errorf("EDNS option code %d is outside the local/experimental range", EDNSOptionCode)
	}
}
