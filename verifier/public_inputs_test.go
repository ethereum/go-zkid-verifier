package verifier

import (
	"testing"
)

func TestParseUserSig(t *testing.T) {
	const pkCommit = "0xdeadbeef"
	const nullifier = "0xfeedface"
	const challenge = "1234567890" // any field element

	// Pack 0x01..0x1f (31 bytes) little-endian into a field element.
	bytes := make([]byte, AppIDLen)
	for i := 0; i < AppIDLen; i++ {
		bytes[i] = byte(i + 1)
	}
	packed, err := PackAppIDLE(bytes)
	if err != nil {
		t.Fatalf("PackAppIDLE: %v", err)
	}

	ds, err := ParseUserSig([]string{pkCommit, nullifier, packed, challenge})
	if err != nil {
		t.Fatalf("ParseUserSig: %v", err)
	}
	if ds.PkCommit != pkCommit {
		t.Errorf("PkCommit: got %s, want %s", ds.PkCommit, pkCommit)
	}
	if ds.Nullifier != nullifier {
		t.Errorf("Nullifier: got %s, want %s", ds.Nullifier, nullifier)
	}
	if ds.AppIDPacked != packed {
		t.Errorf("AppIDPacked: got %s, want %s", ds.AppIDPacked, packed)
	}
	if ds.ChallengePacked != challenge {
		t.Errorf("ChallengePacked: got %s, want %s", ds.ChallengePacked, challenge)
	}
}

func TestParseUserSigStrictLength(t *testing.T) {
	if _, err := ParseUserSig(make([]string, 3)); err == nil {
		t.Error("expected error for 3 signals (need 4)")
	}
	if _, err := ParseUserSig(make([]string, 5)); err == nil {
		t.Error("expected error for 5 signals (need 4)")
	}
}

func TestPackUnpackAppIDRoundTrip(t *testing.T) {
	cases := [][]byte{
		bytesIota(AppIDLen),
		bytesAll(0xff),
		append([]byte{0x00, 0x00}, bytesIota(AppIDLen-2)...),
	}
	for _, b := range cases {
		packed, err := PackAppIDLE(b)
		if err != nil {
			t.Fatalf("PackAppIDLE: %v", err)
		}
		got, err := UnpackAppID(packed)
		if err != nil {
			t.Fatalf("UnpackAppID: %v", err)
		}
		if got != string(b) {
			t.Errorf("round-trip mismatch: got %q, want %q", got, string(b))
		}
	}
}

func TestPackUnpackAppIDKnownValue(t *testing.T) {
	appID := "7a635353567978587232424230694e7"
	packed, err := PackAppIDLE([]byte(appID))
	if err != nil {
		t.Fatalf("PackAppIDLE: %v", err)
	}
	got, err := UnpackAppID(packed)
	if err != nil {
		t.Fatalf("UnpackAppID: %v", err)
	}
	if got != appID {
		t.Errorf("got %q, want %q", got, appID)
	}
}

func TestUnpackAppIDRejectsOversize(t *testing.T) {
	// 32-byte value (overflows the 31-byte budget for app_id).
	tooBig := "0x" + "01" + repeat("00", 31)
	if _, err := UnpackAppID(tooBig); err == nil {
		t.Error("expected error for >31-byte packed value")
	}
}

func bytesIota(n int) []byte {
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte(i + 1)
	}
	return out
}

func bytesAll(v byte) []byte {
	out := make([]byte, AppIDLen)
	for i := range out {
		out[i] = v
	}
	return out
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func TestParseCertChainRS2048(t *testing.T) {
	signals := make([]string, 20)
	signals[0] = "0xpk"
	for i := 1; i < 18; i++ {
		signals[i] = "0xlimb"
	}
	signals[18] = "0xroot"
	signals[19] = "0xtime"

	cc, err := ParseCertChainRS2048(signals)
	if err != nil {
		t.Fatalf("ParseCertChainRS2048: %v", err)
	}
	if cc.PkCommit != "0xpk" {
		t.Errorf("PkCommit: got %q", cc.PkCommit)
	}
	if len(cc.IssuerRSAModulus) != 17 {
		t.Errorf("IssuerRSAModulus length: got %d, want 17", len(cc.IssuerRSAModulus))
	}
	if cc.SmtRoot != "0xroot" {
		t.Errorf("SmtRoot: got %q", cc.SmtRoot)
	}
	if cc.CurrentTime != "0xtime" {
		t.Errorf("CurrentTime: got %q", cc.CurrentTime)
	}
}

func TestParseCertChainRS2048StrictLength(t *testing.T) {
	if _, err := ParseCertChainRS2048(make([]string, 19)); err == nil {
		t.Error("expected error for 19 signals (need exactly 20)")
	}
	if _, err := ParseCertChainRS2048(make([]string, 21)); err == nil {
		t.Error("expected error for 21 signals (need exactly 20)")
	}
}

func TestParseCertChainRS4096(t *testing.T) {
	signals := make([]string, 37)
	signals[0] = "0xpk"
	for i := 1; i < 35; i++ {
		signals[i] = "0xlimb"
	}
	signals[35] = "0xroot"
	signals[36] = "0xtime"

	cc, err := ParseCertChainRS4096(signals)
	if err != nil {
		t.Fatalf("ParseCertChainRS4096: %v", err)
	}
	if cc.PkCommit != "0xpk" {
		t.Errorf("PkCommit: got %q", cc.PkCommit)
	}
	if len(cc.IssuerRSAModulus) != 34 {
		t.Errorf("IssuerRSAModulus length: got %d, want 34", len(cc.IssuerRSAModulus))
	}
	if cc.SmtRoot != "0xroot" {
		t.Errorf("SmtRoot: got %q", cc.SmtRoot)
	}
	if cc.CurrentTime != "0xtime" {
		t.Errorf("CurrentTime: got %q", cc.CurrentTime)
	}
}

func TestParseCertChainRS4096StrictLength(t *testing.T) {
	if _, err := ParseCertChainRS4096(make([]string, 36)); err == nil {
		t.Error("expected error for 36 signals (need exactly 37)")
	}
	if _, err := ParseCertChainRS4096(make([]string, 38)); err == nil {
		t.Error("expected error for 38 signals (need exactly 37)")
	}
}

func TestParsePublicInputsUnpacksSessionMessage(t *testing.T) {
	const message = "zkid-s:abcdefghijklmnopqrstuvwx"
	appID, err := PackAppIDLE([]byte("e775f2805fb993e05a208dbff15d1c1"))
	if err != nil {
		t.Fatalf("pack app_id: %v", err)
	}
	packed, err := PackAppIDLE([]byte(message))
	if err != nil {
		t.Fatalf("pack session message: %v", err)
	}
	certChain := make([]string, 20)
	parsed, err := ParsePublicInputsRS2048(certChain, []string{"0x1", "0x2", appID, packed})
	if err != nil {
		t.Fatalf("ParsePublicInputsRS2048: %v", err)
	}
	if parsed.Challenge != message {
		t.Errorf("Challenge: got %q, want %q", parsed.Challenge, message)
	}
}
