package execmon

import (
	"bytes"
	"encoding/binary"
	"testing"

	"embra/internal/event"
)

// Rock A0 sınır durumları: ABI decode dayanıklılığı, security-ring'e taşınan
// sınıfların filtre/severity sözleşmeleri ve outcome kombinasyonları.

// 304 baytlık ham kayıt, NUL'suz 256 baytlık path ile decode edilebilmeli;
// cString taşmadan keser.
func TestSecurityEventDecodeFullPathNoNul(t *testing.T) {
	se := securityEvent{PID: 42, Kind: kindUnlink, Aux: 0, Outcome: outcomeSuccess}
	for i := range se.Filename {
		se.Filename[i] = 'a' // 256 bayt, NUL yok
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &se); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 304 {
		t.Fatalf("ABI boyutu 304 olmalı: %d", buf.Len())
	}
	var got securityEvent
	if err := binary.Read(bytes.NewReader(buf.Bytes()), binary.LittleEndian, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p := cString(got.Filename[:]); len(p) != 256 {
		t.Fatalf("NUL'suz path tam uzunlukta okunmalı: %d", len(p))
	}
}

// Security-ring'e taşınan open yolu: watchlist dışı path yayınlanmaz —
// kernel kaba filtresinden sızsa bile userspace classifyOpen kapısı tutar.
func TestSecurityOpenUnwatchedPathSuppressed(t *testing.T) {
	se := &securityEvent{PID: 4242, Kind: kindOpen, Aux: oRdonly, Outcome: outcomeSuccess}
	copy(se.Filename[:], "/etc/hostname") // watchlist'te read-severity'si olmayan yol
	if ev := toSecurityEvent(se, "kroven"); ev != nil {
		t.Fatalf("watchlist dışı open yayınlanmamalıydı: %+v", ev)
	}
}

// Taşınan sınıflarda outcome severity politikası: denied bir kademe düşer,
// failed low'a sabitlenir; alanlar outcome/errno taşır.
func TestMovedClassesOutcomePolicy(t *testing.T) {
	mk := func(kind uint32, path string, aux uint32, outcome uint8, err int32) *event.Event {
		se := &securityEvent{PID: 4243, Kind: kind, Aux: aux, Outcome: outcome, Err: err}
		copy(se.Filename[:], path)
		return toSecurityEvent(se, "root")
	}
	// unlink: high → denied high-1=medium → failed low
	if ev := mk(kindUnlink, "/var/log/auth.log", 0, outcomeDenied, 13); ev == nil || ev.Severity != "medium" {
		t.Fatalf("denied unlink medium olmalı: %+v", ev)
	}
	if ev := mk(kindUnlink, "/var/log/auth.log", 0, outcomeFailed, 2); ev == nil || ev.Severity != "low" {
		t.Fatalf("failed unlink low olmalı: %+v", ev)
	}
	// mount sandbox-yolu low: success'te low kalır
	if ev := mk(kindMount, "/run/credentials/x", 0, outcomeSuccess, 0); ev == nil || ev.Severity != "low" {
		t.Fatalf("sandbox mount low kalmalı: %+v", ev)
	}
	// rawsock AF_PACKET denied → medium-1=low, errno alanı dolu
	se := &securityEvent{PID: 4244, Kind: kindRawSock, Aux: 17, Outcome: outcomeDenied, Err: 1}
	ev := toSecurityEvent(se, "kroven")
	if ev == nil || ev.Severity != "low" || ev.Fields["errno"] != "1" || ev.Fields["outcome"] != "denied" {
		t.Fatalf("denied AF_PACKET low+errno olmalı: %+v", ev)
	}
}

// openat2 flag decode'u: kısa buffer geçersiz, üst 32 bit çöpü alt bitleri bozmaz.
func TestDecodeOpenHowFlagsBounds(t *testing.T) {
	if _, ok := decodeOpenHowFlags([]byte{1, 2, 3}); ok {
		t.Fatal("kısa buffer geçersiz olmalı")
	}
	raw := make([]byte, 16)
	binary.LittleEndian.PutUint64(raw, 0xdeadbeef00000000|uint64(oWronly|oCreat))
	flags, ok := decodeOpenHowFlags(raw)
	if !ok || flags != oWronly|oCreat {
		t.Fatalf("alt 32 bit flag'leri korunmalı: %o", flags)
	}
}
