package correlate

import (
	"testing"

	"embra/internal/event"
)

// Bu dosya data_destruction zincirinin sınır durumlarını kurcalar: Firefox
// cache-temizliği FP senaryosu (yalnız mass_delete, defalarca) ve alarmın
// oto-tepki sözleşmesine (rule_source=correlation) uygunluğu.

// Canlı FP senaryosu: tarayıcı cache thread'i pencere içinde arka arkaya
// mass_delete eşiğini aşar ama izlenen yolda hiç silme yapmaz — zincir
// TAMAMLANMAMALI, tek bir korelasyon alarmı bile üretilmemeli.
func TestFirefoxCacheChurnAloneNeverAlarms(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 2066, 1538, "/usr/lib/firefox/firefox", nil))
	for i := 0; i < 5; i++ {
		c.Handle(ev(event.TypeMassDelete, 2066, 1538, "/usr/lib/firefox/firefox", nil))
	}
	if len(*out) != 0 {
		t.Fatalf("yalnız mass_delete data_destruction üretmemeliydi: %+v", *out)
	}
}

// data_destruction alarmı responder'ın tek tetikleyici sözleşmesini
// karşılamalı: rule_source=correlation + dolu correlation adı. Bu alanlar
// kayarsa oto-tepki sessizce kopar — burada sabitlenir.
func TestDataDestructionAlarmSatisfiesResponderContract(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeMassDelete, 900, 1, "", nil))
	c.Handle(ev(event.TypeUnlink, 900, 1, "", map[string]string{"path": "/var/log/wtmp"}))
	if len(*out) != 1 {
		t.Fatalf("1 alarm bekleniyordu: %d", len(*out))
	}
	a := (*out)[0]
	if a.Type != event.TypeAlert || a.Fields["rule_source"] != "correlation" ||
		a.Fields["correlation"] == "" || a.PID != 900 {
		t.Fatalf("alarm oto-tepki sözleşmesine uymuyor: %+v", a)
	}
	if a.Fields["technique"] != "T1485" {
		t.Fatalf("ATT&CK tekniği taşınmalı: %+v", a.Fields)
	}
}

// Path alanı olmayan unlink (Fields nil/eksik) panic'lememeli ve yine de
// zinciri tamamlayabilmeli — mesajda path boş kalır, alarm düşer.
func TestDataDestructionUnlinkWithoutPathField(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeMassDelete, 910, 1, "", nil))
	c.Handle(ev(event.TypeUnlink, 910, 1, "", nil))
	if len(*out) != 1 {
		t.Fatalf("path'siz unlink zinciri yine de tamamlamalıydı: %d", len(*out))
	}
}
