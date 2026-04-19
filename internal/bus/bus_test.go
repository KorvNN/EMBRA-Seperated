package bus

import (
	"testing"

	"embra/internal/event"
)

func TestPublishSubscribe(t *testing.T) {
	b := New()
	ch := b.Subscribe(4)

	ev := event.New(event.SourceEmbra, event.TypeAlert)
	b.Publish(ev)

	select {
	case got := <-ch:
		if got != ev {
			t.Error("yayınlanan event abonede aynı gelmedi")
		}
	default:
		t.Fatal("abone kanalında event yok")
	}
}

func TestPublishDropsWhenFull(t *testing.T) {
	b := New()
	_ = b.Subscribe(1) // 1'lik buffer, hiç okunmayacak

	b.Publish(event.New(event.SourceEmbra, event.TypeAlert)) // buffer'a girer
	b.Publish(event.New(event.SourceEmbra, event.TypeAlert)) // düşer

	if b.Dropped() != 1 {
		t.Errorf("1 düşen event bekleniyordu, %d var", b.Dropped())
	}
}

func TestMultipleSubscribers(t *testing.T) {
	b := New()
	a := b.Subscribe(2)
	c := b.Subscribe(2)

	b.Publish(event.New(event.SourceEmbra, event.TypeNetConnect))

	if len(a) != 1 || len(c) != 1 {
		t.Errorf("her iki abone de 1 event almalıydı: a=%d c=%d", len(a), len(c))
	}
}
