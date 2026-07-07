CLANG       ?= clang
CFLAGS      := -O2 -g -Wall -target bpf
BPF_SRC     := bpf/syscall_counter.c
BPF_OBJ     := bpf/syscall_counter.o

.PHONY: all compile-bpf generate build check check-go check-web clean

all: generate build

compile-bpf:
	$(CLANG) $(CFLAGS) -I./bpf -c $(BPF_SRC) -o $(BPF_OBJ)
	@echo "✓ BPF object derlendi: $(BPF_OBJ)"

generate:
	cd internal/ebpf && go generate ./...
	@echo "✓ Go wrapper kodu üretildi"

build:
	CGO_ENABLED=0 go build -o bin/embra ./cmd/embra/
	@echo "✓ Binary hazır: bin/embra"

check: check-go check-web
	@echo "✓ Tüm kalite kontrolleri geçti"

check-go:
	go test ./...
	go vet ./...

check-web:
	cd frontend && npm run lint
	cd frontend && ./node_modules/.bin/tsc --noEmit

clean:
	rm -f $(BPF_OBJ) bin/embra
	rm -f internal/ebpf/syscall_counter_bpf*.go
	rm -f internal/ebpf/syscall_counter_bpf*.o
