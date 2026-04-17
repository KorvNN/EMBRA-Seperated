CLANG       ?= clang
CFLAGS      := -O2 -g -Wall -target bpf
BPF_SRC     := bpf/syscall_counter.c
BPF_OBJ     := bpf/syscall_counter.o

.PHONY: all generate build clean

all: generate build

compile-bpf:
	$(CLANG) $(CFLAGS) -I./bpf -c $(BPF_SRC) -o $(BPF_OBJ)
	@echo "✓ BPF object derlendi: $(BPF_OBJ)"

generate:
	cd internal/ebpf && go generate ./...
	@echo "✓ Go wrapper kodu üretildi"

build:
	CGO_ENABLED=0 go build -o bin/sysward ./cmd/sysward/
	@echo "✓ Binary hazır: bin/sysward"

clean:
	rm -f $(BPF_OBJ) bin/sysward
	rm -f internal/ebpf/syscall_counter_bpf*.go
	rm -f internal/ebpf/syscall_counter_bpf*.o
