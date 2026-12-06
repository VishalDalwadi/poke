package platform

// The eBPF object is generated with clang and committed, so building poke
// needs neither clang nor kernel headers. Regenerate after editing
// bpf/dropwatch.c with: go generate ./internal/platform
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -target bpfel -cflags "-O2 -g -Wall" dropwatch bpf/dropwatch.c
