CFLAGS = -O2 -g -target bpf -I/usr/include/$(shell uname -m)-linux-gnu

all: bpf/stamp.bpf.o bpf/drop.bpf.o

bpf/%.bpf.o: bpf/%.bpf.c
	clang $(CFLAGS) -c $< -o $@

clean:
	rm -f bpf/*.o
