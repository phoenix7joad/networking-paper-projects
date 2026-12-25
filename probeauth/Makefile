CFLAGS = -O2 -g -target bpf -I/usr/include/$(shell uname -m)-linux-gnu

bpf/tamper.bpf.o: bpf/tamper.bpf.c
	clang $(CFLAGS) -c $< -o $@

clean:
	rm -f bpf/*.o
