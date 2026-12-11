CLANG ?= clang
ARCH_INCLUDE := /usr/include/$(shell gcc -dumpmachine)

bpf/xdp_lb.o: bpf/xdp_lb.c
	$(CLANG) -O2 -g -target bpf -I$(ARCH_INCLUDE) -Wall -Werror -c $< -o $@

.PHONY: check clean
check: bpf/xdp_lb.o
	python3 -m py_compile src/*.py

clean:
	rm -rf bpf/xdp_lb.o src/__pycache__
