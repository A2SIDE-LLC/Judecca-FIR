JUDECCA ?= ./judecca-selfhost
RELEASE_URL := https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.1.0/judecca-selfhost-linux-x86_64

.PHONY: download-seed selfhost galaga test clean

download-seed:
	curl -fsSL "$(RELEASE_URL)" -o judecca-selfhost
	chmod +x judecca-selfhost
	./judecca-selfhost --version

selfhost:
	$(JUDECCA) selfc build-standalone ./judecca-selfhost.new \
		--self-dir compiler-self --driver-c runtime/selfhost_driver.c
	mv ./judecca-selfhost.new ./judecca-selfhost
	./judecca-selfhost --version

galaga:
	$(JUDECCA) build examples/galaga.jds --with-stdlib --function main -o ./galaga

test:
	JUDECCA_BIN="$(JUDECCA)" bash tests/run_tests.sh

clean:
	rm -f ./galaga ./judecca-selfhost.new
