# make smoke-quick  replay the libcsv sample with 30 s of AFL++, through the
#               DIODE stage: a few minutes, checks that every step runs
# make smoke    replay the libcsv sample through the readout, without a model
# make login    sign in for the model steps; kept in ./work, asked once
# make shell    a shell in the image, with ./work as its volume
# make image    build the image from source (see image/Makefile)
#
# The work directory is ./work beside this file; override with WORK=/path.

ROOT := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
include $(ROOT)/image/versions.env
WORK ?= $(ROOT)/work
SECURE = --security-opt seccomp=$(ROOT)/seccomp.json -e ANTHROPIC_API_KEY
MOUNT = -v $(WORK):/work $(IMAGE):$(TAG)

smoke:
	mkdir -p $(WORK)
	docker run --rm $(SECURE) $(MOUNT) brcov replay libcsv --name smoke --to phase3

smoke-quick:
	mkdir -p $(WORK)
	docker run --rm $(SECURE) $(MOUNT) brcov replay libcsv --name quick --quick --force

login:
	mkdir -p $(WORK)
	docker run --rm -it $(MOUNT) brcov login

shell:
	mkdir -p $(WORK)
	docker run --rm -it $(SECURE) $(MOUNT) bash

image:
	$(MAKE) -C $(ROOT)/image image

.PHONY: smoke smoke-quick login shell image
