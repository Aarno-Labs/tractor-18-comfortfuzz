# make image    build the image from source (about an hour the first time)
#
# versions.env names every source and version; override on the command line,
# for example: make image LLVM_SRC=/path/to/llvm APPS_SRC=/path/to/apps
# Running the image (shell, login, smoke) is in the Makefile one level up.

include versions.env

image:
	docker buildx build --load -t $(IMAGE):$(TAG) -f Dockerfile \
	    --build-context llvm-src=$(LLVM_SRC) \
	    --build-context pipeline=$(PIPELINE_SRC) \
	    --build-context apps=$(APPS_SRC) \
	    --build-arg UBUNTU=$(UBUNTU) \
	    --build-arg AFLPP_DEB=$(AFLPP_DEB) \
	    --build-arg CLAUDE_CLI=$(CLAUDE_CLI) \
	    --build-arg Z3_URL=$(Z3_URL) --build-arg Z3_SHA256=$(Z3_SHA256) --build-arg Z3_VERSION=$(Z3_VERSION) \
	    --build-arg IMAGE_VERSION=$(TAG) $(if $(LINK_JOBS),--build-arg LINK_JOBS=$(LINK_JOBS)) \
	    .

.PHONY: image
