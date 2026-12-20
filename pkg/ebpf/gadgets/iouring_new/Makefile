IMAGE?=iouring_new
TAG?=latest

# IG_HEADERS_SOURCE is an inspektor-gadget checkout that holds this folder: the
# gadget is then built with its headers instead of the ones of the builder
# image. `make gadgets` in the repository root sets it. Empty: builder headers.
IG_HEADERS_SOURCE?=

build:
	sudo TMPDIR=$$TMPDIR IG_SOURCE_PATH="$(IG_HEADERS_SOURCE)" ig image build -t $(IMAGE):$(TAG) .

build-with-metadata:
	sudo TMPDIR=$$TMPDIR IG_SOURCE_PATH="$(IG_HEADERS_SOURCE)" ig image build -t $(IMAGE):$(TAG) . --update-metadata

run:
	sudo ig run $(IMAGE):$(TAG) --verify-image=false -o jsonpretty

build-and-run: build run
