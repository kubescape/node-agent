### SSH Gadget

Detect SSH connections by scanning TCP payload for "SSH-" signature and emit events with network and process metadata.

### What it reports
- **timestamp_raw**: Monotonic timestamp (ns)
- **netns_id**: Network namespace ID
- **process**: PID, TID, PPID, UID, GID, command, and image data captured by Inspektor Gadget
- **src**: Source IP and port
- **dst**: Destination IP and port

Field descriptions live in `gadget.yaml`.

### Build

The program uses `gadget_should_discard_packet`, which is in the headers of the
inspektor-gadget fork that `go.mod` pins and not in the ones of the upstream
builder image, so a plain `ig image build` in this folder does not compile.
Build it from the repository root, which checks out the pinned fork commit,
copies the gadgets into it and builds them against its headers:

```bash
make gadgets SKIP_PRODUCT_IMAGES=1
```

The `build` and `build-with-metadata` targets of the `Makefile` here are what
that runs; on their own they need `IG_HEADERS_SOURCE=<fork checkout>` and the
folder inside that checkout.

### Run
```bash
sudo ig run ssh:latest --verify-image=false
```

### Development
- eBPF program: `program.bpf.c`
- Event schema: `program.h`
- Metadata and columns: `gadget.yaml`
