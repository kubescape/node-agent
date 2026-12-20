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
builder image. `make gadgets` in the repository root builds it against those
headers. A build in this folder with the plain `ig image build` command below
only compiles when the folder is inside a checkout of the fork and
`IG_SOURCE_PATH` names that checkout (the `build` target of the `Makefile`
here, with `IG_HEADERS_SOURCE`).

```bash
cd pkg/ebpf/gadgets/ssh
sudo ig image build -t ssh:latest .
```

### Run
```bash
sudo ig run ssh:latest --verify-image=false
```

### Development
- eBPF program: `program.bpf.c`
- Event schema: `program.h`
- Metadata and columns: `gadget.yaml`
