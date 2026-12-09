// Kernel types definitions
#include <vmlinux.h>

// eBPF helpers signatures
// Check https://man7.org/linux/man-pages/man7/bpf-helpers.7.html to learn
// more about different available helpers
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Inspektor Gadget buffer
#include <gadget/buffer.h>

// Helpers to handle common data
#include <gadget/common.h>

// Inspektor Gadget macros
#include <gadget/macros.h>

// Inspektor Gadget filtering
#include <gadget/filter.h>

// Inspektor Gadget types
#include <gadget/types.h>

// Inspektor Gadget mntns
#include <gadget/mntns.h>

// Inspektor Gadget filesystem
#include <gadget/filesystem.h>

#include "program.h"
#include "exe_path.h"
#include "upper_layer.h"

// events is the name of the buffer map and 1024 * 256 (256KB) is its size.
GADGET_TRACER_MAP(events, 1024 * 256);

// Define a tracer
GADGET_TRACER(kmod, events, event);

// A kprobe on the syscall function, not the syscalls:sys_enter_* tracepoint:
// on some kernels BPF on the enter tracepoint of a syscall that reads user
// memory runs only on one CPU. See docs/features/syscall-enter-ksyscall.md.
SEC("kprobe/sys_init_module")
int BPF_KSYSCALL(trace_enter_init_module, void *umod, unsigned long len,
                 const char *uargs)
{
    if (gadget_should_discard_data_current()) {
        return 0;
    }

    struct event *event;
    event = gadget_reserve_buf(&events, sizeof(*event));
    if (!event) {
        return 0;
    }

    // Populate the process data into the event.
    gadget_process_populate(&event->proc);

    // Set syscall name
    bpf_probe_read_str(&event->syscall, sizeof(event->syscall), "init_module");

    // The first argument of init_module is the module image, not its name:
    // this reads its first bytes (the ELF header).
    if (umod != NULL) {
        bpf_probe_read_user_str(&event->module, sizeof(event->module), umod);
    }

    // Read executable path
    read_exe_path(event->exepath, sizeof(event->exepath));

    event->upper_layer = has_upper_layer();

    event->timestamp_raw = bpf_ktime_get_boot_ns();

    gadget_submit_buf(ctx, &events, event, sizeof(*event));
    return 0;
}

// A kprobe on the syscall function, not the syscalls:sys_enter_* tracepoint:
// on some kernels BPF on the enter tracepoint of a syscall that reads user
// memory runs only on one CPU. See docs/features/syscall-enter-ksyscall.md.
SEC("kprobe/sys_finit_module")
int BPF_KSYSCALL(trace_enter_finit_module, int fd, const char *uargs,
                 int flags)
{
    if (gadget_should_discard_data_current()) {
        return 0;
    }

    struct event *event;
    event = gadget_reserve_buf(&events, sizeof(*event));
    if (!event) {
        return 0;
    }

    // Populate the process data into the event.
    gadget_process_populate(&event->proc);

    // Set syscall name
    bpf_probe_read_str(&event->syscall, sizeof(event->syscall), "finit_module");

    // For finit_module, the file descriptor is the first argument
    // Use the new function to resolve the file path from the file descriptor
    int fd_num = fd;
    long path_result = read_full_path_of_open_file_fd(fd_num, event->module, sizeof(event->module));
    if (path_result < 0) {
        // If we can't resolve the path, mark it as unknown
        bpf_probe_read_str(&event->module, sizeof(event->module), "<fd>");
    }

    // Read executable path
    read_exe_path(event->exepath, sizeof(event->exepath));

    event->upper_layer = has_upper_layer();

    event->timestamp_raw = bpf_ktime_get_boot_ns();

    gadget_submit_buf(ctx, &events, event, sizeof(*event));
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
