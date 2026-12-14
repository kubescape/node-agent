// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2019 Facebook
// Copyright (c) 2020 Netflix

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include <gadget/buffer.h>
#include <gadget/common.h>
#include <gadget/filter.h>
#include <gadget/macros.h>
#include <gadget/types.h>
#include <gadget/user_stack_map.h>
#include "filesystem_patched.h"

#define TASK_RUNNING 0
#define NAME_MAX 255

struct args_t {
	const char *fname;
	int flags;
	__u16 mode;
	int dfd;
};

struct event {
	gadget_timestamp timestamp_raw;
	struct gadget_process proc;
	/* Thread group ID of the process as seen in its own (innermost) PID
	 * namespace, i.e. the number the process sees for itself in /proc.
	 * 0 when unknown. */
	__u32 nspid;
	/* Path of the executable of the thread group (current->mm->exe_file),
	 * read when the open happens. Empty when unknown (kernel thread, read
	 * failure). */
	char exepath[GADGET_PATH_MAX];

	gadget_errno error_raw;
	__u32 fd;
	gadget_file_flags flags_raw;
	gadget_file_mode mode_raw;
	struct gadget_user_stack ustack;
	char fname[NAME_MAX];
	char fpath[GADGET_PATH_MAX];
	int dfd;
};

const volatile bool targ_failed = false;
const volatile bool paths = false;

GADGET_PARAM(targ_failed);
GADGET_PARAM(paths);

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, u32);
	__type(value, struct args_t);
} start SEC(".maps");

/* Ring buffer size in bytes; inspektor-gadget sets the events map size from
 * this parameter when the gadget loads. 256 KiB holds about 180 open events
 * (an event is about 1.4 KiB). A host with bursts of short processes, such
 * as a CI runner, can fill it; the kernel then drops every open of whole
 * processes. The openEventsBufferBytes config sets a bigger size. A value
 * must be a power of two and at least one page. See docs/features/trace-open-ring-buffer.md. */
const volatile __u32 events_max_entries = 256 * 1024;
GADGET_PARAM(events_max_entries);

GADGET_TRACER_MAP(events, 256 * 1024);

GADGET_TRACER(open, events, event);

static __always_inline int trace_enter(int dfd, const char *filename, int flags,
				       __u16 mode)
{
	__u64 pid = bpf_get_current_pid_tgid();

	if (gadget_should_discard_data_current())
		return 0;

	struct args_t args = {};
	args.fname = filename;
	args.flags = flags;
	args.mode = mode;
	args.dfd = dfd;
	bpf_map_update_elem(&start, &pid, &args, 0);

	return 0;
}

/* The enter side is a kprobe on the syscall function, not the
 * syscalls:sys_enter_open* tracepoint: on some kernels BPF on the enter
 * tracepoint of a syscall that reads user memory runs only on one CPU, and an
 * open whose enter side is missed has no start entry, so its exit is dropped.
 * See docs/features/syscall-enter-ksyscall.md. */
#ifndef __TARGET_ARCH_arm64
SEC("kprobe/sys_open")
int BPF_KSYSCALL(ig_open_e, const char *filename, int flags, __u16 mode)
{
	return trace_enter(AT_FDCWD, filename, flags, mode);
}
#endif /* !__TARGET_ARCH_arm64 */

SEC("kprobe/sys_openat")
int BPF_KSYSCALL(ig_openat_e, int dfd, const char *filename, int flags,
		 __u16 mode)
{
	return trace_enter(dfd, filename, flags, mode);
}

/* current_ns_tgid returns the thread group ID of the current task in the
 * innermost PID namespace of its thread group leader, or 0 if it cannot be
 * read. It is the PID a containerized process sees for itself in /proc, so
 * rules can tell an open of its own /proc/<pid>/... from another process's.
 */
static __always_inline __u32 current_ns_tgid(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
	struct upid upid = {};
	unsigned int level;

	if (!pid)
		return 0;
	level = BPF_CORE_READ(pid, level);
	if (bpf_core_read(&upid, sizeof(upid), &pid->numbers[level]))
		return 0;
	return upid.nr;
}

/* read_current_exepath writes the path of current->mm->exe_file into buf.
 * mm and exe_file are shared by every thread of the process, so a worker
 * thread reports the program's binary, not a per-thread name. On failure,
 * buf is left empty so userspace sees "unknown".
 */
static __always_inline void read_current_exepath(char *buf)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct file *exe_file = BPF_CORE_READ(task, mm, exe_file);
	char *c_path;

	buf[0] = '\0';
	if (!exe_file)
		return;
	c_path = get_path_str(&exe_file->f_path);
	if (!c_path)
		return;
	if (bpf_probe_read_kernel_str(buf, GADGET_PATH_MAX, c_path) <= 0)
		buf[0] = '\0';
}

static __always_inline int trace_exit(struct syscall_trace_exit *ctx)
{
	struct event *event;
	struct args_t *ap;
	long int ret;
	__u32 fd;
	__s32 errval;
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	// pid from kernel po
	u32 pid = (u32)pid_tgid;

	ap = bpf_map_lookup_elem(&start, &pid);
	if (!ap)
		return 0; /* missed entry */
	ret = ctx->ret;
	if (targ_failed && ret >= 0)
		goto cleanup; /* want failed only */

	event = gadget_reserve_buf(&events, sizeof(*event));
	if (!event)
		goto cleanup;

	fd = 0;
	errval = 0;
	event->fpath[0] = '\0';
	if (ret >= 0) {
		fd = ret;

		if (paths) {
			long r = read_full_path_of_open_file_fd(
				fd, (char *)event->fpath, sizeof(event->fpath));
			if (r <= 0)
				event->fpath[0] = '\0';
		}
	} else {
		errval = -ret;
	}

	if (paths && event->fpath[0] == '\0') {
		char first = 0;
		bpf_probe_read_user(&first, 1, ap->fname);
		if (first != 0 && first != '/') {
			long r = read_full_path_of_dfd_rel(
				ap->dfd, ap->fname, (char *)event->fpath);
			if (r <= 0)
				event->fpath[0] = '\0';
		}
	}

	/* event data */
	gadget_process_populate(&event->proc);
	event->nspid = current_ns_tgid();
	read_current_exepath(event->exepath);
	/* trace_open is a tracepoint gadget: OTel symbolization is not available
	 * for tracepoint programs, but the plain user stack is still collected
	 * and symbolized by the symbol-table symbolizer.
	 */
	gadget_get_user_stack_from_tracepoint(ctx, &event->ustack);

	bpf_probe_read_user_str(&event->fname, sizeof(event->fname), ap->fname);
	event->flags_raw = ap->flags;
	event->mode_raw = ap->mode;
	event->error_raw = errval;
	event->fd = fd;
	event->dfd = ap->dfd;
	event->timestamp_raw = bpf_ktime_get_boot_ns();

	/* emit event */
	gadget_submit_buf(ctx, &events, event, sizeof(*event));

cleanup:
	bpf_map_delete_elem(&start, &pid);
	return 0;
}

#ifndef __TARGET_ARCH_arm64
SEC("tracepoint/syscalls/sys_exit_open")
int ig_open_x(struct syscall_trace_exit *ctx)
{
	return trace_exit(ctx);
}
#endif /* !__TARGET_ARCH_arm64 */

SEC("tracepoint/syscalls/sys_exit_openat")
int ig_openat_x(struct syscall_trace_exit *ctx)
{
	return trace_exit(ctx);
}

char LICENSE[] SEC("license") = "GPL";
