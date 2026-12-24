// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// memread: the helper of TestGadgetProcessMemory. Each command prints "ok"
// and exits 0 when the kernel allowed the access, or prints the error and
// exits 1. Build it static: gcc -static -O2 -o memread memread.c
//
//   memread mem PID     open /proc/PID/mem for reading
//   memread vm PID      process_vm_readv from PID (an unmapped address: the
//                       permission check comes first, so EFAULT is allowed)
//   memread seize PID   ptrace(PTRACE_SEIZE) PID (released at exit)
//   memread env PID     open /proc/PID/environ
//   memread self        mem, vm and env on the process itself
//   memread child       mem, vm and seize on a child it started (its environ
//                       is another process's: the otherProcess rule judges it)

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int fail(const char *what, int pid)
{
	printf("%s %d: %s\n", what, pid, strerror(errno));
	return 1;
}

static int open_proc(const char *file, int pid)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/%s", pid, file);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return fail(file, pid);
	close(fd);
	return 0;
}

static int vm_read(int pid, void *remote)
{
	char buf[1];
	struct iovec local = { buf, 1 }, rem = { remote, 1 };

	if (process_vm_readv(pid, &local, 1, &rem, 1, 0) < 0 && errno != EFAULT)
		return fail("vm", pid);
	return 0;
}

static int seize(int pid)
{
	if (ptrace(PTRACE_SEIZE, pid, 0, 0) < 0)
		return fail("seize", pid);
	return 0;
}

// all reads pid's memory three ways (ptrace attach only for a child), and
// the process's own environ; remote is a readable address there.
static int all(int pid, void *remote)
{
	if (pid == getpid())
		return open_proc("mem", pid) | vm_read(pid, remote) | open_proc("environ", pid);
	return open_proc("mem", pid) | vm_read(pid, remote) | seize(pid);
}

int main(int argc, char **argv)
{
	static char mark = 'm';
	void *unmapped = (void *)0x1000;
	int pid, rc;

	if (argc == 3 && !strcmp(argv[1], "mem"))
		rc = open_proc("mem", atoi(argv[2]));
	else if (argc == 3 && !strcmp(argv[1], "vm"))
		rc = vm_read(atoi(argv[2]), unmapped);
	else if (argc == 3 && !strcmp(argv[1], "seize"))
		rc = seize(atoi(argv[2]));
	else if (argc == 3 && !strcmp(argv[1], "env"))
		rc = open_proc("environ", atoi(argv[2]));
	else if (argc == 2 && !strcmp(argv[1], "self"))
		rc = all(getpid(), &mark);
	else if (argc == 2 && !strcmp(argv[1], "child")) {
		pid = fork();
		if (pid < 0)
			return fail("fork", 0);
		if (pid == 0) {
			pause();
			_exit(0);
		}
		rc = all(pid, &mark);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
	} else {
		fprintf(stderr, "usage: memread mem|vm|seize|env PID | self | child\n");
		return 2;
	}
	if (!rc)
		printf("ok\n");
	return rc;
}
