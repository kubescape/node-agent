// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// memread: the helper of the TestGadgetProcessMemory* kernel tests. Each
// command prints "ok" and exits 0 when the kernel allowed the access, or
// prints the error and exits 1. Build it static: gcc -static -O2 -o memread memread.c
//
//   memread OP PID        OP on the process PID
//   memread OP child      OP on a child it starts (and kills after)
//   memread wait OP PID   OP on PID after a line on stdin; it opens no file
//                         after the line (ptrace seize only)
//   memread self          mem, vm and env on the process itself
//   memread traceme       a child calls PTRACE_TRACEME and stops; the parent
//                         reads its memory with PTRACE_PEEKDATA (the known
//                         limit: no ptrace_access_check is asked)
//
// OP: mem (open /proc/PID/mem for reading), vm (process_vm_readv; at an
// unmapped address of another process, where the permission check comes
// first, so EFAULT is allowed), seize (ptrace(PTRACE_SEIZE), released at
// exit), env (open /proc/PID/environ).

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

static char mark = 'm';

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

static int vm_read(int pid)
{
	char buf[1];
	void *remote = pid == getpid() ? (void *)&mark : (void *)0x1000;
	struct iovec local = { buf, 1 }, rem = { remote, 1 };

	if (process_vm_readv(pid, &local, 1, &rem, 1, 0) < 0 && errno != EFAULT)
		return fail("vm", pid);
	return 0;
}

static int run(const char *op, int pid)
{
	if (!strcmp(op, "mem"))
		return open_proc("mem", pid);
	if (!strcmp(op, "vm"))
		return vm_read(pid);
	if (!strcmp(op, "env"))
		return open_proc("environ", pid);
	if (!strcmp(op, "seize")) {
		if (ptrace(PTRACE_SEIZE, pid, 0, 0) < 0)
			return fail("seize", pid);
		return 0;
	}
	fprintf(stderr, "unknown op %s\n", op);
	return 2;
}

static int traceme(void)
{
	long word;
	int pid = fork(), rc = 0;

	if (pid < 0)
		return fail("fork", 0);
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0)
			_exit(3);
		raise(SIGSTOP);
		_exit(0);
	}
	if (waitpid(pid, NULL, 0) != pid)
		return fail("waitpid", pid);
	errno = 0;
	word = ptrace(PTRACE_PEEKDATA, pid, &mark, 0);
	if (errno)
		rc = fail("peekdata", pid);
	else if ((char)word != mark) {
		printf("peekdata %d: read %#lx\n", pid, word);
		rc = 1;
	}
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return rc;
}

int main(int argc, char **argv)
{
	char line[16];
	int pid, rc;

	if (argc == 2 && !strcmp(argv[1], "traceme")) {
		rc = traceme();
	} else if (argc == 2 && !strcmp(argv[1], "self")) {
		pid = getpid();
		rc = run("mem", pid) | run("vm", pid) | run("env", pid);
	} else if (argc == 4 && !strcmp(argv[1], "wait")) {
		setvbuf(stdout, NULL, _IONBF, 0);
		printf("ready\n");
		if (!fgets(line, sizeof(line), stdin))
			return 2;
		rc = run(argv[2], atoi(argv[3]));
	} else if (argc == 3 && !strcmp(argv[2], "child")) {
		pid = fork();
		if (pid < 0)
			return fail("fork", 0);
		if (pid == 0) {
			pause();
			_exit(0);
		}
		rc = run(argv[1], pid);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
	} else if (argc == 3) {
		rc = run(argv[1], atoi(argv[2]));
	} else {
		fprintf(stderr, "usage: memread OP PID|child | wait OP PID | self | traceme\n");
		return 2;
	}
	if (!rc)
		printf("ok\n");
	return rc;
}
