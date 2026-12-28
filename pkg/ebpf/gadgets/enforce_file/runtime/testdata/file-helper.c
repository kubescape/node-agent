// SPDX-License-Identifier: Apache-2.0
// file-helper is FILE_HELPER_BINARY of the enforce_file kernel tests
// (runtime_kernel_test.go, pending_kernel_test.go). Build it static:
//
//	cc -O2 -static -o file-helper file-helper.c
//
// Each command does one system call that the tests judge. On failure it
// prints "<command> <argument>: <strerror> (errno <n>)" and exits 1 (4 for
// tmpfile-link when the file system has no O_TMPFILE).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

static const char *cmd = "", *arg = "";

static int fail(void)
{
	int e = errno;

	// The number, for tests that judge the errno, not the message.
	fprintf(stderr, "%s %s: %s (errno %d)\n", cmd, arg, strerror(e), e);
	return 1;
}

static int set(const char *path, const char *name, const void *value, size_t size)
{
	return setxattr(path, name, value, size, 0) ? fail() : 0;
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: %s COMMAND ARG [ARG]\n", argv[0]);
		return 2;
	}
	cmd = argv[1];
	arg = argv[2];
	if (!strcmp(cmd, "exchange") && argc == 4)
		return syscall(SYS_renameat2, AT_FDCWD, argv[2], AT_FDCWD, argv[3], RENAME_EXCHANGE) ? fail() : 0;
	if (!strcmp(cmd, "chroot-read") && argc == 4) {
		char buf[256];
		int fd;

		if (chroot(argv[2]) || chdir("/"))
			return fail();
		arg = argv[3];
		fd = open(argv[3], O_RDONLY);
		if (fd < 0 || read(fd, buf, sizeof(buf)) < 0)
			return fail();
		return 0;
	}
	if (!strcmp(cmd, "setcap")) {
		// struct vfs_cap_data, revision 2: CAP_NET_RAW permitted.
		uint32_t cap[5] = { 0x02000000, 1U << 13, 0, 0, 0 };
		return set(arg, "security.capability", cap, sizeof(cap));
	}
	if (!strcmp(cmd, "setacl")) {
		// u::rw,g::r,o::rw (mode 646): header, then {tag, perm, id} entries.
		struct { uint16_t tag, perm; uint32_t id; } e[3] = {
			{ 0x01, 6, UINT32_MAX }, { 0x04, 4, UINT32_MAX }, { 0x20, 6, UINT32_MAX },
		};
		char value[4 + sizeof(e)];
		uint32_t version = 2;

		memcpy(value, &version, 4);
		memcpy(value + 4, e, sizeof(e));
		return set(arg, "system.posix_acl_access", value, sizeof(value));
	}
	if (!strcmp(cmd, "setuser"))
		return set(arg, "user.r2", "1", 1);
	if (!strcmp(cmd, "setsec"))
		return set(arg, "security.test", "1", 1);
	if (!strcmp(cmd, "rmuser"))
		return removexattr(arg, "user.r2") ? fail() : 0;
	if (!strcmp(cmd, "rmacl"))
		return removexattr(arg, "system.posix_acl_access") ? fail() : 0;
	if (!strcmp(cmd, "futime")) {
		struct timespec epoch[2] = { { 0, 0 }, { 0, 0 } };
		int fd = open(arg, O_RDONLY);

		return fd < 0 || futimens(fd, epoch) ? fail() : 0;
	}
	if (!strcmp(cmd, "tmpfile-link") && argc == 4) {
		char proc[64];
		int fd = open(argv[2], O_TMPFILE | O_WRONLY, 0644);

		if (fd < 0 && (errno == EOPNOTSUPP || errno == EISDIR)) {
			fail();
			return 4;
		}
		if (fd < 0 || write(fd, "evil\n", 5) != 5)
			return fail();
		snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
		arg = argv[3];
		return linkat(AT_FDCWD, proc, AT_FDCWD, argv[3], AT_SYMLINK_FOLLOW) ? fail() : 0;
	}
	if (!strcmp(cmd, "fork")) {
		pid_t pid = fork();

		if (pid < 0)
			return fail();
		if (pid == 0)
			_exit(0);
		return waitpid(pid, NULL, 0) < 0 ? fail() : 0;
	}
	fprintf(stderr, "unknown command %s\n", cmd);
	return 2;
}
