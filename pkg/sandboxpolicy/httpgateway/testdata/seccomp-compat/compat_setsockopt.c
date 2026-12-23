// Sets IP_OPTIONS on a TCP socket through the 32-bit entry (int 0x80), then natively.
// Last line RESULT=allowed (the 32-bit call worked) or RESULT=blocked (EPERM, ENOSYS or SIGSYS), exit 0;
// anything else is an error (exit 2).
#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define NR_SETSOCKOPT_I386 366

static long compat_setsockopt(int fd, int level, int name, void *val, int len) {
	long ret;
	__asm__ volatile("int $0x80"
			 : "=a"(ret)
			 : "a"(NR_SETSOCKOPT_I386), "b"(fd), "c"(level), "d"(name), "S"(val), "D"(len)
			 : "memory");
	return ret;
}

int main(void) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	// The 32-bit entry takes 32-bit pointers.
	unsigned char *opt = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	if (fd < 0 || opt == MAP_FAILED) {
		perror("setup");
		return 2;
	}
	memset(opt, IPOPT_NOOP, 4);
	// Unbuffered: the child leaves with _exit.
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("uid %d\n", getuid());
	pid_t pid = fork();
	if (pid == 0) {
		long ret = compat_setsockopt(fd, IPPROTO_IP, IP_OPTIONS, opt, 4);
		if (ret == 0) {
			unsigned char got[40];
			socklen_t len = sizeof(got);
			if (getsockopt(fd, IPPROTO_IP, IP_OPTIONS, got, &len) == 0 && len == 4) {
				printf("int 0x80 setsockopt(IP_OPTIONS): ok, the socket holds 4 option bytes\n");
				_exit(10);
			}
			printf("int 0x80 setsockopt(IP_OPTIONS): returned 0 but the socket holds %u option bytes\n", len);
			_exit(2);
		}
		printf("int 0x80 setsockopt(IP_OPTIONS): %s\n", strerror((int)-ret));
		_exit(ret == -EPERM || ret == -ENOSYS ? 11 : 2);
	}
	int status;
	if (pid < 0 || waitpid(pid, &status, 0) < 0) {
		perror("fork");
		return 2;
	}
	if (WIFSIGNALED(status)) {
		printf("int 0x80 setsockopt(IP_OPTIONS): killed by signal %d (%s)\n", WTERMSIG(status), strsignal(WTERMSIG(status)));
		if (WTERMSIG(status) != SIGSYS)
			return 2;
	} else if (!WIFEXITED(status) || (WEXITSTATUS(status) != 10 && WEXITSTATUS(status) != 11)) {
		return 2;
	}
	// The native call must work either way.
	int tos = 0x10;
	if (setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos)) != 0) {
		perror("native setsockopt(IP_TOS)");
		return 2;
	}
	printf("native setsockopt(IP_TOS): ok\n");
	printf("RESULT=%s\n", WIFEXITED(status) && WEXITSTATUS(status) == 10 ? "allowed" : "blocked");
	return 0;
}
