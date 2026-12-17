// Fixed-rate open and exec producers for the disposable guest. The same
// statically linked binary doubles as the exec target to avoid loader opens.
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void check(int ok, const char *what) {
    if (!ok) {
        perror(what);
        exit(1);
    }
}

static void join(pid_t child) {
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited == -1 && errno == EINTR);
    check(waited == child, "waitpid");
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return;
    if (WIFEXITED(status))
        fprintf(stderr, "child %ld exited with status %d\n", (long)child, WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        fprintf(stderr, "child %ld terminated by signal %d\n", (long)child, WTERMSIG(status));
    else
        fprintf(stderr, "child %ld returned unexpected wait status %d\n", (long)child, status);
    exit(1);
}

static void pace(struct timespec start, int ms) {
    start.tv_sec += ms / 1000;
    start.tv_nsec += (ms % 1000) * 1000000L;
    if (start.tv_nsec >= 1000000000L) {
        start.tv_nsec -= 1000000000L;
        start.tv_sec++;
    }
    int err;
    do {
        err = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &start, NULL);
    } while (err == EINTR);
    if (err != 0) {
        fprintf(stderr, "clock_nanosleep failed with %s\n", strerror(err));
        exit(1);
    }
}

int main(int argc, char **argv) {
    if (argc == 1)
        return 0;
    // Executing /loadmarker puts one marker in each gadget's ring.
    if (argc == 2 && strcmp(argv[1], "--marker") == 0) {
        int fd = open("/dev/null", O_RDONLY);
        check(fd >= 0 && close(fd) == 0, "warmup marker");
        return 0;
    }
    if (argc != 4)
        return 1;
    int seconds = atoi(argv[1]), opens = atoi(argv[2]), execs = atoi(argv[3]);
    struct timespec start;
    check(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "clock");
    pid_t producer = fork();
    check(producer >= 0, "fork");
    if (producer == 0) {
        for (int i = 0; i < seconds * execs; i++) {
            pace(start, i * 1000 / execs);
            pid_t pid = fork();
            check(pid >= 0, "fork exec");
            if (pid == 0) {
                execl("/execprobe", "execprobe", (char *)NULL);
                perror("exec /execprobe");
                _exit(127);
            }
            join(pid);
        }
        return 0;
    }
    pid_t opener = fork();
    check(opener >= 0, "fork second opener");
    for (int ms = 0; ms < seconds * 1000; ms++) {
        pace(start, ms);
        for (int i = opener == 0 ? 1 : 0; i < opens / 1000; i += 2) {
            int fd = open("/dev/null", O_RDONLY);
            check(fd >= 0 && close(fd) == 0, "open/close");
        }
    }
    if (opener == 0)
        return 0;
    join(opener);
    join(producer);
    pace(start, seconds * 1000);
    return 0;
}
