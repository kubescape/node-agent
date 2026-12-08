// tp_cpu_repro: does a BPF program attached to a syscall tracepoint through
// perf_event_open(pid=-1, cpu=C) run for syscalls on every CPU, or only on C?
//
// Loads two tracepoint programs (no libbpf, no clang) that each increment a
// per-CPU counter, attaches them to syscalls/sys_enter_<sc> and
// syscalls/sys_exit_<sc>, runs N execve(/bin/true) pinned to each online CPU
// and prints both counters per CPU.
//
// Build: cc -O2 -Wall -o tp_cpu_repro tp_cpu_repro.c
// Run:   sudo ./tp_cpu_repro [perf_cpu=0] [execs_per_cpu=50] [syscall=execve]
// Expected (all CPUs): enter == exit == execs_per_cpu on every CPU.
// Exit code: 0 OK, 1 bug present, 2 setup error (no verdict).
//
// Kernels with the 7.1.y stable backport be94a3a77e7e (of mainline
// 2c2b322acdcc) but without mainline 57918341dd19 skip the BPF
// program on CPUs with no perf event, so enter fires only on perf_cpu. See
// kubescape/node-agent#1249 and inspektor-gadget/inspektor-gadget#6037.
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static long sys_bpf(int cmd, union bpf_attr *a) { return syscall(__NR_bpf, cmd, a, sizeof(*a)); }

static int map_create(int ncpu) {
	union bpf_attr a = {0};
	a.map_type = BPF_MAP_TYPE_PERCPU_ARRAY;
	a.key_size = 4;
	a.value_size = 8;
	a.max_entries = 1;
	(void)ncpu;
	return sys_bpf(BPF_MAP_CREATE, &a);
}

// r1 = &map; r2 = fp-4 (key 0); r0 = lookup; if r0 { *r0 += 1 }; return 0
static int prog_load(int map_fd) {
	struct bpf_insn insns[] = {
		{.code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10, .off = -4, .imm = 0},
		{.code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_1, .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd},
		{0},
		{.code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2, .src_reg = BPF_REG_10},
		{.code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_2, .imm = -4},
		{.code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_map_lookup_elem},
		{.code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0, .off = 3, .imm = 0},
		{.code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_1, .src_reg = BPF_REG_0, .off = 0},
		{.code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_1, .imm = 1},
		{.code = BPF_STX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_0, .src_reg = BPF_REG_1, .off = 0},
		{.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0},
		{.code = BPF_JMP | BPF_EXIT},
	};
	static char log[65536];
	union bpf_attr a = {0};
	a.prog_type = BPF_PROG_TYPE_TRACEPOINT;
	a.insns = (unsigned long)insns;
	a.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	a.license = (unsigned long)"GPL";
	a.log_buf = (unsigned long)log;
	a.log_size = sizeof(log);
	a.log_level = 1;
	int fd = sys_bpf(BPF_PROG_LOAD, &a);
	if (fd < 0) fprintf(stderr, "verifier:\n%s\n", log);
	return fd;
}

static int tp_id(const char *name) {
	const char *roots[] = {"/sys/kernel/tracing", "/sys/kernel/debug/tracing"};
	char p[256];
	for (int i = 0; i < 2; i++) {
		snprintf(p, sizeof(p), "%s/events/syscalls/%s/id", roots[i], name);
		FILE *f = fopen(p, "r");
		if (!f) continue;
		int id = -1;
		if (fscanf(f, "%d", &id) != 1) id = -1;
		fclose(f);
		return id;
	}
	return -1;
}

static int attach(const char *tp, int prog_fd, int cpu) {
	struct perf_event_attr a = {0};
	a.type = PERF_TYPE_TRACEPOINT;
	a.size = sizeof(a);
	a.config = tp_id(tp);
	a.sample_type = PERF_SAMPLE_RAW;
	a.sample_period = 1;
	a.wakeup_events = 1;
	if ((long long)a.config < 0) { fprintf(stderr, "no tracepoint %s\n", tp); return -1; }
	int fd = syscall(__NR_perf_event_open, &a, -1 /* all threads */, cpu, -1, PERF_FLAG_FD_CLOEXEC);
	if (fd < 0) { perror("perf_event_open"); return -1; }
	if (ioctl(fd, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0) { perror("SET_BPF"); return -1; }
	if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) { perror("ENABLE"); return -1; }
	return fd;
}

static void read_counts(int map_fd, int ncpu, unsigned long long *out) {
	union bpf_attr a = {0};
	unsigned int key = 0;
	a.map_fd = map_fd;
	a.key = (unsigned long)&key;
	a.value = (unsigned long)out;
	if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &a)) perror("lookup");
	(void)ncpu;
}

static void run_pinned(int cpu, int n, const char *sc) {
	for (int i = 0; i < n; i++) {
		pid_t p = fork();
		if (p == 0) {
			cpu_set_t set;
			CPU_ZERO(&set);
			CPU_SET(cpu, &set);
			if (sched_setaffinity(0, sizeof(set), &set)) _exit(2);
			if (!strcmp(sc, "execve")) {
				execl("/bin/true", "true", (char *)NULL);
				_exit(3);
			}
			_exit(0);
		}
		waitpid(p, NULL, 0);
	}
}

int main(int argc, char **argv) {
	int perf_cpu = argc > 1 ? atoi(argv[1]) : 0;
	int n = argc > 2 ? atoi(argv[2]) : 50;
	const char *sc = argc > 3 ? argv[3] : "execve";
	int ncpu = sysconf(_SC_NPROCESSORS_CONF);
	char enter_tp[64], exit_tp[64];
	snprintf(enter_tp, sizeof(enter_tp), "sys_enter_%s", sc);
	snprintf(exit_tp, sizeof(exit_tp), "sys_exit_%s", sc);

	struct utsname u;
	uname(&u);
	printf("kernel %s, %d CPUs, perf event opened on cpu %d, %d %s per CPU\n", u.release, ncpu, perf_cpu, n, sc);

	int me = map_create(ncpu), mx = map_create(ncpu);
	int pe = prog_load(me), px = prog_load(mx);
	if (me < 0 || mx < 0 || pe < 0 || px < 0) { perror("bpf setup"); return 2; }
	if (attach(enter_tp, pe, perf_cpu) < 0 || attach(exit_tp, px, perf_cpu) < 0) return 2;
	// EXTRA_CPU=<c>: also open a perf event on sys_enter_<sc> on CPU c with no
	// BPF program, to test whether any perf event on a CPU makes the enter
	// program run there.
	const char *extra = getenv("EXTRA_CPU");
	if (extra) {
		struct perf_event_attr a = {0};
		a.type = PERF_TYPE_TRACEPOINT;
		a.size = sizeof(a);
		a.config = tp_id(enter_tp);
		a.sample_type = PERF_SAMPLE_RAW;
		a.sample_period = 1;
		int fd = syscall(__NR_perf_event_open, &a, -1, atoi(extra), -1, PERF_FLAG_FD_CLOEXEC);
		if (fd < 0 || ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) { perror("extra perf event"); return 2; }
		printf("extra BPF-less perf event on sys_enter_%s, cpu %s\n", sc, extra);
	}

	// A per-CPU map lookup writes one value per possible CPU, which can be more
	// than the configured count: size the buffers for the kernel maximum.
	const int nbuf = 8192;
	unsigned long long *e0 = calloc(nbuf, 8), *x0 = calloc(nbuf, 8), *e1 = calloc(nbuf, 8), *x1 = calloc(nbuf, 8);
	int bad = 0, setup = 0, tested = 0;
	// Only CPUs this process may run on (online and in its cpuset).
	cpu_set_t allowed;
	if (sched_getaffinity(0, sizeof(allowed), &allowed)) { perror("sched_getaffinity"); return 2; }
	printf("%-5s %8s %8s\n", "cpu", "enter", "exit");
	for (int c = 0; c < ncpu; c++) {
		if (!CPU_ISSET(c, &allowed)) {
			printf("%-5d  skipped (not online or not in this process's affinity)\n", c);
			continue;
		}
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(c, &set);
		// keep the parent (fork + wait) off the measured CPU accounting noise:
		read_counts(me, ncpu, e0);
		read_counts(mx, ncpu, x0);
		run_pinned(c, n, sc);
		read_counts(me, ncpu, e1);
		read_counts(mx, ncpu, x1);
		unsigned long long de = e1[c] - e0[c], dx = x1[c] - x0[c];
		tested++;
		if (dx + 2 < (unsigned long long)n) {
			// The exit program missed our own execs: the setup did not work.
			printf("%-5d %8llu %8llu   <-- exit missed: setup error\n", c, de, dx);
			setup++;
			continue;
		}
		printf("%-5d %8llu %8llu%s\n", c, de, dx, (de + 2 < (unsigned long long)n) ? "   <-- enter missed" : "");
		if (de + 2 < (unsigned long long)n) bad++;
	}
	if (setup) {
		printf("SETUP ERROR: exit program missed execs on %d CPUs, no verdict\n", setup);
		return 2;
	}
	printf("%s: enter program missed execs on %d of %d CPUs\n", bad ? "BUG" : "OK", bad, tested);
	return bad ? 1 : 0;
}
