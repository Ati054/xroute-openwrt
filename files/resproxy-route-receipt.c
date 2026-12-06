#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef ROUTE_CONTROL_ROOT
#define ROUTE_CONTROL_ROOT "/var/run/resproxy"
#endif
#define ROUTE_CONTROL_SOCKET ROUTE_CONTROL_ROOT "/reload.sock"
#define ROUTE_READY_FILE ROUTE_CONTROL_ROOT "/route-apply-ready"
#define ROUTE_WORKERS_DIR ROUTE_CONTROL_ROOT "/route-apply-workers"

static int valid_id(const char *id)
{
	return strlen(id) == 32 && strspn(id, "0123456789abcdef") == 32;
}

static int has_hint(const char *id)
{
	char marker[33], worker[sizeof(ROUTE_WORKERS_DIR) + 33];
	int fd;
	ssize_t len;

	snprintf(worker, sizeof(worker), "%s/%s", ROUTE_WORKERS_DIR, id);
	if (access(worker, F_OK) == 0 || access(ROUTE_CONTROL_SOCKET, F_OK) < 0)
		return 1;
	fd = open(ROUTE_READY_FILE, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
	if (fd < 0)
		return 0;
	len = read(fd, marker, sizeof(marker));
	close(fd);
	return len == sizeof(marker) && marker[32] == '\n' && !memcmp(marker, id, 32);
}

static long long monotonic_ms(void)
{
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
		return -1;
	return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* A filesystem event can only wake the caller. The existing receipt query
 * still proves ownership, committed revision and active runtime. */
static int await_hint(const char *id)
{
	const uint32_t events = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_MOVED_FROM;
	long long now = monotonic_ms(), deadline;
	struct pollfd watcher;
	int result = 1;
	char changes[4096];

	if (now < 0)
		return 1;
	deadline = now + 1500;
	alarm(2);
	watcher = (struct pollfd){ .fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK), .events = POLLIN };
	if (watcher.fd < 0)
		return 1;
	if (inotify_add_watch(watcher.fd, ROUTE_CONTROL_ROOT, events) >= 0) {
		for (;;) {
			/* The worker directory can appear after this poll starts. */
			inotify_add_watch(watcher.fd, ROUTE_WORKERS_DIR, events);
			if (has_hint(id)) {
				result = 0;
				break;
			}
			now = monotonic_ms();
			if (now < 0)
				break;
			if (now >= deadline || poll(&watcher, 1, (int)(deadline - now)) <= 0) {
				result = 3;
				break;
			}
			if (read(watcher.fd, changes, sizeof(changes)) <= 0)
				break;
		}
	}
	close(watcher.fd);
	return result;
}

/* This client only asks the daemon to verify a receipt. It cannot reload or
 * change UCI. An absent controller uses the existing stopped-service check. */
int main(int argc, char **argv)
{
	const struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = ROUTE_CONTROL_SOCKET };
	const char *id = argc == 2 ? argv[1] : "";
	char request[192], reply[2048], stamp[32];
	struct tm utc;
	struct timespec now;
	size_t sent = 0, received = 0;
	time_t deadline;
	int length, fd;

	if (argc == 3 && !strcmp(argv[1], "--wait") && valid_id(argv[2]))
		return await_hint(argv[2]);
	if (argc > 2 || (argc == 2 && !valid_id(id)))
		return 1;

	alarm(4);
	if (clock_gettime(CLOCK_REALTIME, &now) < 0)
		return 1;
	deadline = now.tv_sec + 3;
	if (!gmtime_r(&deadline, &utc) || !strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &utc))
		return 1;
	length = snprintf(request, sizeof(request),
		"{\"operation\":\"route-apply-status\",\"route_apply_id\":\"%s\",\"deadline\":\"%s.%09ldZ\"}\n",
		id, stamp, now.tv_nsec);
	if (length < 0 || (size_t)length >= sizeof(request))
		return 1;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return 1;
	if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0)
		return errno == ENOENT || errno == ECONNREFUSED ? 2 : 1;
	while (sent < (size_t)length) {
		ssize_t count = send(fd, request + sent, (size_t)length - sent, MSG_NOSIGNAL);
		if (count <= 0)
			return 1;
		sent += (size_t)count;
	}
	while (received < sizeof(reply)) {
		ssize_t count = recv(fd, reply + received, sizeof(reply) - received, 0);
		if (count <= 0)
			return 1;
		if (memchr(reply + received, '\n', (size_t)count))
			return fwrite(reply, 1, received + (size_t)count, stdout) == received + (size_t)count ? 0 : 1;
		received += (size_t)count;
	}
	return 1;
}
