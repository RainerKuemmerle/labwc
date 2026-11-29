// SPDX-License-Identifier: GPL-2.0-only
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAGIC "labwc-ipc"
#define HEADER_SIZE 17

static bool
read_exact(int fd, void *buffer, size_t length)
{
	char *bytes = buffer;
	while (length > 0) {
		ssize_t count = read(fd, bytes, length);
		if (count == 0) {
			return false;
		}
		if (count < 0 && errno == EINTR) {
			continue;
		}
		if (count < 0) {
			return false;
		}
		bytes += count;
		length -= count;
	}
	return true;
}

static bool
write_exact_fragmented(int fd, const void *buffer, size_t length)
{
	const char *bytes = buffer;
	while (length > 0) {
		size_t count = length > 3 ? 3 : length;
		ssize_t written = write(fd, bytes, count);
		if (written == 0) {
			return false;
		}
		if (written < 0 && errno == EINTR) {
			continue;
		}
		if (written < 0) {
			return false;
		}
		bytes += written;
		length -= written;
	}
	return true;
}

static bool
run_client(const char *labmsg, const char *socket_path, uint32_t type,
		const char *response, int expected_exit)
{
	int listener = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(listener >= 0);
	unlink(socket_path);

	struct sockaddr_un address = {0};
	address.sun_family = AF_UNIX;
	assert(strlen(socket_path) < sizeof(address.sun_path));
	strcpy(address.sun_path, socket_path);
	assert(bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0);
	assert(listen(listener, 1) == 0);

	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		execl(labmsg, labmsg, "-s", socket_path,
			"-t",
			type == 7 ? "get_version" : "run_command",
			type == 0 ? "unknown-command" : "",
			NULL);
		_exit(127);
	}

	int connection = accept(listener, NULL, NULL);
	assert(connection >= 0);
	char header[HEADER_SIZE];
	assert(read_exact(connection, header, sizeof(header)));
	assert(memcmp(header, MAGIC, 9) == 0);
	uint32_t request_type;
	uint32_t request_len;
	memcpy(&request_len, header + 9, sizeof(request_len));
	memcpy(&request_type, header + 13, sizeof(request_type));
	assert(request_type == type);
	if (request_len > 0) {
		char request[128];
		assert(request_len < sizeof(request));
		assert(read_exact(connection, request, request_len));
		request[request_len] = '\0';
	}

	size_t response_len = strlen(response);
	char response_header[HEADER_SIZE];
	memcpy(response_header, MAGIC, 9);
	uint32_t payload_len = (uint32_t)response_len;
	memcpy(response_header + 9, &payload_len, sizeof(payload_len));
	memcpy(response_header + 13, &type, sizeof(type));
	assert(write_exact_fragmented(connection,
		response_header, sizeof(response_header)));
	assert(write_exact_fragmented(connection, response, response_len));
	close(connection);
	close(listener);

	int status;
	assert(waitpid(pid, &status, 0) == pid);
	unlink(socket_path);
	return WIFEXITED(status) && WEXITSTATUS(status) == expected_exit;
}

int
main(int argc, char *argv[])
{
	assert(argc == 2);
	char directory[] = "/tmp/labmsg-test-XXXXXX";
	assert(mkdtemp(directory));
	char socket_path[sizeof(directory) + 16];
	snprintf(socket_path, sizeof(socket_path), "%s/ipc.sock", directory);

	assert(run_client(argv[1], socket_path, 7,
		"{\"major\":0,\"minor\":20,\"patch\":3}", 0));
	assert(run_client(argv[1], socket_path, 0,
		"[{\"success\":false,\"error\":\"Unknown command\"}]", 2));
	rmdir(directory);
	return 0;
}
