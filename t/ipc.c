// SPDX-License-Identifier: GPL-2.0-only
/* Starts labwc headless and talks to its IPC socket */
#define _POSIX_C_SOURCE 200809L
#include <json.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <cmocka.h>

#define MAGIC "labwc-ipc"
#define HEADER_SIZE 17
#define EXIT_SKIP 77

static char dir[] = "/tmp/labwc-test-XXXXXX";
static char socket_path[108];
static pid_t labwc_pid;

static int
ipc_connect(void)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		return -1;
	}
	struct timeval timeout = { .tv_sec = 10 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	memcpy(addr.sun_path, socket_path, sizeof(addr.sun_path));
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void
read_all(int fd, void *buf, size_t len)
{
	size_t done = 0;
	while (done < len) {
		ssize_t count = read(fd, (char *)buf + done, len - done);
		assert_true(count > 0);
		done += count;
	}
}

/* Sends a request and returns the reply payload, to be freed by the caller */
static char *
request(uint32_t type, const char *payload)
{
	int fd = ipc_connect();
	assert_true(fd >= 0);

	char header[HEADER_SIZE];
	uint32_t len = strlen(payload);
	memcpy(header, MAGIC, 9);
	memcpy(header + 9, &len, sizeof(len));
	memcpy(header + 13, &type, sizeof(type));
	assert_int_equal(write(fd, header, sizeof(header)), sizeof(header));
	assert_int_equal(write(fd, payload, len), len);

	uint32_t reply_type;
	read_all(fd, header, sizeof(header));
	memcpy(&len, header + 9, sizeof(len));
	memcpy(&reply_type, header + 13, sizeof(reply_type));
	assert_memory_equal(header, MAGIC, 9);
	assert_int_equal(reply_type, type);
	assert_true(len < 1024 * 1024);

	char *reply = calloc(1, len + 1);
	assert_non_null(reply);
	read_all(fd, reply, len);
	close(fd);
	return reply;
}

static void
assert_reply(uint32_t type, const char *payload, const char *expected)
{
	char *reply = request(type, payload);
	assert_string_equal(reply, expected);
	free(reply);
}

static struct json_object *
get(struct json_object *object, const char *key)
{
	struct json_object *value = NULL;
	assert_true(json_object_object_get_ex(object, key, &value));
	return value;
}

static void
assert_node(struct json_object *node, const char *type)
{
	assert_string_equal(json_object_get_string(get(node, "type")), type);
	assert_non_null(get(node, "name"));
}

static void
test_get_tree(void **state)
{
	char *reply = request(4, "");
	struct json_object *root = json_tokener_parse(reply);
	assert_non_null(root);
	assert_node(root, "root");

	struct json_object *outputs = get(root, "nodes");
	assert_true(json_object_array_length(outputs) > 0);
	struct json_object *output = json_object_array_get_idx(outputs, 0);
	assert_node(output, "output");

	struct json_object *workspaces = get(output, "nodes");
	assert_true(json_object_array_length(workspaces) > 0);
	struct json_object *workspace = json_object_array_get_idx(workspaces, 0);
	assert_node(workspace, "workspace");
	assert_int_equal(json_object_array_length(
		get(workspace, "floating_nodes")), 0);

	json_object_put(root);
	free(reply);
}

static void
test_subscribe(void **state)
{
	assert_reply(2, "[\"window\"]", "{\"success\": true}");
}

static void
test_invalid_subscribe(void **state)
{
	static const char *const payloads[] = {
		"", "window", "{}", "[1]", "[\"tick\"]",
		"[\"window\", \"tick\"]", "[\"window\"] x", "[\"window\"",
	};
	for (size_t i = 0; i < sizeof(payloads) / sizeof(payloads[0]); i++) {
		assert_reply(2, payloads[i], "{\"success\": false}");
	}
	/* The server must still be alive */
	test_subscribe(state);
}

static void
test_unknown_type(void **state)
{
	assert_reply(1, "", "{\"success\": false}");
	assert_reply(101, "", "{\"success\": false}");
}

/* A headless compositor has no physical keyboard */
static void
test_get_inputs(void **state)
{
	assert_reply(100, "", "[ ]");
}

static void
test_subscribe_input(void **state)
{
	assert_reply(2, "[\"input\"]", "{\"success\": true}");
	assert_reply(2, "[\"window\", \"input\"]", "{\"success\": true}");
	assert_reply(2, "[\"input\", \"tick\"]", "{\"success\": false}");
}

#define UNKNOWN "[ { \"success\": false, \"parse_error\": true, " \
	"\"error\": \"Unknown\\/invalid command\" } ]"

static void
test_switch_layout(void **state)
{
	static const char *const accepted[] = {
		"next", "prev", "0", "1", "99", "99999999999999999999",
	};
	for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
		char command[128];
		snprintf(command, sizeof(command),
			"input type:keyboard xkb_switch_layout %s\n",
			accepted[i]);
		assert_reply(0, command, "[ { \"success\": true } ]");
	}

	assert_reply(0, "input type:keyboard xkb_switch_layout x",
		"[ { \"success\": false, \"parse_error\": false, "
		"\"error\": \"Invalid argument.\" } ]");
	assert_reply(0, "input type:keyboard xkb_switch_layout 1x",
		"[ { \"success\": false, \"parse_error\": false, "
		"\"error\": \"Invalid argument.\" } ]");
	assert_reply(0, "input type:keyboard xkb_switch_layout -1",
		"[ { \"success\": false, \"parse_error\": false, "
		"\"error\": \"Invalid layout index.\" } ]");
	assert_reply(0, "input type:keyboard xkb_switch_layout",
		"[ { \"success\": false, \"parse_error\": true, "
		"\"error\": \"Invalid xkb_switch_layout command "
		"(expected 1 argument, got 0)\" } ]");
	assert_reply(0, "input type:keyboard xkb_switch_layout next next",
		"[ { \"success\": false, \"parse_error\": true, "
		"\"error\": \"Invalid xkb_switch_layout command "
		"(expected 1 argument, got 2+)\" } ]");
}

static void
test_refused_commands(void **state)
{
	static const char *const commands[] = {
		"", " ", "exit", "exec true", "input",
		"input * xkb_switch_layout next",
		"input type:pointer xkb_switch_layout next",
		"input type:keyboard xkb_layout de",
		"input type:keyboard xkb_switch_layoutx next",
		"exit; input type:keyboard xkb_switch_layout next",
		"input;type:keyboard;xkb_switch_layout;next",
	};
	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
		assert_reply(0, commands[i], UNKNOWN);
	}
}

static void
send_raw(int fd, uint32_t type, uint32_t len, const char *payload, size_t size)
{
	char header[HEADER_SIZE];
	memcpy(header, MAGIC, 9);
	memcpy(header + 9, &len, sizeof(len));
	memcpy(header + 13, &type, sizeof(type));
	assert_int_equal(write(fd, header, sizeof(header)), sizeof(header));
	assert_int_equal(write(fd, payload, size), size);
}

/* Clients may leave at any time, also without reading their replies */
static void
test_vanishing_clients(void **state)
{
	static const char command[] =
		"input type:keyboard xkb_switch_layout next";
	for (int i = 0; i < 50; i++) {
		int fd = ipc_connect();
		assert_true(fd >= 0);
		send_raw(fd, 2, 9, "[\"input\"]", 9);
		for (int k = 0; k < 20; k++) {
			send_raw(fd, 100, 0, "", 0);
		}
		send_raw(fd, 0, strlen(command), command, strlen(command));
		/* a message cut short */
		send_raw(fd, 0, 100, command, 10);
		close(fd);
	}
	test_get_inputs(state);
}

static void
remove_files(void)
{
	char command[64];
	snprintf(command, sizeof(command), "rm -rf %s", dir);
	if (system(command)) {
		fprintf(stderr, "failed to remove %s\n", dir);
	}
}

static int
start_labwc(const char *labwc)
{
	if (!mkdtemp(dir)) {
		return -1;
	}

	labwc_pid = fork();
	if (labwc_pid < 0) {
		return -1;
	}
	if (labwc_pid == 0) {
		setenv("XDG_RUNTIME_DIR", dir, 1);
		setenv("WLR_BACKENDS", "headless", 1);
		setenv("WLR_RENDERER", "pixman", 1);
		setenv("WLR_LIBINPUT_NO_DEVICES", "1", 1);
		setenv("LABWC_UPDATE_ACTIVATION_ENV", "0", 1);
		unsetenv("WAYLAND_DISPLAY");
		unsetenv("DISPLAY");
		execl(labwc, labwc, "-C", dir, (char *)NULL);
		_exit(EXIT_FAILURE);
	}

	snprintf(socket_path, sizeof(socket_path), "%s/labwc-ipc.%d.sock",
		dir, (int)labwc_pid);

	/* Wait up to 30 seconds for the socket to accept connections */
	for (int i = 0; i < 3000; i++) {
		int fd = ipc_connect();
		if (fd >= 0) {
			close(fd);
			return 0;
		}
		if (waitpid(labwc_pid, NULL, WNOHANG) == labwc_pid) {
			labwc_pid = 0;
			return -1;
		}
		nanosleep(&(struct timespec){ .tv_nsec = 10000000 }, NULL);
	}
	return -1;
}

/* Returns true if labwc exited cleanly on SIGTERM */
static bool
stop_labwc(void)
{
	if (labwc_pid <= 0) {
		return false;
	}
	int status = 0;
	kill(labwc_pid, SIGTERM);
	for (int i = 0; i < 1000; i++) {
		if (waitpid(labwc_pid, &status, WNOHANG) == labwc_pid) {
			return WIFEXITED(status) && !WEXITSTATUS(status);
		}
		nanosleep(&(struct timespec){ .tv_nsec = 10000000 }, NULL);
	}
	kill(labwc_pid, SIGKILL);
	waitpid(labwc_pid, &status, 0);
	return false;
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: %s <path to labwc>\n", argv[0]);
		return EXIT_FAILURE;
	}
	if (start_labwc(argv[1])) {
		fprintf(stderr, "unable to start labwc headless, skipping\n");
		stop_labwc();
		remove_files();
		return EXIT_SKIP;
	}

	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_get_tree),
		cmocka_unit_test(test_subscribe),
		cmocka_unit_test(test_invalid_subscribe),
		cmocka_unit_test(test_unknown_type),
		cmocka_unit_test(test_get_inputs),
		cmocka_unit_test(test_subscribe_input),
		cmocka_unit_test(test_switch_layout),
		cmocka_unit_test(test_refused_commands),
		cmocka_unit_test(test_vanishing_clients),
	};
	int ret = cmocka_run_group_tests(tests, NULL, NULL);

	if (!stop_labwc()) {
		fprintf(stderr, "labwc did not exit cleanly\n");
		ret = EXIT_FAILURE;
	}
	remove_files();
	return ret;
}
