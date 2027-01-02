// SPDX-License-Identifier: GPL-2.0-only
/*
 * IPC server implementing the subset of the sway/i3 protocol needed to
 * list windows per workspace and to show and switch the keyboard layout:
 * SUBSCRIBE ("window" and "input" events), GET_TREE, GET_INPUTS and one
 * RUN_COMMAND. Messages are framed as the magic string, the payload length
 * and the message type (both uint32_t in host byte order), followed by
 * the payload.
 *
 * Deliberate differences from sway-ipc(7) regarding input devices:
 * - GET_INPUTS lists physical keyboards only, neither other devices nor
 *   virtual keyboards, without the repeat_delay, repeat_rate, vendor,
 *   product and libinput fields.
 * - "input" events have the changes "xkb_keymap" and "xkb_layout" only.
 *   There is one per change, naming one of the keyboards (they all share
 *   the layout), not one per keyboard. It is sent when the compositor is
 *   idle again, so it may follow the reply to the command causing it.
 * - RUN_COMMAND accepts exactly one command, without quoting, criteria or
 *   command lists: input type:keyboard xkb_switch_layout <index>|next|prev.
 *   Anything else is answered with "parse_error" and a fixed message.
 * - SUBSCRIBE with an unknown event in the list subscribes to nothing.
 */
#define _POSIX_C_SOURCE 200809L
#include "ipc.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <json.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <wayland-server-core.h>
#include <wlr/config.h>
#include <wlr/types/wlr_keyboard.h>
#include <wlr/types/wlr_output.h>
#include <wlr/util/log.h>
#include <xkbcommon/xkbcommon.h>
#include "common/macros.h"
#include "common/mem.h"
#include "common/string-helpers.h"
#include "foreign-toplevel/foreign.h"
#include "input/keyboard.h"
#include "labwc.h"
#include "output.h"
#include "view.h"
#include "workspaces.h"

#if WLR_HAS_LIBINPUT_BACKEND
#include <libinput.h>
#include <wlr/backend/libinput.h>
#endif

#define IPC_MAGIC "labwc-ipc"
#define IPC_MAGIC_LEN (sizeof(IPC_MAGIC) - 1)
#define IPC_HEADER_SIZE (IPC_MAGIC_LEN + 2 * sizeof(uint32_t))

/* Same numbering as sway/i3 */
#define IPC_RUN_COMMAND 0
#define IPC_SUBSCRIBE 2
#define IPC_GET_TREE 4
#define IPC_GET_INPUTS 100
#define IPC_EVENT_WINDOW 0x80000003
#define IPC_EVENT_INPUT 0x80000015

/* Bits of the events a client has subscribed to */
#define IPC_SUB_WINDOW (1U << 0)
#define IPC_SUB_INPUT (1U << 1)

#define IPC_MAX_PAYLOAD (64U * 1024U)
#define IPC_MAX_WRITE_QUEUE (4U * 1024U * 1024U)

/* The sway client in Waybar compares this string exactly */
#define IPC_SUCCESS "{\"success\": true}"
#define IPC_FAILURE "{\"success\": false}"

struct ipc_client {
	struct wl_list link;
	int fd;
	struct wl_event_source *source;
	uint32_t subscriptions;
	bool broken; /* to be destroyed by handle_client() */

	char header[IPC_HEADER_SIZE];
	size_t header_len;
	char *payload;
	size_t payload_len;

	char *write_buf;
	size_t write_len;
	size_t write_cap;
};

static int ipc_socket_fd = -1;
static char *ipc_socket_path;
static struct wl_event_source *ipc_event_source;
static struct wl_list ipc_clients = { &ipc_clients, &ipc_clients };

/* The keyboard state last seen, to tell actual changes apart */
static struct xkb_keymap *ipc_keymap;
static xkb_layout_index_t ipc_layout;
static struct wl_event_source *ipc_input_idle;

/*
 * Clients must not be freed while handling their messages or while iterating
 * over them, so only shut down the socket here. The resulting hangup makes the
 * event loop call handle_client() which destroys the client.
 */
static void
ipc_client_break(struct ipc_client *client)
{
	client->broken = true;
	shutdown(client->fd, SHUT_RDWR);
}

static void
ipc_client_destroy(struct ipc_client *client)
{
	wl_event_source_remove(client->source);
	close(client->fd);
	wl_list_remove(&client->link);
	free(client->payload);
	free(client->write_buf);
	free(client);
}

static void
ipc_client_flush(struct ipc_client *client)
{
	while (!client->broken && client->write_len > 0) {
		ssize_t count = send(client->fd, client->write_buf,
			client->write_len, MSG_NOSIGNAL);
		if (count > 0) {
			client->write_len -= count;
			memmove(client->write_buf, client->write_buf + count,
				client->write_len);
		} else if (count < 0 && errno == EAGAIN) {
			break;
		} else if (count == 0 || errno != EINTR) {
			wlr_log_errno(WLR_DEBUG, "IPC: write failed");
			ipc_client_break(client);
		}
	}
	if (!client->broken) {
		wl_event_source_fd_update(client->source, client->write_len
			? WL_EVENT_READABLE | WL_EVENT_WRITABLE
			: WL_EVENT_READABLE);
	}
}

static void
ipc_client_send(struct ipc_client *client, uint32_t type, const char *payload)
{
	if (client->broken) {
		return;
	}

	uint32_t len = strlen(payload);
	size_t required = client->write_len + IPC_HEADER_SIZE + len;
	if (required > IPC_MAX_WRITE_QUEUE) {
		wlr_log(WLR_ERROR, "IPC: outgoing queue limit exceeded");
		ipc_client_break(client);
		return;
	}
	if (required > client->write_cap) {
		client->write_buf = xrealloc(client->write_buf, required);
		client->write_cap = required;
	}

	char *p = client->write_buf + client->write_len;
	memcpy(p, IPC_MAGIC, IPC_MAGIC_LEN);
	p += IPC_MAGIC_LEN;
	memcpy(p, &len, sizeof(len));
	p += sizeof(len);
	memcpy(p, &type, sizeof(type));
	p += sizeof(type);
	memcpy(p, payload, len);
	client->write_len = required;

	ipc_client_flush(client);
}

static struct json_object *
ipc_json_node(const char *type, const char *name)
{
	struct json_object *node = json_object_new_object();
	json_object_object_add(node, "type", json_object_new_string(type));
	json_object_object_add(node, "name", json_object_new_string(name));
	return node;
}

/*
 * Lists the wlr-foreign-toplevel handles of a view as Wayland object ids along
 * with the pid of the client owning them. This allows clients to find the
 * window belonging to a handle they received via the Wayland protocol.
 */
static struct json_object *
ipc_json_handles(struct view *view)
{
	struct json_object *handles = json_object_new_array();
	struct wl_list *resources = view->foreign_toplevel
		? foreign_toplevel_get_resources(view->foreign_toplevel) : NULL;
	if (!resources) {
		return handles;
	}

	struct wl_resource *resource;
	wl_resource_for_each(resource, resources) {
		pid_t pid;
		wl_client_get_credentials(wl_resource_get_client(resource),
			&pid, NULL, NULL);
		struct json_object *handle = json_object_new_object();
		json_object_object_add(handle, "pid", json_object_new_int64(pid));
		json_object_object_add(handle, "id",
			json_object_new_int64(wl_resource_get_id(resource)));
		json_object_array_add(handles, handle);
	}
	return handles;
}

static struct json_object *
ipc_json_window(struct view *view)
{
	struct json_object *node = ipc_json_node("floating_con", view->title);
	json_object_object_add(node, "handles", ipc_json_handles(view));
	/* Sticky views follow the user and are listed on the current workspace */
	json_object_object_add(node, "sticky",
		json_object_new_boolean(view->visible_on_all_workspaces));
	return node;
}

static struct json_object *
ipc_json_workspace(struct workspace *workspace)
{
	struct json_object *windows = json_object_new_array();
	struct view *view;
	wl_list_for_each(view, &server.views, link) {
		if (view->mapped && view->workspace == workspace) {
			json_object_array_add(windows, ipc_json_window(view));
		}
	}

	struct json_object *node = ipc_json_node("workspace", workspace->name);
	json_object_object_add(node, "floating_nodes", windows);
	return node;
}

static struct json_object *
ipc_json_tree(void)
{
	struct json_object *outputs = json_object_new_array();
	struct output *output;
	wl_list_for_each(output, &server.outputs, link) {
		struct json_object *workspaces = json_object_new_array();
		struct workspace *workspace;
		wl_list_for_each(workspace, &server.workspaces.all, link) {
			json_object_array_add(workspaces,
				ipc_json_workspace(workspace));
		}

		struct json_object *node = ipc_json_node("output",
			output->wlr_output->name);
		json_object_object_add(node, "nodes", workspaces);
		json_object_array_add(outputs, node);
	}

	struct json_object *root = ipc_json_node("root", "root");
	json_object_object_add(root, "nodes", outputs);
	return root;
}

/* All physical keyboards share the layout, so one of them speaks for all */
static struct keyboard *
ipc_first_keyboard(void)
{
	struct input *input;
	wl_list_for_each(input, &server.seat.inputs, link) {
		if (input->wlr_input_device->type != WLR_INPUT_DEVICE_KEYBOARD) {
			continue;
		}
		struct keyboard *keyboard = (struct keyboard *)input;
		if (!keyboard->is_virtual) {
			return keyboard;
		}
	}
	return NULL;
}

/* "vendor:product:name" as built by sway */
static struct json_object *
ipc_json_identifier(struct wlr_input_device *device)
{
	int vendor = 0;
	int product = 0;
#if WLR_HAS_LIBINPUT_BACKEND
	if (wlr_input_device_is_libinput(device)) {
		struct libinput_device *libinput_dev =
			wlr_libinput_get_device_handle(device);
		vendor = libinput_device_get_id_vendor(libinput_dev);
		product = libinput_device_get_id_product(libinput_dev);
	}
#endif
	char *name = xstrdup(device->name ? device->name : "");
	char *identifier = strdup_printf("%d:%d:%s", vendor, product,
		string_strip(name));
	free(name);
	if (!identifier) {
		return json_object_new_string("");
	}
	for (char *p = identifier; *p; p++) {
		if (*p == ' ' || !isprint((unsigned char)*p)) {
			*p = '_';
		}
	}
	struct json_object *string = json_object_new_string(identifier);
	free(identifier);
	return string;
}

static struct json_object *
ipc_json_keyboard(struct keyboard *keyboard)
{
	struct wlr_input_device *device = keyboard->base.wlr_input_device;
	struct wlr_keyboard *kb = keyboard->wlr_keyboard;

	struct json_object *node = json_object_new_object();
	json_object_object_add(node, "identifier", ipc_json_identifier(device));
	json_object_object_add(node, "name",
		json_object_new_string(device->name ? device->name : ""));
	json_object_object_add(node, "type",
		json_object_new_string("keyboard"));

	struct json_object *names = json_object_new_array();
	json_object_object_add(node, "xkb_layout_names", names);

	xkb_layout_index_t count = kb->keymap
		? xkb_keymap_num_layouts(kb->keymap) : 0;
	for (xkb_layout_index_t i = 0; i < count; i++) {
		const char *name = xkb_keymap_layout_get_name(kb->keymap, i);
		json_object_array_add(names,
			name ? json_object_new_string(name) : NULL);
	}

	xkb_layout_index_t active = kb->modifiers.group;
	if (active < count) {
		const char *name =
			xkb_keymap_layout_get_name(kb->keymap, active);
		json_object_object_add(node, "xkb_active_layout_index",
			json_object_new_int(active));
		json_object_object_add(node, "xkb_active_layout_name",
			name ? json_object_new_string(name) : NULL);
	}
	return node;
}

static struct json_object *
ipc_json_inputs(void)
{
	struct json_object *inputs = json_object_new_array();
	struct input *input;
	wl_list_for_each(input, &server.seat.inputs, link) {
		if (input->wlr_input_device->type != WLR_INPUT_DEVICE_KEYBOARD) {
			continue;
		}
		struct keyboard *keyboard = (struct keyboard *)input;
		if (!keyboard->is_virtual) {
			json_object_array_add(inputs,
				ipc_json_keyboard(keyboard));
		}
	}
	return inputs;
}

/* One result of a command, in the array sway replies with */
static struct json_object *
ipc_json_results(bool success, bool parse_error, const char *error)
{
	struct json_object *result = json_object_new_object();
	json_object_object_add(result, "success",
		json_object_new_boolean(success));
	if (error) {
		json_object_object_add(result, "parse_error",
			json_object_new_boolean(parse_error));
		json_object_object_add(result, "error",
			json_object_new_string(error));
	}
	struct json_object *results = json_object_new_array();
	json_object_array_add(results, result);
	return results;
}

static struct json_object *
ipc_switch_layout(const char *arg)
{
	int relative = 0;
	long index = 0;
	if (!strcmp(arg, "next")) {
		relative = 1;
	} else if (!strcmp(arg, "prev")) {
		relative = -1;
	} else {
		char *end;
		index = strtol(arg, &end, 10);
		if (end == arg || *end) {
			return ipc_json_results(false, false,
				"Invalid argument.");
		}
		if (index < 0) {
			return ipc_json_results(false, false,
				"Invalid layout index.");
		}
	}

	/* As in sway, it is no error if there is nothing to switch */
	struct keyboard *keyboard = ipc_first_keyboard();
	struct wlr_keyboard *kb = keyboard ? keyboard->wlr_keyboard : NULL;
	xkb_layout_index_t count = kb && kb->keymap
		? xkb_keymap_num_layouts(kb->keymap) : 0;
	if (count > 0) {
		if (relative) {
			index = (kb->modifiers.group + count + relative) % count;
		}
		if ((unsigned long)index < count) {
			keyboard_update_layout(&server.seat, index);
		}
	}
	return ipc_json_results(true, false, NULL);
}

static struct json_object *
ipc_run_command(const char *payload, size_t len)
{
	/* Words of the only accepted command; one more to see any excess */
	char *words[5];
	size_t nr_words = 0;
	char *copy = xstrdup(payload);
	char *save = NULL;
	for (char *word = strtok_r(copy, " \t\r\n", &save);
			word && nr_words < ARRAY_SIZE(words);
			word = strtok_r(NULL, " \t\r\n", &save)) {
		words[nr_words++] = word;
	}

	struct json_object *results;
	if (strlen(payload) != len || nr_words < 3
			|| strcasecmp(words[0], "input")
			|| strcmp(words[1], "type:keyboard")
			|| strcasecmp(words[2], "xkb_switch_layout")) {
		results = ipc_json_results(false, true,
			"Unknown/invalid command");
	} else if (nr_words != 4) {
		char error[80];
		snprintf(error, sizeof(error), "Invalid xkb_switch_layout "
			"command (expected 1 argument, got %zu%s)",
			nr_words - 3, nr_words == ARRAY_SIZE(words) ? "+" : "");
		results = ipc_json_results(false, true, error);
	} else {
		results = ipc_switch_layout(words[3]);
	}
	free(copy);
	return results;
}

/* Subscribes to the events listed in a JSON array such as ["window"] */
static bool
ipc_subscribe(struct ipc_client *client, const char *payload, size_t len)
{
	struct json_tokener *tokener = json_tokener_new();
	if (!tokener) {
		return false;
	}
	/* Include the terminating NUL to mark the end of input */
	struct json_object *events =
		json_tokener_parse_ex(tokener, payload, len + 1);
	bool valid = json_object_is_type(events, json_type_array)
		&& json_tokener_get_parse_end(tokener) >= len;

	uint32_t subscriptions = 0;
	for (size_t i = 0; valid && i < json_object_array_length(events); i++) {
		struct json_object *event = json_object_array_get_idx(events, i);
		if (!json_object_is_type(event, json_type_string)) {
			valid = false;
		} else if (!strcmp(json_object_get_string(event), "window")) {
			subscriptions |= IPC_SUB_WINDOW;
		} else if (!strcmp(json_object_get_string(event), "input")) {
			subscriptions |= IPC_SUB_INPUT;
		} else {
			valid = false;
		}
	}
	if (valid) {
		client->subscriptions |= subscriptions;
	}

	json_object_put(events);
	json_tokener_free(tokener);
	return valid;
}

static void
ipc_handle_message(struct ipc_client *client, uint32_t type)
{
	switch (type) {
	case IPC_RUN_COMMAND: {
		struct json_object *results =
			ipc_run_command(client->payload, client->payload_len);
		ipc_client_send(client, type,
			json_object_to_json_string(results));
		json_object_put(results);
		break;
	}
	case IPC_SUBSCRIBE: {
		bool success = ipc_subscribe(client, client->payload,
			client->payload_len);
		ipc_client_send(client, type,
			success ? IPC_SUCCESS : IPC_FAILURE);
		break;
	}
	case IPC_GET_TREE: {
		struct json_object *tree = ipc_json_tree();
		ipc_client_send(client, type, json_object_to_json_string(tree));
		json_object_put(tree);
		break;
	}
	case IPC_GET_INPUTS: {
		struct json_object *inputs = ipc_json_inputs();
		ipc_client_send(client, type,
			json_object_to_json_string(inputs));
		json_object_put(inputs);
		break;
	}
	default:
		ipc_client_send(client, type, IPC_FAILURE);
		break;
	}
}

/*
 * Reads until buf holds len bytes. Returns false if more data has to be waited
 * for or if the client is gone.
 */
static bool
ipc_client_fill(struct ipc_client *client, char *buf, size_t len, size_t *filled)
{
	while (*filled < len) {
		ssize_t count = read(client->fd, buf + *filled, len - *filled);
		if (count > 0) {
			*filled += count;
		} else if (count < 0 && errno == EAGAIN) {
			return false;
		} else if (count == 0 || errno != EINTR) {
			ipc_client_break(client);
			return false;
		}
	}
	return true;
}

/* Returns true if a complete message has been read and handled */
static bool
ipc_client_read_message(struct ipc_client *client)
{
	if (client->header_len < IPC_HEADER_SIZE && !ipc_client_fill(client,
			client->header, IPC_HEADER_SIZE, &client->header_len)) {
		return false;
	}

	uint32_t len, type;
	memcpy(&len, client->header + IPC_MAGIC_LEN, sizeof(len));
	memcpy(&type, client->header + IPC_MAGIC_LEN + sizeof(len),
		sizeof(type));

	if (!client->payload) {
		if (memcmp(client->header, IPC_MAGIC, IPC_MAGIC_LEN)
				|| len > IPC_MAX_PAYLOAD) {
			wlr_log(WLR_ERROR, "IPC: invalid message header");
			ipc_client_break(client);
			return false;
		}
		client->payload = znew_n(char, len + 1);
		client->payload_len = 0;
	}
	if (!ipc_client_fill(client, client->payload, len,
			&client->payload_len)) {
		return false;
	}

	ipc_handle_message(client, type);

	zfree(client->payload);
	client->header_len = 0;
	return true;
}

static int
handle_client(int fd, uint32_t mask, void *data)
{
	struct ipc_client *client = data;
	bool hangup = mask & (WL_EVENT_HANGUP | WL_EVENT_ERROR);

	if (mask & WL_EVENT_WRITABLE) {
		ipc_client_flush(client);
	}

	/*
	 * Handle one message per wakeup so that a busy client cannot stall the
	 * compositor. On hangup, first handle whatever is still pending.
	 */
	while (!client->broken && ipc_client_read_message(client) && hangup) {
		/* nothing */
	}

	if (client->broken || hangup) {
		ipc_client_destroy(client);
	}
	return 0;
}

static bool
set_fd_flags(int fd)
{
	int fd_flags = fcntl(fd, F_GETFD);
	int fl_flags = fcntl(fd, F_GETFL);
	if (fd_flags < 0 || fl_flags < 0
			|| fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0
			|| fcntl(fd, F_SETFL, fl_flags | O_NONBLOCK) < 0) {
		wlr_log_errno(WLR_ERROR, "IPC: failed to set socket flags");
		return false;
	}
	return true;
}

static int
handle_new_connection(int fd, uint32_t mask, void *data)
{
	int client_fd = accept(fd, NULL, NULL);
	if (client_fd < 0) {
		if (errno != EAGAIN && errno != EINTR) {
			wlr_log_errno(WLR_ERROR, "IPC: accept failed");
		}
		return 0;
	}
	if (!set_fd_flags(client_fd)) {
		close(client_fd);
		return 0;
	}

	struct ipc_client *client = znew(*client);
	client->fd = client_fd;
	client->source = wl_event_loop_add_fd(server.wl_event_loop,
		client_fd, WL_EVENT_READABLE, handle_client, client);
	if (!client->source) {
		wlr_log(WLR_ERROR, "IPC: unable to watch client socket");
		close(client_fd);
		free(client);
		return 0;
	}
	wl_list_insert(&ipc_clients, &client->link);
	return 0;
}

void
ipc_init(void)
{
	const char *runtime_dir = getenv("XDG_RUNTIME_DIR");
	if (!runtime_dir) {
		wlr_log(WLR_ERROR, "IPC: XDG_RUNTIME_DIR not set");
		return;
	}

	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int len = snprintf(addr.sun_path, sizeof(addr.sun_path),
		"%s/labwc-ipc.%d.sock", runtime_dir, getpid());
	if (len < 0 || (size_t)len >= sizeof(addr.sun_path)) {
		wlr_log(WLR_ERROR, "IPC: socket path is too long");
		return;
	}

	ipc_socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (ipc_socket_fd < 0) {
		wlr_log_errno(WLR_ERROR, "IPC: failed to create socket");
		return;
	}
	if (!set_fd_flags(ipc_socket_fd)) {
		goto error;
	}

	/* Remove stale socket */
	unlink(addr.sun_path);

	if (bind(ipc_socket_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		wlr_log_errno(WLR_ERROR, "IPC: bind failed on %s",
			addr.sun_path);
		goto error;
	}
	ipc_socket_path = xstrdup(addr.sun_path);

	if (chmod(ipc_socket_path, 0600) < 0) {
		wlr_log_errno(WLR_ERROR, "IPC: chmod failed on %s",
			ipc_socket_path);
		goto error;
	}
	if (listen(ipc_socket_fd, 16) < 0) {
		wlr_log_errno(WLR_ERROR, "IPC: listen failed");
		goto error;
	}

	ipc_event_source = wl_event_loop_add_fd(server.wl_event_loop,
		ipc_socket_fd, WL_EVENT_READABLE, handle_new_connection, NULL);
	if (!ipc_event_source) {
		wlr_log(WLR_ERROR, "IPC: unable to watch listening socket");
		goto error;
	}

	if (setenv("LABWC_IPC_SOCK", ipc_socket_path, 1) < 0) {
		wlr_log_errno(WLR_ERROR, "IPC: unable to set LABWC_IPC_SOCK");
	}
	wlr_log(WLR_INFO, "IPC: listening on %s", ipc_socket_path);
	return;

error:
	ipc_finish();
}

void
ipc_finish(void)
{
	struct ipc_client *client, *tmp;
	wl_list_for_each_safe(client, tmp, &ipc_clients, link) {
		ipc_client_destroy(client);
	}

	if (ipc_input_idle) {
		wl_event_source_remove(ipc_input_idle);
		ipc_input_idle = NULL;
	}
	xkb_keymap_unref(ipc_keymap);
	ipc_keymap = NULL;

	if (ipc_event_source) {
		wl_event_source_remove(ipc_event_source);
		ipc_event_source = NULL;
	}
	if (ipc_socket_fd >= 0) {
		close(ipc_socket_fd);
		ipc_socket_fd = -1;
	}
	if (ipc_socket_path) {
		unlink(ipc_socket_path);
		unsetenv("LABWC_IPC_SOCK");
		zfree(ipc_socket_path);
	}
}

static void
ipc_send_event(uint32_t subscription, uint32_t type, const char *payload)
{
	struct ipc_client *client;
	wl_list_for_each(client, &ipc_clients, link) {
		if (client->subscriptions & subscription) {
			ipc_client_send(client, type, payload);
		}
	}
}

void
ipc_event_window(const char *change)
{
	char event[64];
	snprintf(event, sizeof(event), "{\"change\":\"%s\"}", change);

	ipc_send_event(IPC_SUB_WINDOW, IPC_EVENT_WINDOW, event);
}

static void
ipc_handle_input_idle(void *data)
{
	/* libwayland removes an idle source after calling it */
	ipc_input_idle = NULL;

	struct keyboard *keyboard = ipc_first_keyboard();
	struct xkb_keymap *keymap =
		keyboard ? keyboard->wlr_keyboard->keymap : NULL;
	xkb_layout_index_t layout =
		keymap ? keyboard->wlr_keyboard->modifiers.group : 0;

	const char *change;
	if (keymap != ipc_keymap) {
		change = "xkb_keymap";
	} else if (layout != ipc_layout) {
		change = "xkb_layout";
	} else {
		return;
	}
	/* The reference keeps a new keymap from reusing the old address */
	xkb_keymap_unref(ipc_keymap);
	ipc_keymap = keymap ? xkb_keymap_ref(keymap) : NULL;
	ipc_layout = layout;
	if (!keymap) {
		return;
	}

	struct json_object *event = json_object_new_object();
	json_object_object_add(event, "change", json_object_new_string(change));
	json_object_object_add(event, "input", ipc_json_keyboard(keyboard));
	ipc_send_event(IPC_SUB_INPUT, IPC_EVENT_INPUT,
		json_object_to_json_string(event));
	json_object_put(event);
}

/*
 * One switch of the layout reaches the keyboards of the group one by one, so
 * only look at the result once everything has been handled.
 */
void
ipc_input_changed(void)
{
	if (!ipc_input_idle) {
		ipc_input_idle = wl_event_loop_add_idle(server.wl_event_loop,
			ipc_handle_input_idle, NULL);
	}
}
