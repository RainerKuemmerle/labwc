/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LABWC_IPC_H
#define LABWC_IPC_H

/*
 * Minimal IPC server using a subset of the sway/i3 protocol, allowing
 * clients to query which windows are on which workspace and to query and
 * switch the keyboard layout.
 */

void ipc_init(void);
void ipc_finish(void);

/* Notify subscribers of a window change, e.g. "new", "close" or "move" */
void ipc_event_window(const char *change);

/*
 * To be called when a keyboard, its keymap or the layout may have changed.
 * Subscribers are notified only if something did.
 */
void ipc_input_changed(void);

#endif /* LABWC_IPC_H */
