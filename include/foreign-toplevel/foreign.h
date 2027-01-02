/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LABWC_FOREIGN_TOPLEVEL_H
#define LABWC_FOREIGN_TOPLEVEL_H

struct view;
struct wl_list;
struct foreign_toplevel;

struct foreign_toplevel *foreign_toplevel_create(struct view *view);
void foreign_toplevel_set_parent(struct foreign_toplevel *toplevel,
	struct foreign_toplevel *parent);

/*
 * Returns the wlr-foreign-toplevel wl_resources of all clients or NULL.
 * To be iterated with wl_resource_for_each().
 */
struct wl_list *foreign_toplevel_get_resources(struct foreign_toplevel *toplevel);
void foreign_toplevel_destroy(struct foreign_toplevel *toplevel);

#endif /* LABWC_FOREIGN_TOPLEVEL_H */
