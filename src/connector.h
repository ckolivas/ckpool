/*
 * Copyright 2014-2016,2026 Con Kolivas
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 3 of the License, or (at your option)
 * any later version.  See COPYING for more details.
 */

#ifndef CONNECTOR_H
#define CONNECTOR_H

#include "config.h"

/* What the messages received from one client and not yet handled amount to.
 * Each such message holds a reference, so it can outlive the client. */
typedef struct recvq recvq_t;

/* Add a message of this size to a client's recvq, which may be NULL */
void connector_recvq_add(recvq_t *recvq, const int64_t size);
/* Remove it again once handled. Call with no locks held. */
void connector_recvq_done(recvq_t *recvq, const int64_t size);

int64_t connector_newclientid(void);
void connector_upstream_msg(char *msg);
/* Takes over the caller's place in recvq, if any */
void _connector_add_yymessage(yyjson_mut_doc *doc, recvq_t *recvq, const int64_t size,
			     const char *file, const char *func, const int line);
#define connector_add_yymessage(doc, recvq, size) \
	_connector_add_yymessage(doc, recvq, size, __FILE__, __func__, __LINE__)
char *connector_stats(void *data, const int runtime);
void connector_send_fd(const int fdno, const int sockd);
void *connector(void *arg);

#ifdef HAVE_SV2
/* Queue a plaintext SV2 frame (header+payload) to client_id. Noise encrypt
 * runs on the connector sender-shard thread only. Takes ownership of plain. */
void connector_sv2_send_plain(int64_t client_id, uint8_t *plain, size_t plainlen);
/* client_id's last SV2 channel has closed, so it has to open another or be
 * reaped as a connection that never opened one. */
void connector_sv2_no_channels(int64_t client_id);
#endif

#endif /* CONNECTOR_H */
