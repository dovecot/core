#ifndef MASTER_SERVICE_HAPROXY_PRIVATE_H
#define MASTER_SERVICE_HAPROXY_PRIVATE_H

#include "master-service.h"

/* exposed only for unit tests */

/* Parse the TLV vector of a PROXY protocol v2 header into conn->haproxy. */
int master_service_haproxy_parse_tlv(pool_t pool, struct event *event,
				     struct master_service_connection *conn,
				     const unsigned char *buf, size_t blen,
				     const char **error_r);
/* Read and parse a PROXY protocol header from conn->fd. Returns 1 when
   the header was parsed, 0 if more input is needed, -1 on failure. */
int master_service_haproxy_read(pool_t pool, struct event *event,
				struct master_service_connection *conn);

#endif
