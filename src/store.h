#ifndef CASANOSTR_STORE_H
#define CASANOSTR_STORE_H

#include <stdbool.h>
#include "cJSON.h"

typedef enum {
  STORE_NEW,        /* stored */
  STORE_DUPLICATE,  /* already have it (or replaced by a newer one) */
  STORE_EPHEMERAL,  /* valid but not stored */
  STORE_ERROR
} store_result;

bool store_init(const char *path);
void store_close(void);

/* The event is stored as columns; the wire form is rebuilt on read. */
store_result store_event(const cJSON *ev);

/* Query stored events matching a single filter, newest first.  Gift wraps
 * (NIP-59) are only returned when p-tagged to `authed`, the connection's
 * NIP-42 pubkey ("" when unauthenticated).
 * emit is called outside the internal lock; return nonzero to stop. */
bool store_query(const cJSON *filter, const char *authed,
                 int (*emit)(const char *id, const char *raw, void *ud),
                 void *ud);

/* NIP-45: number of stored events matching a single filter, hiding gift
 * wraps the same way store_query does. */
bool store_count(const cJSON *filter, const char *authed, long long *out);

/* NIP-62: drop everything this pubkey published up to and including
 * `until`, except the vanish requests themselves. */
bool store_vanish(const char *pubkey, long long until);

#endif
