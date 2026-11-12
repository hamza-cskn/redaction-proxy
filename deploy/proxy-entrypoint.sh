#!/bin/sh
# The proxy starts as root, because Docker gives capabilities to root only,
# installs the rules of its network namespace (docs/network.md), and goes on
# as the launcher's user with no capabilities at all. That user owns the
# state directory, 0700, which root without DAC_OVERRIDE can't open on
# Linux. Without REDACTPROXY_FIREWALL no rules are installed, and without
# REDACTPROXY_UID the command runs as started (the route helper).
if [ -n "$REDACTPROXY_FIREWALL" ]; then
	# The variable holds the subcommand's flags, one word each.
	/usr/local/bin/redactproxy firewall $REDACTPROXY_FIREWALL || exit 1
fi
# The projection volume starts as root's; it becomes the launcher's user's,
# who the proxy and the sandbox both run as.
if [ -n "$REDACTPROXY_CHOWN" ]; then
	chown "$REDACTPROXY_UID:$REDACTPROXY_GID" $REDACTPROXY_CHOWN || exit 1
fi
if [ -n "$REDACTPROXY_UID" ]; then
	exec setpriv --reuid "$REDACTPROXY_UID" --regid "$REDACTPROXY_GID" --clear-groups \
		--inh-caps=-all --ambient-caps=-all \
		/usr/local/bin/redactproxy "$@"
fi
exec /usr/local/bin/redactproxy "$@"
