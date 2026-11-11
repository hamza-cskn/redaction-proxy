#!/bin/sh
# The proxy starts as root, because Docker gives capabilities to root only,
# and goes on as the launcher's user: the state directory is that user's,
# 0700, and root without DAC_OVERRIDE can't open it on Linux. Of the
# capabilities only NET_ADMIN crosses over (iptables and SO_MARK, §3.1).
# Without REDACTPROXY_UID the proxy runs as started.
if [ -n "$REDACTPROXY_UID" ]; then
	exec setpriv --reuid "$REDACTPROXY_UID" --regid "$REDACTPROXY_GID" --clear-groups \
		--inh-caps=-all,+net_admin --ambient-caps=-all,+net_admin \
		/usr/local/bin/redactproxy "$@"
fi
exec /usr/local/bin/redactproxy "$@"
