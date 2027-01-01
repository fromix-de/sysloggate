#!/bin/ksh
#
# Installs or updates syslogGate on OpenBSD (amd64). Runs as root.
#
# Releases are signed with signify(1). Install the FROMIX public key once as
# /etc/signify/fromix-sysloggate-1.pub and compare its fingerprint with the
# one published by FROMIX through a second channel. Then download, verify,
# read and run:
#
#	base=https://github.com/fromix-de/sysloggate/releases/latest/download
#	ftp -o install.sh $base/install.sh
#	ftp -o SHA256.sig $base/SHA256.sig
#	signify -C -p /etc/signify/fromix-sysloggate-1.pub -x SHA256.sig install.sh
#	less install.sh
#	doas ksh install.sh
#
# From a release bundle: verify the archive with signify the same way
# before unpacking it, then run the install.sh inside it.
#
# Without a bundle next to it, the script downloads the release bundle
# (SYSLOGGATE_VERSION, default: the latest release), verifies its signify
# signature and runs the install.sh contained in it. Without the public key
# nothing is installed.
#
# A new installation asks for the addresses and the administrator account.
# An existing installation is backed up to /var/backups/sysloggate first;
# config.yaml and settings.yaml are kept, the changes of the configuration
# template are shown as a diff.
#
# syslog-ng runs as the unprivileged account _syslogng with its own service
# sysloggate_ng; the service syslog_ng of the package, which runs as root, is
# stopped and disabled.
#
# Questions are read from the terminal. Without a terminal the defaults and
# these environment variables apply. doas clears the environment, so they
# are passed with env, for example: doas env FORCE=yes ksh install.sh
#
#	ADMIN_USER    administrator account (default: admin)
#	WEB_ADDRESS   IP address of the web interface; 0.0.0.0 = all interfaces;
#	              an IPv6 address follows after a blank
#	              (default: address of egress)
#	WEB_PORT      port of the web interface (default: 8443)
#	ADMIN_PASSWORD_FILE  file with the password of the administrator account,
#	              for unattended installations
#	ADMIN_PASSWORD_HASH_FILE  file with its bcrypt hash instead
#	SYSLOG_CONF_ACTION  replace | keep: write syslog-ng.conf from the template
#	              (default: replace, unless it already includes syslogGate)
#	FORCE=yes     install on an OpenBSD release that is not supported
#	CHROOT=yes    installation in a chroot by the gateOS installer: no
#	              questions, no check of addresses and ports, services are
#	              enabled but not started
#	SYSLOGGATE_SYSTEM=yes  enable the system pages, only on gateOS

set -eu

PRODUCT=syslogGate
SERVICE=sysloggate
SERVICE_USER=_sysloggate
REPOSITORY=fromix-de/sysloggate
ASSET=sysloggate-openbsd-amd64
WANTED_VERSION=${SYSLOGGATE_VERSION:-latest}
SYSTEM_PAGES=${SYSLOGGATE_SYSTEM:-no}
# Service of the package, which would run syslog-ng as root, and its
# replacement under an unprivileged account.
PACKAGE_SERVICE=syslog_ng
PROGRAM_SERVICE=sysloggate_ng
PROGRAM_RC=/etc/rc.d/$PROGRAM_SERVICE
HELPER_ACTIONS="status csr install discard trust"
SYSLOG_NG=/usr/local/sbin/syslog-ng
SYSLOG_CTL=/usr/local/sbin/syslog-ng-ctl
SYSLOG_USER=_syslogng
# State and control socket of syslog-ng, as in rc.d/sysloggate_ng.
SYSLOG_DIR=/var/db/sysloggate-ng
SYSLOG_SOCKET=$SYSLOG_DIR/syslog-ng.ctl
SYSLOG_LOG=/var/log/syslog-ng.log
SYSLOG_CONF=/etc/syslog-ng/syslog-ng.conf
CONF_DIR=/etc/syslog-ng/conf.d
CONF_FILE=$CONF_DIR/sysloggate.conf
LIST_DIR=/etc/syslog-ng/sysloggate
TLS_DIR=/etc/syslog-ng/sysloggate-tls
BUFFER_DIR=/var/spool/sysloggate
JOURNAL_DIR=/var/log/sysloggate
BACKUP_PATHS="$SYSLOG_CONF $CONF_FILE $LIST_DIR $TLS_DIR $PROGRAM_RC"
HERE=$(cd "$(dirname "$0")" && pwd)

. "$HERE/install-lib.sh"

install_requirements() {
	if [ ! -x "$SYSLOG_NG" ]; then
		step "package syslog-ng"
		pkg_add -I syslog-ng || fail "pkg_add syslog-ng failed"
	fi
	[ -x "$SYSLOG_CTL" ] || fail "$SYSLOG_CTL not found"
}

# replace_package_service ends the syslog-ng of the package, which runs as
# root.
replace_package_service() {
	if rcctl check "$PACKAGE_SERVICE" >/dev/null 2>&1; then
		step "stopping $PACKAGE_SERVICE, which runs as root"
		rcctl stop "$PACKAGE_SERVICE"
	fi
	if rcctl get "$PACKAGE_SERVICE" status >/dev/null 2>&1; then
		rcctl disable "$PACKAGE_SERVICE"
	fi
}

# install_product runs the steps between the backup and the start.
install_product() {
	add_user "$SERVICE_USER" "$PRODUCT"
	add_user "$SYSLOG_USER" "syslog-ng of $PRODUCT"
	replace_package_service
	install_service
	install -o root -g bin -m 0555 "$HERE/rc.d/$PROGRAM_SERVICE" "$PROGRAM_RC"
	install -d -o "$SERVICE_USER" -g wheel -m 0755 "$CONF_DIR" "$LIST_DIR"
	if [ ! -f "$CONF_FILE" ]; then
		install -o "$SERVICE_USER" -g wheel -m 0644 /dev/null "$CONF_FILE"
	fi
	# The keys belong to root; syslog-ng may read them, the service may not.
	install -d -o root -g "$SYSLOG_USER" -m 0750 "$TLS_DIR"
	install -d -o "$SYSLOG_USER" -g "$SYSLOG_USER" -m 0700 "$SYSLOG_DIR" "$BUFFER_DIR"
	# syslog-ng writes the journal, the service only reads it. The directory
	# belongs to root, because newsyslog changes files in it as root.
	install -d -o root -g "$SERVICE_USER" -m 0751 "$JOURNAL_DIR"
	own_log "$JOURNAL_DIR/events.log" "$SERVICE_USER"
	own_log "$SYSLOG_LOG" wheel
	write_config
	write_doas_rules
	write_syslog_conf
	write_newsyslog_rules
}

# own_log <file> <group> lets syslog-ng write a log file in a directory where
# it cannot create one.
own_log() {
	if [ -f "$1" ]; then
		chown "$SYSLOG_USER:$2" "$1"
		chmod 0640 "$1"
	else
		install -o "$SYSLOG_USER" -g "$2" -m 0640 /dev/null "$1"
	fi
}

program_doas_rules() {
	add_doas_rule "permit nopass $SERVICE_USER as $SYSLOG_USER cmd $SYSLOG_NG args --syntax-only -f $SYSLOG_CONF"
	add_doas_rule "permit nopass $SERVICE_USER as $SYSLOG_USER cmd $SYSLOG_CTL args reload --control=$SYSLOG_SOCKET"
	# Runs every few seconds: without nolog each run is a line in the log.
	add_doas_rule "permit nolog nopass $SERVICE_USER as $SYSLOG_USER cmd $SYSLOG_CTL args stats --control=$SYSLOG_SOCKET"
}

# write_syslog_conf replaces syslog-ng.conf with the template, unless it
# already includes the syslogGate rules or the answer is "keep". The default
# of the package reads the local logs, which is the task of syslogd(8).
write_syslog_conf() {
	step "syslog-ng.conf"
	if [ -f "$SYSLOG_CONF" ] && grep -q "^@include \"$CONF_FILE\"" "$SYSLOG_CONF"; then
		echo "    includes syslogGate already, left unchanged"
	else
		choice=$(ask "Replace $SYSLOG_CONF with the syslogGate template (replace/keep)" "${SYSLOG_CONF_ACTION:-replace}")
		case "$choice" in
		replace)
			if [ -f "$SYSLOG_CONF" ]; then
				cp -p "$SYSLOG_CONF" "$SYSLOG_CONF.bak"
				echo "    backup: $SYSLOG_CONF.bak"
			fi
			install -o root -g wheel -m 0644 "$HERE/syslog-ng.conf.example" "$SYSLOG_CONF"
			;;
		keep) SYSLOG_CONF_HINT=yes ;;
		*) fail "answer replace or keep" ;;
		esac
	fi
	# As the account of the service, so that unreadable files are found too.
	su -s /bin/sh "$SYSLOG_USER" -c "$SYSLOG_NG --syntax-only -f $SYSLOG_CONF" || fail "syslog-ng rejects $SYSLOG_CONF; correct it and run install.sh again"
}

# write_newsyslog_rules rotates the journal at 100 MB and the messages of
# syslog-ng itself at 1 MB. The B flag keeps newsyslog from writing a line of
# its own into the file.
write_newsyslog_rules() {
	step "log rotation"
	reopen="* B \"$SYSLOG_CTL reopen --control=$SYSLOG_SOCKET\""
	add_newsyslog_rule "$JOURNAL_DIR/events.log" "$SYSLOG_USER:$SERVICE_USER" "3 102400 $reopen"
	add_newsyslog_rule "$SYSLOG_LOG" "$SYSLOG_USER:wheel" "5 1024 $reopen"
}

# start_program starts syslog-ng. syslogGate writes its part of the
# configuration at its first start and reloads syslog-ng.
start_program() {
	run_service "$PROGRAM_SERVICE"
}

product_hints() {
	if [ "${SYSLOG_CONF_HINT:-}" = yes ]; then
		echo "  $SYSLOG_CONF was kept. It needs"
		echo "    @include \"$CONF_FILE\""
		echo "  (see syslog-ng.conf.example); without it nothing is received."
	fi
	echo "  Next: set up listeners and targets in the web interface, and allow the"
	echo "  ports of the listeners in pf(4) (see manual, Firewall)."
	echo "  Listeners need ports of at least 1024. For devices that always send to"
	echo "  port 514, redirect it in pf(4) (see manual, Firewall)."
}

main
