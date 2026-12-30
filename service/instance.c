/*
 * Copyright (C) 2013 Felix Fietkau <nbd@openwrt.org>
 * Copyright (C) 2013 John Crispin <blogic@openwrt.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 2.1
 * as published by the Free Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

#define _GNU_SOURCE
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <grp.h>
#include <net/if.h>
#include <unistd.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <fcntl.h>
#include <pwd.h>
#include <libgen.h>
#include <unistd.h>
#define SYSLOG_NAMES
#include <syslog.h>

#include <libubox/md5.h>
#include <libubox/utils.h>

#include "../procd.h"
#include "../uptime.h"
#include "../rcS.h"
#include "../utils/cgroup.h"

#include "service.h"
#include "instance.h"
#include "vrf.h"

#define JAIL_CREATE_TIMEOUT_DEFAULT 120

#define UJAIL_BIN_PATH "/sbin/ujail"
#define CGROUP_BASEDIR "/sys/fs/cgroup/services"

static const char * const cgroup_controllers[] = { "cpu", "memory", "io" };

enum {
	INSTANCE_ATTR_COMMAND,
	INSTANCE_ATTR_WORKDIR,
	INSTANCE_ATTR_ENV,
	INSTANCE_ATTR_DATA,
	INSTANCE_ATTR_NETDEV,
	INSTANCE_ATTR_FILE,
	INSTANCE_ATTR_TRIGGER,
	INSTANCE_ATTR_RESPAWN,
	INSTANCE_ATTR_RESPAWN_POLICY,
	INSTANCE_ATTR_NICE,
	INSTANCE_ATTR_LIMITS,
	INSTANCE_ATTR_WATCH,
	INSTANCE_ATTR_ERROR,
	INSTANCE_ATTR_USER,
	INSTANCE_ATTR_GROUP,
	INSTANCE_ATTR_STDOUT,
	INSTANCE_ATTR_STDERR,
	INSTANCE_ATTR_NO_NEW_PRIVS,
	INSTANCE_ATTR_JAIL,
	INSTANCE_ATTR_TRACE,
	INSTANCE_ATTR_SECCOMP,
	INSTANCE_ATTR_SECCOMP_MODE,
	INSTANCE_ATTR_SECCOMP_LOG,
	INSTANCE_ATTR_CAPABILITIES,
	INSTANCE_ATTR_VRF,
	INSTANCE_ATTR_PIDFILE,
	INSTANCE_ATTR_RELOADSIG,
	INSTANCE_ATTR_TERMTIMEOUT,
	INSTANCE_ATTR_FACILITY,
	INSTANCE_ATTR_EXTROOT,
	INSTANCE_ATTR_OVERLAYDIR,
	INSTANCE_ATTR_TMPOVERLAYSIZE,
	INSTANCE_ATTR_BUNDLE,
	INSTANCE_ATTR_WATCHDOG,
	__INSTANCE_ATTR_MAX
};

static const struct blobmsg_policy instance_attr[__INSTANCE_ATTR_MAX] = {
	[INSTANCE_ATTR_COMMAND] = { "command", BLOBMSG_TYPE_ARRAY },
	[INSTANCE_ATTR_WORKDIR] = { "workdir", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_ENV] = { "env", BLOBMSG_TYPE_TABLE },
	[INSTANCE_ATTR_DATA] = { "data", BLOBMSG_TYPE_TABLE },
	[INSTANCE_ATTR_NETDEV] = { "netdev", BLOBMSG_TYPE_ARRAY },
	[INSTANCE_ATTR_FILE] = { "file", BLOBMSG_TYPE_ARRAY },
	[INSTANCE_ATTR_TRIGGER] = { "triggers", BLOBMSG_TYPE_ARRAY },
	[INSTANCE_ATTR_RESPAWN] = { "respawn", BLOBMSG_TYPE_ARRAY },
	[INSTANCE_ATTR_RESPAWN_POLICY] = { "respawn_policy", BLOBMSG_TYPE_TABLE },
	[INSTANCE_ATTR_NICE] = { "nice", BLOBMSG_TYPE_INT32 },
	[INSTANCE_ATTR_LIMITS] = { "limits", BLOBMSG_TYPE_TABLE },
	[INSTANCE_ATTR_WATCH] = { "watch", BLOBMSG_TYPE_ARRAY },
	[INSTANCE_ATTR_ERROR] = { "error", BLOBMSG_TYPE_ARRAY },
	[INSTANCE_ATTR_USER] = { "user", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_GROUP] = { "group", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_STDOUT] = { "stdout", BLOBMSG_TYPE_BOOL },
	[INSTANCE_ATTR_STDERR] = { "stderr", BLOBMSG_TYPE_BOOL },
	[INSTANCE_ATTR_NO_NEW_PRIVS] = { "no_new_privs", BLOBMSG_TYPE_BOOL },
	[INSTANCE_ATTR_JAIL] = { "jail", BLOBMSG_TYPE_TABLE },
	[INSTANCE_ATTR_TRACE] = { "trace", BLOBMSG_TYPE_BOOL },
	[INSTANCE_ATTR_SECCOMP] = { "seccomp", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_SECCOMP_MODE] = { "seccomp_mode", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_SECCOMP_LOG] = { "seccomp_log", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_CAPABILITIES] = { "capabilities", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_VRF] = { "vrf", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_PIDFILE] = { "pidfile", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_RELOADSIG] = { "reload_signal", BLOBMSG_TYPE_INT32 },
	[INSTANCE_ATTR_TERMTIMEOUT] = { "term_timeout", BLOBMSG_TYPE_INT32 },
	[INSTANCE_ATTR_FACILITY] = { "facility", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_EXTROOT] = { "extroot", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_OVERLAYDIR] = { "overlaydir", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_TMPOVERLAYSIZE] = { "tmpoverlaysize", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_BUNDLE] = { "bundle", BLOBMSG_TYPE_STRING },
	[INSTANCE_ATTR_WATCHDOG] = { "watchdog", BLOBMSG_TYPE_ARRAY },
};

enum {
	RESPAWN_POLICY_MIN,
	RESPAWN_POLICY_MAX,
	RESPAWN_POLICY_MULTIPLIER,
	RESPAWN_POLICY_MAX_RETRIES,
	RESPAWN_POLICY_RESET_PERIOD,
	__RESPAWN_POLICY_MAX
};

static const struct blobmsg_policy respawn_policy_attr[__RESPAWN_POLICY_MAX] = {
	[RESPAWN_POLICY_MIN] = { "min", BLOBMSG_TYPE_INT32 },
	[RESPAWN_POLICY_MAX] = { "max", BLOBMSG_TYPE_INT32 },
	[RESPAWN_POLICY_MULTIPLIER] = { "multiplier", BLOBMSG_TYPE_INT32 },
	[RESPAWN_POLICY_MAX_RETRIES] = { "max_retries", BLOBMSG_TYPE_INT32 },
	[RESPAWN_POLICY_RESET_PERIOD] = { "reset_period", BLOBMSG_TYPE_INT32 },
};

enum {
	JAIL_ATTR_NAME,
	JAIL_ATTR_HOSTNAME,
	JAIL_ATTR_PROCFS,
	JAIL_ATTR_SYSFS,
	JAIL_ATTR_UBUS,
	JAIL_ATTR_UDEBUG,
	JAIL_ATTR_LOG,
	JAIL_ATTR_RONLY,
	JAIL_ATTR_MOUNT,
	JAIL_ATTR_NETNS,
	JAIL_ATTR_USERNS,
	JAIL_ATTR_CGROUPSNS,
	JAIL_ATTR_CONSOLE,
	JAIL_ATTR_REQUIREJAIL,
	JAIL_ATTR_IMMEDIATELY,
	JAIL_ATTR_PIDFILE,
	JAIL_ATTR_SETNS,
	JAIL_ATTR_IDMAP_OFFSET,
	JAIL_ATTR_CONSOLESOCKET,
	JAIL_ATTR_SYSTEMDCGROUP,
	JAIL_ATTR_ENVFILE,
	JAIL_ATTR_STOP_TIMEOUT,
	JAIL_ATTR_CREATE_TIMEOUT,
	JAIL_ATTR_STATEDIR,
	JAIL_ATTR_DATADIR,
	JAIL_ATTR_RESOURCES,
	JAIL_ATTR_STARTED_BY,
	__JAIL_ATTR_MAX,
};

static const struct blobmsg_policy jail_attr[__JAIL_ATTR_MAX] = {
	[JAIL_ATTR_NAME] = { "name", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_HOSTNAME] = { "hostname", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_PROCFS] = { "procfs", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_SYSFS] = { "sysfs", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_UBUS] = { "ubus", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_UDEBUG] = { "udebug", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_LOG] = { "log", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_RONLY] = { "ronly", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_MOUNT] = { "mount", BLOBMSG_TYPE_TABLE },
	[JAIL_ATTR_NETNS] = { "netns", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_USERNS] = { "userns", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_CGROUPSNS] = { "cgroupsns", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_CONSOLE] = { "console", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_REQUIREJAIL] = { "requirejail", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_IMMEDIATELY] = { "immediately", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_PIDFILE] = { "pidfile", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_SETNS] = { "setns", BLOBMSG_TYPE_ARRAY },
	[JAIL_ATTR_IDMAP_OFFSET] = { "idmap_offset", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_CONSOLESOCKET] = { "consolesocket", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_SYSTEMDCGROUP] = { "systemdcgroup", BLOBMSG_TYPE_BOOL },
	[JAIL_ATTR_ENVFILE] = { "envfile", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_STOP_TIMEOUT] = { "stop_timeout", BLOBMSG_TYPE_INT32 },
	[JAIL_ATTR_CREATE_TIMEOUT] = { "create_timeout", BLOBMSG_TYPE_INT32 },
	[JAIL_ATTR_STATEDIR] = { "statedir", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_DATADIR] = { "datadir", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_RESOURCES] = { "resources", BLOBMSG_TYPE_STRING },
	[JAIL_ATTR_STARTED_BY] = { "started_by", BLOBMSG_TYPE_STRING },
};

enum {
	JAIL_SETNS_ATTR_PID,
	JAIL_SETNS_ATTR_NS,
	__JAIL_SETNS_ATTR_MAX,
};

static const struct blobmsg_policy jail_setns_attr[__JAIL_SETNS_ATTR_MAX] = {
	[JAIL_SETNS_ATTR_PID] = { "pid", BLOBMSG_TYPE_INT32 },
	[JAIL_SETNS_ATTR_NS] = { "namespaces", BLOBMSG_TYPE_ARRAY },
};

struct instance_netdev {
	struct blobmsg_list_node node;
	int ifindex;
};

struct instance_file {
	struct blobmsg_list_node node;
	uint32_t md5[4];
};

struct rlimit_name {
	const char *name;
	int resource;
};

static const struct rlimit_name rlimit_names[] = {
	{ "as", RLIMIT_AS },
	{ "core", RLIMIT_CORE },
	{ "cpu", RLIMIT_CPU },
	{ "data", RLIMIT_DATA },
	{ "fsize", RLIMIT_FSIZE },
	{ "memlock", RLIMIT_MEMLOCK },
	{ "nofile", RLIMIT_NOFILE },
	{ "nproc", RLIMIT_NPROC },
	{ "rss", RLIMIT_RSS },
	{ "stack", RLIMIT_STACK },
#ifdef linux
	{ "nice", RLIMIT_NICE },
	{ "rtprio", RLIMIT_RTPRIO },
	{ "msgqueue", RLIMIT_MSGQUEUE },
	{ "sigpending", RLIMIT_SIGPENDING },
#endif
	{ NULL, 0 }
};

static uint64_t last_incarnation;

static void closefd(int fd)
{
	if (fd > STDERR_FILENO)
		close(fd);
}

/* convert a string into numeric syslog facility or return -1 if no match found */
static int
syslog_facility_str_to_int(const char *facility)
{
	CODE *p = facilitynames;

	while (p->c_name && strcasecmp(p->c_name, facility))
		p++;

	return p->c_val;
}

static void
instance_limits(const char *limit, const char *value)
{
	int i;
	struct rlimit rlim;
	unsigned long cur, max;

	for (i = 0; rlimit_names[i].name != NULL; i++) {
		if (strcmp(rlimit_names[i].name, limit))
			continue;
		if (!strcmp(value, "unlimited")) {
			rlim.rlim_cur = RLIM_INFINITY;
			rlim.rlim_max = RLIM_INFINITY;
		} else {
			if (getrlimit(rlimit_names[i].resource, &rlim))
				return;

			cur = rlim.rlim_cur;
			max = rlim.rlim_max;

			if (sscanf(value, "%lu %lu", &cur, &max) < 1)
				return;

			rlim.rlim_cur = cur;
			rlim.rlim_max = max;
		}

		setrlimit(rlimit_names[i].resource, &rlim);
		return;
	}
}

static char *
instance_gen_setns_argstr(struct blob_attr *attr)
{
	struct blob_attr *tb[__JAIL_SETNS_ATTR_MAX];
	struct blob_attr *cur;
	int rem, len, total;
	char *ret;

	blobmsg_parse(jail_setns_attr, __JAIL_SETNS_ATTR_MAX, tb,
		blobmsg_data(attr), blobmsg_data_len(attr));

	if (!tb[JAIL_SETNS_ATTR_PID] || !tb[JAIL_SETNS_ATTR_NS])
		return NULL;

	len = snprintf(NULL, 0, "%d:", blobmsg_get_u32(tb[JAIL_SETNS_ATTR_PID]));

	blobmsg_for_each_attr(cur, tb[JAIL_SETNS_ATTR_NS], rem) {
		char *tmp;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING)
			return NULL;

		tmp = blobmsg_get_string(cur);
		if (!tmp)
			return NULL;

		len += strlen(tmp) + 1;
	}

	total = len;
	ret = malloc(total);
	if (!ret)
		return NULL;

	len = snprintf(ret, total, "%d:", blobmsg_get_u32(tb[JAIL_SETNS_ATTR_PID]));

	blobmsg_for_each_attr(cur, tb[JAIL_SETNS_ATTR_NS], rem) {
		strncpy(&ret[len], blobmsg_get_string(cur), total - len);
		len += strlen(blobmsg_get_string(cur));
		ret[len++] = ',';
	}
	ret[total - 1] = '\0';

	return ret;
}

static inline int
jail_run(struct service_instance *in, char **argv)
{
	static char stop_timeout_str[12];
	static char incarnation_str[21];
	static char notify_fd_str[12];
	struct blobmsg_list_node *var;
	struct jail *jail = &in->jail;
	char *term_timeout_str;
	int argc = 0;

	argv[argc++] = UJAIL_BIN_PATH;

	if (asprintf(&term_timeout_str, "%d", in->term_timeout) == -1)
		exit(ENOMEM);

	argv[argc++] = "-t";
	argv[argc++] = term_timeout_str;

	if (jail->name) {
		argv[argc++] = "-n";
		argv[argc++] = jail->name;
	}

	if (jail->hostname) {
		argv[argc++] = "-h";
		argv[argc++] = jail->hostname;
	}

	if (in->seccomp) {
		argv[argc++] = "-S";
		argv[argc++] = in->seccomp;
	}

	if (in->seccomp_mode) {
		argv[argc++] = "-m";
		argv[argc++] = in->seccomp_mode;
	}

	if (in->seccomp_log) {
		argv[argc++] = "-M";
		argv[argc++] = in->seccomp_log;
	}

	if (in->user) {
		argv[argc++] = "-U";
		argv[argc++] = in->user;
	}

	if (in->group) {
		argv[argc++] = "-G";
		argv[argc++] = in->group;
	}

	if (in->workdir) {
		argv[argc++] = "-B";
		argv[argc++] = in->workdir;
	}

	if (in->capabilities) {
		argv[argc++] = "-C";
		argv[argc++] = in->capabilities;
	}

	if (in->no_new_privs)
		argv[argc++] = "-c";

	if (jail->procfs)
		argv[argc++] = "-p";

	if (jail->sysfs)
		argv[argc++] = "-s";

	if (jail->ubus)
		argv[argc++] = "-u";

	if (jail->udebug)
		argv[argc++] = "-D";

	if (jail->log)
		argv[argc++] = "-l";

	if (jail->ronly)
		argv[argc++] = "-o";

	if (jail->netns)
		argv[argc++] = "-N";

	if (jail->userns)
		argv[argc++] = "-f";

	if (jail->cgroupsns)
		argv[argc++] = "-F";

	if (jail->console)
		argv[argc++] = "-y";

	if (in->extroot) {
		argv[argc++] = "-R";
		argv[argc++] = in->extroot;
	}

	if (in->overlaydir) {
		argv[argc++] = "-O";
		argv[argc++] = in->overlaydir;
	}

	if (in->tmpoverlaysize) {
		argv[argc++] = "-T";
		argv[argc++] = in->tmpoverlaysize;
	}

	if (in->immediately || (in->bundle && in->respawn_run))
		argv[argc++] = "-i";

	if (jail->pidfile) {
		argv[argc++] = "-P";
		argv[argc++] = jail->pidfile;
	}

	if (jail->idmap_offset) {
		argv[argc++] = "-I";
		argv[argc++] = jail->idmap_offset;
	}
	if (jail->consolesocket) {
		argv[argc++] = "-Y";
		argv[argc++] = jail->consolesocket;
	}

	if (jail->envfile) {
		argv[argc++] = "-x";
		argv[argc++] = jail->envfile;
	}

	if (jail->statedir) {
		argv[argc++] = "-X";
		argv[argc++] = jail->statedir;
	}

	if (jail->datadir) {
		argv[argc++] = "-K";
		argv[argc++] = jail->datadir;
	}

	if (jail->resources) {
		argv[argc++] = "-W";
		argv[argc++] = jail->resources;
	}

	if (in->bundle && in->respawn_run) {
		argv[argc++] = "-g";
		argv[argc++] = "respawn";
	} else if (jail->started_by) {
		argv[argc++] = "-g";
		argv[argc++] = jail->started_by;
	}

	if (jail->stop_timeout) {
		snprintf(stop_timeout_str, sizeof(stop_timeout_str), "%u",
			 jail->stop_timeout);
		argv[argc++] = "-q";
		argv[argc++] = stop_timeout_str;
	}

	if (in->notify_fd > -1) {
		snprintf(notify_fd_str, sizeof(notify_fd_str), "%d", in->notify_fd);
		argv[argc++] = "-a";
		argv[argc++] = notify_fd_str;
	}

	snprintf(incarnation_str, sizeof(incarnation_str), "%" PRIu64,
		 in->incarnation);
	argv[argc++] = "-A";
	argv[argc++] = incarnation_str;

	if (jail->systemd_cgroup)
		argv[argc++] = "-Z";

	if (in->bundle) {
		argv[argc++] = "-J";
		argv[argc++] = in->bundle;
	}

	if (in->require_jail)
		argv[argc++] = "-E";

	blobmsg_list_for_each(&in->env, var) {
		argv[argc++] = "-e";
		argv[argc++] = (char *) blobmsg_name(var->data);
	}

	blobmsg_list_for_each(&jail->mount, var) {
		const char *type = blobmsg_data(var->data);

		if (*type == '4')
			argv[argc++] = "-b";
		else if (*type == '3')
			argv[argc++] = "-k";
		else if (*type == '2')
			argv[argc++] = "-V";
		else if (*type == '1')
			argv[argc++] = "-w";
		else
			argv[argc++] = "-r";
		argv[argc++] = (char *) blobmsg_name(var->data);
	}

	blobmsg_list_for_each(&jail->setns, var) {
		char *setns_arg = instance_gen_setns_argstr(var->data);

		if (setns_arg) {
			argv[argc++] = "-j";
			argv[argc++] = setns_arg;
		}
	}

	argv[argc++] = "--";

	return argc;
}

static int
instance_removepid(struct service_instance *in) {
	if (!in->pidfile)
		return 0;
	if (unlink(in->pidfile)) {
		ERROR("Failed to remove pidfile: %s: %m\n", in->pidfile);
		return 1;
	}
	return 0;
}

static int
instance_writepid(struct service_instance *in)
{
	FILE *_pidfile;

	if (!in->pidfile) {
		return 0;
	}
	_pidfile = fopen(in->pidfile, "w");
	if (_pidfile == NULL) {
		ERROR("failed to open pidfile for writing: %s: %m", in->pidfile);
		return 1;
	}
	if (fprintf(_pidfile, "%d\n", in->proc.pid) < 0) {
		ERROR("failed to write pidfile: %s: %m", in->pidfile);
		fclose(_pidfile);
		return 2;
	}
	if (fclose(_pidfile)) {
		ERROR("failed to close pidfile: %s: %m", in->pidfile);
		return 3;
	}

	return 0;
}

static void
instance_run(struct service_instance *in, int _stdout, int _stderr, int _status)
{
	struct blobmsg_list_node *var;
	struct blob_attr *cur;
	char **argv;
	int argc = 1; /* NULL terminated */
	int rem, _stdin;
	int jail_argc = in->jail.argc;
	bool setlbf = _stdout >= 0;

	if (in->nice)
		setpriority(PRIO_PROCESS, 0, in->nice);

	blobmsg_for_each_attr(cur, in->command, rem)
		argc++;

	blobmsg_list_for_each(&in->env, var)
		setenv(blobmsg_name(var->data), blobmsg_data(var->data), 1);

	if (setlbf)
		setenv("LD_PRELOAD", "/lib/libsetlbf.so", 1);

	blobmsg_list_for_each(&in->limits, var)
		instance_limits(blobmsg_name(var->data), blobmsg_data(var->data));

	if (in->trace)
		argc += 1;

	if (_status > -1 && in->notify_fd == JAIL_STATUS_FD)
		in->notify_fd = fcntl(in->notify_fd, F_DUPFD, JAIL_STATUS_FD + 1);

	if (in->has_jail && in->notify_fd > -1) {
		fcntl(in->notify_fd, F_SETFD, 0);
		jail_argc += 2;
	}

	if (in->has_jail && in->bundle && in->respawn_run) {
		if (!in->immediately)
			jail_argc++;
		if (!in->jail.started_by)
			jail_argc += 2;
	}

	argv = alloca(sizeof(char *) * (argc + jail_argc));
	argc = 0;

#ifdef SECCOMP_SUPPORT
	if (in->trace)
		argv[argc++] = "/sbin/utrace";
#else
	if (in->trace)
		ULOG_WARN("Seccomp support for %s::%s not available\n", in->srv->name, in->name);
#endif

	if (in->has_jail) {
		argc = jail_run(in, argv);
		if (argc != jail_argc)
			ULOG_WARN("expected %i jail params, used %i for %s::%s\n",
				jail_argc, argc, in->srv->name, in->name);
	}

	blobmsg_for_each_attr(cur, in->command, rem)
		argv[argc++] = blobmsg_data(cur);

	argv[argc] = NULL;

	if (in->stdio_fd[0] > -1)
		_stdin = in->stdio_fd[0];
	else
		_stdin = open("/dev/null", O_RDONLY);

	if (in->stdio_fd[1] > -1)
		_stdout = in->stdio_fd[1];
	else if (_stdout == -1)
		_stdout = open("/dev/null", O_WRONLY);

	if (in->stdio_fd[2] > -1)
		_stderr = in->stdio_fd[2];
	else if (_stderr == -1)
		_stderr = open("/dev/null", O_WRONLY);

	if (_stdin > -1) {
		dup2(_stdin, STDIN_FILENO);
		closefd(_stdin);
	}
	if (_stdout > -1) {
		dup2(_stdout, STDOUT_FILENO);
		closefd(_stdout);
	}
	if (_stderr > -1) {
		dup2(_stderr, STDERR_FILENO);
		closefd(_stderr);
	}

	if (_status == JAIL_STATUS_FD) {
		fcntl(_status, F_SETFD, 0);
	} else if (_status > -1) {
		dup2(_status, JAIL_STATUS_FD);
		closefd(_status);
	}

	if (!in->has_jail && in->user && in->pw_gid && initgroups(in->user, in->pw_gid)) {
		ERROR("failed to initgroups() for user %s: %m\n", in->user);
		exit(127);
	}
	if (!in->has_jail && in->gr_gid && setgid(in->gr_gid)) {
		ERROR("failed to set group id %d: %m\n", in->gr_gid);
		exit(127);
	}
	if (!in->has_jail && in->uid && setuid(in->uid)) {
		ERROR("failed to set user id %d: %m\n", in->uid);
		exit(127);
	}

	if (!in->has_jail && in->workdir && chdir(in->workdir)) {
		ERROR("failed to change directory to %s for %s::%s: %m\n",
		      in->workdir, in->srv->name, in->name);
		exit(127);
	}

	execvp(argv[0], argv);
	exit(127);
}

static bool
cgroup_sep(char c)
{
	return c == '\0' || c == ' ' || c == '\t' || c == '\n';
}

static bool
cgroup_has_controller(const char *list, const char *ctrl)
{
	size_t len = strlen(ctrl);
	const char *p = list;

	while ((p = strstr(p, ctrl))) {
		if ((p == list || cgroup_sep(p[-1])) && cgroup_sep(p[len]))
			return true;
		p += len;
	}

	return false;
}

/*
 * Delegate the configured controllers into a cgroup's subtree_control so they
 * are available in its children. Only controllers the cgroup actually exposes
 * are delegated, and failures are non-fatal.
 */
static void
cgroup_delegate(const char *cgdir)
{
	char path[256], avail[256];
	int fd, len;
	size_t i;

	snprintf(path, sizeof(path), "%s/cgroup.controllers", cgdir);
	fd = open(path, O_RDONLY);
	if (fd == -1)
		return;
	len = read(fd, avail, sizeof(avail) - 1);
	close(fd);
	if (len <= 0)
		return;
	avail[len] = '\0';

	snprintf(path, sizeof(path), "%s/cgroup.subtree_control", cgdir);
	fd = open(path, O_WRONLY);
	if (fd == -1)
		return;

	for (i = 0; i < ARRAY_SIZE(cgroup_controllers); i++) {
		if (!cgroup_has_controller(avail, cgroup_controllers[i]))
			continue;
		if (dprintf(fd, "+%s", cgroup_controllers[i]) < 0)
			ULOG_WARN("failed delegating +%s to %s: %m\n",
				  cgroup_controllers[i], path);
	}

	close(fd);
}

static int
instance_add_cgroup(const char *service, const char *instance)
{
	char cgnamebuf[256];
	struct stat sb;
	int ret;

	if (stat("/sys/fs/cgroup/cgroup.subtree_control", &sb))
		return 0;

	/* delegate top-down so each level's children are accounted from creation */
	cgroup_delegate("/sys/fs/cgroup");

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s", CGROUP_BASEDIR);
	if (ret >= sizeof(cgnamebuf))
		return -ENAMETOOLONG;
	if (mkdir_p(cgnamebuf, 0700))
		return -EPERM;
	cgroup_delegate(cgnamebuf);

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s/%s", CGROUP_BASEDIR, service);
	if (ret >= sizeof(cgnamebuf))
		return -ENAMETOOLONG;
	if (mkdir_p(cgnamebuf, 0700))
		return -EPERM;
	cgroup_delegate(cgnamebuf);

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s/%s/%s", CGROUP_BASEDIR,
		       service, instance);
	if (ret >= sizeof(cgnamebuf))
		return -ENAMETOOLONG;

	return cgroup_join(cgnamebuf);
}

/*
 * Bind the sockets of the instance to its VRF. The program is attached to
 * the instance cgroup, which outlives the process, so detach the one of an
 * earlier run if the instance has no VRF anymore.
 */
static int
instance_set_vrf(struct service_instance *in)
{
	char cgnamebuf[256];
	int fd, ret;

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s/%s/%s", CGROUP_BASEDIR,
		       in->srv->name, in->name);
	if (ret >= (int)sizeof(cgnamebuf))
		return in->vrf ? -ENAMETOOLONG : 0;

	fd = open(cgnamebuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return in->vrf ? -errno : 0;

	ret = 0;
	if (in->vrf)
		ret = vrf_attach(fd, in->vrf);
	else
		vrf_detach(fd);

	close(fd);

	return ret;
}

static void
instance_kill_cgroup(const char *service, const char *instance)
{
	char cgnamebuf[256];
	int ret;

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s/%s/%s",
		       CGROUP_BASEDIR, service, instance);
	if (ret >= (int)sizeof(cgnamebuf))
		return;

	ret = cgroup_kill(cgnamebuf);
	if (ret)
		ULOG_WARN("failed to kill cgroup of %s::%s: %s\n", service,
			  instance, strerror(-ret));
}

static void
instance_rmdir_cgroup(const char *service, const char *instance)
{
	char cgnamebuf[256];
	int ret;

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s/%s/%s", CGROUP_BASEDIR,
		       service, instance);
	if (ret >= (int)sizeof(cgnamebuf))
		return;

	/* the service cgroup stays: it keeps its instances' counters */
	if (rmdir(cgnamebuf) && errno == EBUSY)
		ULOG_WARN("failed to remove busy cgroup of %s::%s\n", service,
			  instance);
}

static void
instance_remove_cgroup(const char *service, const char *instance)
{
	instance_kill_cgroup(service, instance);
	instance_rmdir_cgroup(service, instance);
}

static void
instance_free_stdio(struct service_instance *in)
{
	if (in->_stdout.fd.fd > -1) {
		ustream_free(&in->_stdout.stream);
		close(in->_stdout.fd.fd);
		in->_stdout.fd.fd = -1;
	}

	if (in->_stderr.fd.fd > -1) {
		ustream_free(&in->_stderr.stream);
		close(in->_stderr.fd.fd);
		in->_stderr.fd.fd = -1;
	}

	if (in->console.fd.fd > -1) {
		ustream_free(&in->console.stream);
		close(in->console.fd.fd);
		in->console.fd.fd = -1;
	}

	if (in->console_client.fd.fd > -1) {
		ustream_free(&in->console_client.stream);
		close(in->console_client.fd.fd);
		in->console_client.fd.fd = -1;
	}
}

static void
instance_free_pidfd(struct service_instance *in)
{
	if (in->proc_pidfd < 0)
		return;

	close(in->proc_pidfd);
	in->proc_pidfd = -1;
}

int
instance_signal(struct service_instance *in, int sig)
{
	if (in->proc_pidfd >= 0)
		return syscall(SYS_pidfd_send_signal, in->proc_pidfd, sig, NULL, 0);

	if (!in->proc.pending) {
		errno = ESRCH;
		return -1;
	}

	return kill(in->proc.pid, sig);
}

static uint32_t
instance_respawn_delay(struct service_instance *in)
{
	uint64_t d = in->respawn_timeout * 1000ULL;
	uint64_t max = in->respawn_max * 1000ULL;
	int n;

	for (n = 1; n < in->respawn_count && d < max; n++)
		d = d * in->respawn_multiplier / 1000;

	return d < max ? d : max;
}

static bool
instance_respawn_reset(struct service_instance *in, long runtime)
{
	if (in->respawn_on_failure && !in->respawn_threshold)
		return false;

	return runtime >= in->respawn_threshold;
}

static bool
instance_respawn_schedule(struct service_instance *in, long runtime)
{
	uint32_t delay;

	if (instance_respawn_reset(in, runtime))
		in->respawn_count = in->respawn_on_failure ? 1 : 0;
	else
		in->respawn_count++;

	if (in->respawn_count > in->respawn_retry && in->respawn_retry > 0) {
		LOG("Instance %s::%s s in a crash loop %d crashes, %ld seconds since last crash\n",
		    in->srv->name, in->name, in->respawn_count, runtime);
		in->restart = in->respawn = 0;
		service_event_instance_exit("instance.fail", in);
		return false;
	}

	delay = instance_respawn_delay(in);
	in->respawn_next = uptime_get() + delay / 1000;
	service_event_instance_exit("instance.respawn", in);
	uloop_timeout_set(&in->timeout, delay);

	return true;
}

static const char *
instance_jail_state_name(struct service_instance *in)
{
	if (!in->proc.pending)
		return "stopped";

	switch (in->jail_last.type) {
	case JAIL_STATUS_CREATED:
		return "created";
	case JAIL_STATUS_RUNNING:
		return "running";
	case JAIL_STATUS_STOPPED:
		return "stopped";
	default:
		return "creating";
	}
}

static void
instance_jail_status_close(struct service_instance *in)
{
	uloop_timeout_cancel(&in->jail_create_timer);
	if (in->jail_status.fd < 0)
		return;

	uloop_fd_delete(&in->jail_status);
	close(in->jail_status.fd);
	in->jail_status.fd = -1;
}

static bool
instance_jail_failed(struct service_instance *in, const struct jail_status *st)
{
	if (in->jail_create_expired)
		return in->respawn_run;

	if (st->flags & (JAIL_STATUS_F_REQUESTED | JAIL_STATUS_F_RESTARTING))
		return false;

	if (!(st->flags & JAIL_STATUS_F_STARTED))
		return in->respawn_run;

	return !(st->flags & JAIL_STATUS_F_REAPED) || st->exit_status;
}

static void
instance_jail_status_update(struct service_instance *in, const struct jail_status *st)
{
	in->jail_last = *st;
	in->jail_state_since = uptime_get();
	uloop_timeout_cancel(&in->jail_create_timer);

	if (st->type != JAIL_STATUS_STOPPED || !in->bundle || !in->respawn ||
	    !in->respawn_on_failure || in->halt || !instance_jail_failed(in, st))
		return;

	in->exit_code = (st->flags & JAIL_STATUS_F_REAPED) ? st->exit_status : EXIT_FAILURE;
	instance_respawn_schedule(in, st->runtime);
}

static bool
instance_jail_status_read(struct service_instance *in)
{
	struct jail_status st;
	ssize_t len;

	do {
		len = recv(in->jail_status.fd, &st, sizeof(st), MSG_DONTWAIT);
		if (len == sizeof(st))
			instance_jail_status_update(in, &st);
	} while (len > 0 || (len < 0 && errno == EINTR));

	return len < 0 && errno == EAGAIN;
}

static void
instance_jail_create_timeout(struct uloop_timeout *t)
{
	struct service_instance *in = container_of(t, struct service_instance, jail_create_timer);

	if (in->jail_status.fd > -1)
		instance_jail_status_read(in);

	if (in->jail_last.type || !in->proc.pending)
		return;

	LOG("Instance %s::%s was not created in time, stopping it\n", in->srv->name, in->name);
	in->jail_create_expired = true;
	instance_signal(in, SIGTERM);
}

static void
instance_jail_status_cb(struct uloop_fd *fd, unsigned int events)
{
	struct service_instance *in = container_of(fd, struct service_instance, jail_status);

	if (!instance_jail_status_read(in))
		instance_jail_status_close(in);
}

static void
instance_jail_status_open(struct service_instance *in, int fd)
{
	uint64_t ms = (in->jail.create_timeout ?: JAIL_CREATE_TIMEOUT_DEFAULT) * 1000ULL;

	memset(&in->jail_last, 0, sizeof(in->jail_last));
	in->jail_state_since = uptime_get();
	in->jail_reporting = true;
	in->jail_create_expired = false;
	in->jail_status.fd = fd;
	in->jail_status.cb = instance_jail_status_cb;
	uloop_fd_add(&in->jail_status, ULOOP_READ);
	if (in->bundle)
		uloop_timeout_set(&in->jail_create_timer, ms < INT_MAX ? ms : INT_MAX);
}

void
instance_start(struct service_instance *in)
{
	int spair[2] = { -1, -1 };
	int opipe[2] = { -1, -1 };
	int epipe[2] = { -1, -1 };
	sigset_t oldset;
	int pid, ret;

	if (service_stop_all_pending()) {
		P_DEBUG(2, "Not starting instance %s::%s, all services are stopping\n",
			in->srv->name, in->name);
		return;
	}

	if (!avl_is_empty(&in->errors.avl)) {
		LOG("Not starting instance %s::%s, an error was indicated\n", in->srv->name, in->name);
		return;
	}

	if (!in->bundle && !in->command) {
		LOG("Not starting instance %s::%s, command not set\n", in->srv->name, in->name);
		return;
	}

	if (in->proc.pending) {
		if (in->halt)
			in->restart = true;
		return;
	}

	uloop_timeout_cancel(&in->timeout);
	in->respawn_next = 0;
	in->respawn_run = in->respawning;
	in->respawning = false;
	instance_free_stdio(in);
	in->restart = false;
	in->halt = false;

	if (!in->valid)
		return;

	if (in->_stdout.fd.fd > -2 && in->stdio_fd[1] < 0) {
		if (pipe(opipe)) {
			ULOG_WARN("pipe() failed: %m\n");
			opipe[0] = opipe[1] = -1;
		}
	}

	if (in->_stderr.fd.fd > -2 && in->stdio_fd[2] < 0) {
		if (pipe(epipe)) {
			ULOG_WARN("pipe() failed: %m\n");
			epipe[0] = epipe[1] = -1;
		}
	}

	instance_jail_status_close(in);
	if (in->has_jail &&
	    socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, spair)) {
		ULOG_WARN("socketpair() failed: %m\n");
		spair[0] = spair[1] = -1;
	}

	in->incarnation = ++last_incarnation;

	procd_signal_block(&oldset);

	pid = fork();
	if (pid < 0) {
		procd_signal_restore(&oldset);
		closefd(spair[0]);
		closefd(spair[1]);
		closefd(opipe[0]);
		closefd(opipe[1]);
		closefd(epipe[0]);
		closefd(epipe[1]);
		return;
	}

	if (!pid) {
		procd_signal_reset();
		/*
		 * A signal sent to a starting instance, e.g. the reload SIGHUP,
		 * would kill ujail before it installs its handlers. Keep the
		 * signals pending; ujail unblocks them once it can forward them.
		 */
		if (!in->has_jail)
			procd_signal_restore(&oldset);
		uloop_done();
		closefd(opipe[0]);
		closefd(epipe[0]);
		ret = instance_add_cgroup(in->srv->name, in->name);
		if (ret)
			ULOG_WARN("failed adding instance cgroup for %s: %s\n",
				  in->srv->name, strerror(-ret));

		/*
		 * Never run the instance outside of its VRF. The program only
		 * binds the sockets of processes inside the instance cgroup.
		 */
		if (!ret || !in->vrf)
			ret = instance_set_vrf(in);
		if (ret) {
			ERROR("failed binding %s::%s to vrf %s: %s\n", in->srv->name,
			      in->name, in->vrf, strerror(-ret));
			exit(127);
		}

		closefd(spair[0]);
		instance_run(in, opipe[1], epipe[1], spair[1]);
		return;
	}

	procd_signal_restore(&oldset);

	P_DEBUG(2, "Started instance %s::%s[%d]\n", in->srv->name, in->name, pid);
	in->proc.pid = pid;
	in->proc_pidfd = syscall(SYS_pidfd_open, pid, 0);
	if (in->proc_pidfd < 0)
		ULOG_WARN("pidfd_open() failed: %m\n");

	in->has_cgroup = true;
	instance_writepid(in);
	clock_gettime(CLOCK_MONOTONIC, &in->start);
	uloop_process_add(&in->proc);

	if (opipe[0] > -1) {
		ustream_fd_init(&in->_stdout, opipe[0]);
		closefd(opipe[1]);
		fcntl(opipe[0], F_SETFD, FD_CLOEXEC);
	}

	if (spair[0] > -1) {
		closefd(spair[1]);
		instance_jail_status_open(in, spair[0]);
	}

	if (epipe[0] > -1) {
		ustream_fd_init(&in->_stderr, epipe[0]);
		closefd(epipe[1]);
		fcntl(epipe[0], F_SETFD, FD_CLOEXEC);
	}

	if (in->watchdog.mode != INSTANCE_WATCHDOG_MODE_DISABLED) {
		uloop_timeout_set(&in->watchdog.timeout, in->watchdog.freq * 1000);
		P_DEBUG(2, "Started instance %s::%s watchdog timer : timeout = %d\n", in->srv->name, in->name, in->watchdog.freq);
	}

	service_event("instance.start", in->srv->name, in->name);
}

static void
instance_stdio(struct ustream *s, int prio, struct service_instance *in)
{
	char *newline, *str, ident[32];
	const char *arg0;
	int len;

	if (in->command)
		arg0 = basename(blobmsg_data(blobmsg_data(in->command)));
	else
		arg0 = in->name;
	snprintf(ident, sizeof(ident), "%s[%d]", arg0, in->proc.pid);
	ulog_open(ULOG_SYSLOG, in->syslog_facility, ident);

	do {
		str = ustream_get_read_buf(s, &len);
		if (!str)
			break;

		newline = memchr(str, '\n', len);
		if (!newline && (s->r.buffer_len != len))
			break;

		if (newline) {
			*newline = 0;
			len = newline + 1 - str;
		}
		ulog(prio, "%s\n", str);

		ustream_consume(s, len);
	} while (1);

	ulog_open(ULOG_SYSLOG, LOG_DAEMON, "procd");
}

static void
instance_stdout(struct ustream *s, int bytes)
{
	instance_stdio(s, LOG_INFO,
	               container_of(s, struct service_instance, _stdout.stream));
}

static void
instance_console(struct ustream *s, int bytes)
{
	struct service_instance *in = container_of(s, struct service_instance, console.stream);
	char *buf;
	int len;

	do {
		buf = ustream_get_read_buf(s, &len);
		if (!buf)
			break;

		DEBUG(LOG_INFO, "out: %s\n", buf);

		/* test if console client is attached */
		if (in->console_client.fd.fd > -1)
			ustream_write(&in->console_client.stream, buf, len, false);

		ustream_consume(s, len);
	} while (1);
}

static void
instance_console_client(struct ustream *s, int bytes)
{
	struct service_instance *in = container_of(s, struct service_instance, console_client.stream);
	char *buf;
	int len;

	do {
		buf = ustream_get_read_buf(s, &len);
		if (!buf)
			break;

		DEBUG(LOG_INFO, "in: %s\n", buf);
		ustream_write(&in->console.stream, buf, len, false);
		ustream_consume(s, len);
	} while (1);
}

static void
instance_stderr(struct ustream *s, int bytes)
{
	instance_stdio(s, LOG_ERR,
	               container_of(s, struct service_instance, _stderr.stream));
}

bool
instance_pending(struct service_instance *in)
{
	return in->proc.pending || in->cgroup_timeout.pending;
}

int
instance_term_timeout(struct service_instance *in)
{
	if (in->has_jail)
		return in->term_timeout * 2;

	return in->term_timeout;
}

static void
instance_timeout(struct uloop_timeout *t)
{
	struct service_instance *in;

	in = container_of(t, struct service_instance, timeout);

	if (in->halt) {
		LOG("Instance %s::%s pid %d not stopped on SIGTERM, sending SIGKILL instead\n",
				in->srv->name, in->name, in->proc.pid);
		if (in->has_cgroup)
			instance_kill_cgroup(in->srv->name, in->name);

		instance_signal(in, SIGKILL);
	} else if (in->restart || in->respawn) {
		if (in->respawn && in->respawn_on_failure && !in->restart) {
			in->respawning = true;
			in->respawn_next = 0;
			in->respawn_last = uptime_get();
		}

		if (in->bundle && in->proc.pending) {
			in->halt = true;
			in->restart = true;
			instance_signal(in, SIGTERM);
			uloop_timeout_set(&in->timeout, instance_term_timeout(in) * 1000);
			return;
		}

		instance_start(in);
		rc(in->srv->name, "running");
	}
}

static void
instance_delete(struct service_instance *in)
{
	struct service *s = in->srv;

	avl_delete(&s->instances.avl, &in->node.avl);
	instance_free(in);
	service_stopped(s);
}

static int
instance_exit_code(int ret)
{
	if (WIFEXITED(ret)) {
		return WEXITSTATUS(ret);
	}

	if (WIFSIGNALED(ret)) {
		return SIGNALLED_OFFSET + WTERMSIG(ret);
	}

	if (WIFSTOPPED(ret)) {
		return WSTOPSIG(ret);
	}

	return 1;
}

static void
instance_cgroup_survivors(const char *service, const char *instance)
{
	char cgnamebuf[256];
	char buf[128];
	ssize_t len;
	int fd, ret;
	char *c;

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s/%s/%s/cgroup.procs",
		       CGROUP_BASEDIR, service, instance);
	if (ret >= (int)sizeof(cgnamebuf))
		return;

	fd = open(cgnamebuf, O_RDONLY);
	if (fd < 0)
		return;

	len = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (len <= 0)
		return;

	buf[len] = '\0';
	for (c = buf; *c; c++)
		if (*c == '\n')
			*c = ' ';

	ULOG_WARN("cgroup of %s::%s still holds pid(s): %s\n", service,
		  instance, buf);
}

static void
instance_cgroup_wait_stop(struct service_instance *in)
{
	uloop_timeout_cancel(&in->cgroup_timeout);

	if (in->cgroup_events.fd < 0)
		return;

	uloop_fd_delete(&in->cgroup_events);
	close(in->cgroup_events.fd);
	in->cgroup_events.fd = -1;
}

static bool
instance_jail_died(struct service_instance *in)
{
	if (in->respawn_run)
		return true;

	return in->exit_signalled && in->jail_last.type == JAIL_STATUS_RUNNING;
}

static bool
instance_respawn_exit(struct service_instance *in, long runtime)
{
	if (in->bundle && in->respawn_on_failure && in->jail_reporting) {
		if (in->jail_last.type == JAIL_STATUS_STOPPED || !instance_jail_died(in))
			return true;
	} else if (in->respawn_on_failure && !in->exit_code) {
		return true;
	}

	return instance_respawn_schedule(in, runtime);
}

static void
instance_exit_done(struct service_instance *in)
{
	bool restart = false;
	long runtime;

	if (in->proc.pending)
		return;

	if (in->has_cgroup)
		instance_rmdir_cgroup(in->srv->name, in->name);

	runtime = in->stop.tv_sec - in->start.tv_sec;

	if (in->halt) {
		if (in->restart)
			restart = true;
		else
			instance_delete(in);
	} else if (in->restart) {
		restart = true;
	} else if (in->respawn && !instance_respawn_exit(in, runtime)) {
		in->halt = 1;
	}

	if (restart) {
		instance_start(in);
		rc(in->srv->name, "running");
	}

	service_stop_all_check();
}

static void
instance_cgroup_timeout_cb(struct uloop_timeout *t)
{
	struct service_instance *in;
	bool populated;

	in = container_of(t, struct service_instance, cgroup_timeout);
	populated = in->cgroup_events.fd > -1 &&
		    cgroup_populated(in->cgroup_events.fd);

	instance_cgroup_wait_stop(in);

	if (populated && !in->proc.pending)
		instance_cgroup_survivors(in->srv->name, in->name);

	instance_exit_done(in);
}

static void
instance_cgroup_events_cb(struct uloop_fd *fd, unsigned int events)
{
	struct service_instance *in;

	in = container_of(fd, struct service_instance, cgroup_events);

	if (cgroup_populated(fd->fd))
		return;

	uloop_timeout_set(&in->cgroup_timeout, 0);
}

static void
instance_cgroup_wait(struct service_instance *in)
{
	char cgnamebuf[256];
	int fd, ret;

	instance_cgroup_wait_stop(in);

	ret = snprintf(cgnamebuf, sizeof(cgnamebuf), "%s/%s/%s/cgroup.events",
		       CGROUP_BASEDIR, in->srv->name, in->name);
	if (ret >= (int)sizeof(cgnamebuf)) {
		instance_exit_done(in);
		return;
	}

	fd = open(cgnamebuf, O_RDONLY);
	if (fd < 0) {
		instance_exit_done(in);
		return;
	}

	in->cgroup_events.fd = fd;
	uloop_timeout_set(&in->cgroup_timeout, CGROUP_DRAIN_TIMEOUT_MSEC);
	uloop_fd_add(&in->cgroup_events, ULOOP_PRIORITY);

	if (!cgroup_populated(fd))
		uloop_timeout_set(&in->cgroup_timeout, 0);
}

static void
instance_exit(struct uloop_process *p, int ret)
{
	struct service_instance *in;
	long runtime;

	in = container_of(p, struct service_instance, proc);

	instance_free_pidfd(in);
	clock_gettime(CLOCK_MONOTONIC, &in->stop);
	runtime = in->stop.tv_sec - in->start.tv_sec;

	P_DEBUG(2, "Instance %s::%s exit with error code %d after %ld seconds\n", in->srv->name, in->name, ret, runtime);

	in->exit_code = instance_exit_code(ret);
	in->exit_signalled = WIFSIGNALED(ret);
	if (!in->respawn_next || in->halt)
		uloop_timeout_cancel(&in->timeout);
	uloop_timeout_cancel(&in->watchdog.timeout);

	if (in->jail_status.fd > -1) {
		instance_jail_status_read(in);
		instance_jail_status_close(in);
	}

	if (in->halt)
		instance_removepid(in);

	service_event("instance.stop", in->srv->name, in->name);

	if (!in->has_cgroup) {
		instance_exit_done(in);
		return;
	}

	instance_kill_cgroup(in->srv->name, in->name);
	instance_cgroup_wait(in);
}

void
instance_stop(struct service_instance *in, bool halt)
{
	/*
	 * While the cgroup drains, instance_exit_done() is still due and
	 * acts on the flags below. A delete here would leave the caller
	 * with an instance, and maybe a service, that is already freed.
	 */
	bool draining = in->cgroup_timeout.pending;

	if (!in->proc.pending && !draining) {
		if (halt)
			instance_delete(in);
		return;
	}
	in->halt = halt;
	in->restart = in->respawn = false;
	in->respawning = false;
	in->respawn_next = 0;
	if (!in->proc.pending) {
		uloop_timeout_cancel(&in->timeout);
		return;
	}

	instance_signal(in, SIGTERM);
	uloop_timeout_set(&in->timeout, instance_term_timeout(in) * 1000);
}

static void
instance_restart(struct service_instance *in, bool reload)
{
	if (!in->proc.pending)
		return;

	if (reload && in->reload_signal) {
		instance_signal(in, in->reload_signal);
		return;
	}

	in->halt = true;
	in->restart = true;
	in->respawning = false;
	instance_signal(in, SIGTERM);
	uloop_timeout_set(&in->timeout, instance_term_timeout(in) * 1000);
}

static void
instance_watchdog(struct uloop_timeout *t)
{
	struct service_instance *in = container_of(t, struct service_instance, watchdog.timeout);

	P_DEBUG(3, "instance %s::%s watchdog timer expired\n", in->srv->name, in->name);

	if (in->respawn)
		instance_restart(in, true);
	else
		instance_stop(in, true);
}

static bool string_changed(const char *a, const char *b)
{
	return !((!a && !b) || (a && b && !strcmp(a, b)));
}

static bool
instance_config_changed(struct service_instance *in, struct service_instance *in_new)
{
	if (!in->valid || !in_new->valid)
		return true;

	if (!blob_attr_equal(in->command, in_new->command))
		return true;

	if (string_changed(in->workdir, in_new->workdir))
		return true;

	if (string_changed(in->bundle, in_new->bundle))
		return true;

	if (string_changed(in->extroot, in_new->extroot))
		return true;

	if (string_changed(in->overlaydir, in_new->overlaydir))
		return true;

	if (string_changed(in->tmpoverlaysize, in_new->tmpoverlaysize))
		return true;

	if (!blobmsg_list_equal(&in->env, &in_new->env))
		return true;

	if (!blobmsg_list_equal(&in->netdev, &in_new->netdev))
		return true;

	if (!blobmsg_list_equal(&in->file, &in_new->file))
		return true;

	if (in->nice != in_new->nice)
		return true;

	if (in->syslog_facility != in_new->syslog_facility)
		return true;

	if (string_changed(in->user, in_new->user))
		return true;

	if (string_changed(in->group, in_new->group))
		return true;

	if (in->uid != in_new->uid)
		return true;

	if (in->pw_gid != in_new->pw_gid)
		return true;

	if (in->gr_gid != in_new->gr_gid)
		return true;

	if (string_changed(in->pidfile, in_new->pidfile))
		return true;

	if (in->respawn_retry != in_new->respawn_retry)
		return true;
	if (in->respawn_threshold != in_new->respawn_threshold)
		return true;
	if (in->respawn_timeout != in_new->respawn_timeout)
		return true;
	if (in->respawn_max != in_new->respawn_max)
		return true;
	if (in->respawn_multiplier != in_new->respawn_multiplier)
		return true;
	if (in->respawn_on_failure != in_new->respawn_on_failure)
		return true;

	if (in->reload_signal != in_new->reload_signal)
		return true;

	if (in->term_timeout != in_new->term_timeout)
		return true;

	if (string_changed(in->seccomp, in_new->seccomp))
		return true;

	if (string_changed(in->seccomp_mode, in_new->seccomp_mode))
		return true;

	if (string_changed(in->seccomp_log, in_new->seccomp_log))
		return true;

	if (string_changed(in->capabilities, in_new->capabilities))
		return true;

	if (string_changed(in->vrf, in_new->vrf))
		return true;

	/* sockets stay bound to the old ifindex if the VRF was recreated */
	if (in->vrf_ifindex != in_new->vrf_ifindex)
		return true;

	if (!blobmsg_list_equal(&in->limits, &in_new->limits))
		return true;

	if (!blobmsg_list_equal(&in->jail.mount, &in_new->jail.mount))
		return true;

	if (!blobmsg_list_equal(&in->jail.setns, &in_new->jail.setns))
		return true;

	if (!blobmsg_list_equal(&in->errors, &in_new->errors))
		return true;

	if (in->has_jail != in_new->has_jail)
		return true;

	if (in->trace != in_new->trace)
		return true;

	if (in->require_jail != in_new->require_jail)
		return true;

	if (in->immediately != in_new->immediately)
		return true;

	if (in->no_new_privs != in_new->no_new_privs)
		return true;

	if (string_changed(in->jail.name, in_new->jail.name))
		return true;

	if (string_changed(in->jail.hostname, in_new->jail.hostname))
		return true;

	if (string_changed(in->jail.pidfile, in_new->jail.pidfile))
		return true;

	if (string_changed(in->jail.consolesocket, in_new->jail.consolesocket))
		return true;

	if (string_changed(in->jail.envfile, in_new->jail.envfile))
		return true;

	if (string_changed(in->jail.statedir, in_new->jail.statedir))
		return true;

	if (string_changed(in->jail.datadir, in_new->jail.datadir))
		return true;

	if (string_changed(in->jail.resources, in_new->jail.resources))
		return true;

	if (in->jail.create_timeout != in_new->jail.create_timeout)
		return true;

	if (in->jail.stop_timeout != in_new->jail.stop_timeout)
		return true;

	if (in->jail.flags != in_new->jail.flags)
		return true;

	if (!in->watchdog.self_managed && in->watchdog.mode != in_new->watchdog.mode)
		return true;

	if (!in->watchdog.self_managed && in->watchdog.freq != in_new->watchdog.freq)
		return true;

	return false;
}

static bool
instance_netdev_cmp(struct blobmsg_list_node *l1, struct blobmsg_list_node *l2)
{
	struct instance_netdev *n1 = container_of(l1, struct instance_netdev, node);
	struct instance_netdev *n2 = container_of(l2, struct instance_netdev, node);

	return n1->ifindex == n2->ifindex;
}

static void
instance_netdev_update(struct blobmsg_list_node *l)
{
	struct instance_netdev *n = container_of(l, struct instance_netdev, node);

	n->ifindex = if_nametoindex(n->node.avl.key);
}

static bool
instance_file_cmp(struct blobmsg_list_node *l1, struct blobmsg_list_node *l2)
{
	struct instance_file *f1 = container_of(l1, struct instance_file, node);
	struct instance_file *f2 = container_of(l2, struct instance_file, node);

	return !memcmp(f1->md5, f2->md5, sizeof(f1->md5));
}

static void
instance_file_update(struct blobmsg_list_node *l)
{
	struct instance_file *f = container_of(l, struct instance_file, node);
	md5_ctx_t md5;
	char buf[256];
	int len, fd;

	memset(f->md5, 0, sizeof(f->md5));

	fd = open(l->avl.key, O_RDONLY);
	if (fd < 0)
		return;

	md5_begin(&md5);
	do {
		len = read(fd, buf, sizeof(buf));
		if (len < 0) {
			if (errno == EINTR)
				continue;

			break;
		}
		if (!len)
			break;

		md5_hash(buf, len, &md5);
	} while(1);

	md5_end(f->md5, &md5);
	close(fd);
}

static void
instance_fill_any(struct blobmsg_list *l, struct blob_attr *cur)
{
	if (!cur)
		return;

	blobmsg_list_fill(l, blobmsg_data(cur), blobmsg_data_len(cur), false);
}

static bool
instance_fill_array(struct blobmsg_list *l, struct blob_attr *cur, blobmsg_update_cb cb, bool array)
{
	struct blobmsg_list_node *node;

	if (!cur)
		return true;

	if (!blobmsg_check_attr_list(cur, BLOBMSG_TYPE_STRING))
		return false;

	blobmsg_list_fill(l, blobmsg_data(cur), blobmsg_data_len(cur), array);
	if (cb) {
		blobmsg_list_for_each(l, node)
			cb(node);
	}
	return true;
}

static int
instance_jail_parse(struct service_instance *in, struct blob_attr *attr)
{
	struct blob_attr *tb[__JAIL_ATTR_MAX];
	struct jail *jail = &in->jail;
	struct blobmsg_list_node *var;

	/* Without a jail request, ujail only applies the seccomp filter. */
	if (attr)
		blobmsg_parse(jail_attr, __JAIL_ATTR_MAX, tb,
			blobmsg_data(attr), blobmsg_data_len(attr));
	else
		memset(tb, 0, sizeof(tb));

	jail->argc = 6;

	if (tb[JAIL_ATTR_REQUIREJAIL] && blobmsg_get_bool(tb[JAIL_ATTR_REQUIREJAIL])) {
		in->require_jail = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_IMMEDIATELY] && blobmsg_get_bool(tb[JAIL_ATTR_IMMEDIATELY])) {
		in->immediately = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_NAME]) {
		jail->name = strdup(blobmsg_get_string(tb[JAIL_ATTR_NAME]));
		jail->argc += 2;
	}
	if (tb[JAIL_ATTR_HOSTNAME]) {
		jail->hostname = strdup(blobmsg_get_string(tb[JAIL_ATTR_HOSTNAME]));
		jail->argc += 2;
	}
	if (tb[JAIL_ATTR_PROCFS] && blobmsg_get_bool(tb[JAIL_ATTR_PROCFS])) {
		jail->procfs = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_SYSFS] && blobmsg_get_bool(tb[JAIL_ATTR_SYSFS])) {
		jail->sysfs = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_UBUS] && blobmsg_get_bool(tb[JAIL_ATTR_UBUS])) {
		jail->ubus = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_UDEBUG] && blobmsg_get_bool(tb[JAIL_ATTR_UDEBUG])) {
		jail->udebug = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_LOG] && blobmsg_get_bool(tb[JAIL_ATTR_LOG])) {
		jail->log = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_RONLY] && blobmsg_get_bool(tb[JAIL_ATTR_RONLY])) {
		jail->ronly = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_NETNS] && blobmsg_get_bool(tb[JAIL_ATTR_NETNS])) {
		jail->netns = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_USERNS] && blobmsg_get_bool(tb[JAIL_ATTR_USERNS])) {
		jail->userns = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_CGROUPSNS] && blobmsg_get_bool(tb[JAIL_ATTR_CGROUPSNS])) {
		jail->cgroupsns = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_CONSOLE] && blobmsg_get_bool(tb[JAIL_ATTR_CONSOLE])) {
		jail->console = true;
		jail->argc++;
	}
	if (tb[JAIL_ATTR_PIDFILE]) {
		jail->pidfile = strdup(blobmsg_get_string(tb[JAIL_ATTR_PIDFILE]));
		jail->argc += 2;
	}

	if (tb[JAIL_ATTR_IDMAP_OFFSET]) {
		jail->idmap_offset = strdup(blobmsg_get_string(tb[JAIL_ATTR_IDMAP_OFFSET]));
		jail->argc += 2;
	}
	if (tb[JAIL_ATTR_CONSOLESOCKET]) {
		jail->consolesocket = strdup(blobmsg_get_string(tb[JAIL_ATTR_CONSOLESOCKET]));
		jail->argc += 2;
	}

	if (tb[JAIL_ATTR_SYSTEMDCGROUP] && blobmsg_get_bool(tb[JAIL_ATTR_SYSTEMDCGROUP])) {
		jail->systemd_cgroup = true;
		jail->argc++;
	}

	if (tb[JAIL_ATTR_ENVFILE]) {
		jail->envfile = strdup(blobmsg_get_string(tb[JAIL_ATTR_ENVFILE]));
		jail->argc += 2;
	}

	if (tb[JAIL_ATTR_STATEDIR] && *blobmsg_get_string(tb[JAIL_ATTR_STATEDIR])) {
		jail->statedir = strdup(blobmsg_get_string(tb[JAIL_ATTR_STATEDIR]));
		jail->argc += 2;
	}

	if (tb[JAIL_ATTR_DATADIR] && *blobmsg_get_string(tb[JAIL_ATTR_DATADIR])) {
		jail->datadir = strdup(blobmsg_get_string(tb[JAIL_ATTR_DATADIR]));
		jail->argc += 2;
	}

	if (tb[JAIL_ATTR_RESOURCES] && *blobmsg_get_string(tb[JAIL_ATTR_RESOURCES])) {
		jail->resources = strdup(blobmsg_get_string(tb[JAIL_ATTR_RESOURCES]));
		jail->argc += 2;
	}

	if (tb[JAIL_ATTR_STARTED_BY] && *blobmsg_get_string(tb[JAIL_ATTR_STARTED_BY])) {
		jail->started_by = strdup(blobmsg_get_string(tb[JAIL_ATTR_STARTED_BY]));
		jail->argc += 2;
	}

	if (tb[JAIL_ATTR_STOP_TIMEOUT]) {
		jail->stop_timeout = blobmsg_get_u32(tb[JAIL_ATTR_STOP_TIMEOUT]);
		if (jail->stop_timeout)
			jail->argc += 2;
	}

	if (tb[JAIL_ATTR_CREATE_TIMEOUT])
		jail->create_timeout = blobmsg_get_u32(tb[JAIL_ATTR_CREATE_TIMEOUT]);

	if (tb[JAIL_ATTR_SETNS]) {
		struct blob_attr *cur;
		int rem;

		blobmsg_for_each_attr(cur, tb[JAIL_ATTR_SETNS], rem)
			jail->argc += 2;
		blobmsg_list_fill(&jail->setns, blobmsg_data(tb[JAIL_ATTR_SETNS]),
				  blobmsg_data_len(tb[JAIL_ATTR_SETNS]), true);
	}

	if (tb[JAIL_ATTR_MOUNT]) {
		struct blob_attr *cur;
		int rem;

		blobmsg_for_each_attr(cur, tb[JAIL_ATTR_MOUNT], rem)
			jail->argc += 2;
		instance_fill_array(&jail->mount, tb[JAIL_ATTR_MOUNT], NULL, false);
	}

	blobmsg_list_for_each(&in->env, var)
		jail->argc += 2;

	if (in->seccomp)
		jail->argc += 2;

	if (in->seccomp_mode)
		jail->argc += 2;

	if (in->seccomp_log)
		jail->argc += 2;

	if (in->capabilities)
		jail->argc += 2;

	if (in->user)
		jail->argc += 2;

	if (in->group)
		jail->argc += 2;

	if (in->workdir)
		jail->argc += 2;

	if (in->extroot)
		jail->argc += 2;

	if (in->overlaydir)
		jail->argc += 2;

	if (in->tmpoverlaysize)
		jail->argc += 2;

	if (in->no_new_privs)
		jail->argc++;

	if (in->bundle)
		jail->argc += 2;

	return true;
}

static bool
instance_config_parse_command(struct service_instance *in, struct blob_attr **tb)
{
	struct blob_attr *cur, *cur2;
	bool ret = false;
	int rem;

	cur = tb[INSTANCE_ATTR_COMMAND];
	if (!cur) {
		in->command = NULL;
		return true;
	}

	if (!blobmsg_check_attr_list(cur, BLOBMSG_TYPE_STRING))
		return false;

	blobmsg_for_each_attr(cur2, cur, rem) {
		ret = true;
		break;
	}

	in->command = cur;
	return ret;
}

static bool
instance_config_parse_respawn_policy(struct service_instance *in, struct blob_attr *attr)
{
	struct blob_attr *tb[__RESPAWN_POLICY_MAX];
	uint32_t vals[__RESPAWN_POLICY_MAX];
	int i;

	blobmsg_parse(respawn_policy_attr, __RESPAWN_POLICY_MAX, tb,
		      blobmsg_data(attr), blobmsg_data_len(attr));

	for (i = 0; i < __RESPAWN_POLICY_MAX; i++) {
		if (!tb[i])
			return false;

		vals[i] = blobmsg_get_u32(tb[i]);
	}

	if (!vals[RESPAWN_POLICY_MIN] || vals[RESPAWN_POLICY_MAX] < vals[RESPAWN_POLICY_MIN] ||
	    vals[RESPAWN_POLICY_MULTIPLIER] < 1000 || vals[RESPAWN_POLICY_MAX] > INT_MAX / 1000)
		return false;

	in->respawn = true;
	in->respawn_on_failure = true;
	in->respawn_count = 0;
	in->respawn_timeout = vals[RESPAWN_POLICY_MIN];
	in->respawn_max = vals[RESPAWN_POLICY_MAX];
	in->respawn_multiplier = vals[RESPAWN_POLICY_MULTIPLIER];
	in->respawn_retry = vals[RESPAWN_POLICY_MAX_RETRIES];
	in->respawn_threshold = vals[RESPAWN_POLICY_RESET_PERIOD];

	return true;
}

static bool
instance_config_parse(struct service_instance *in)
{
	struct blob_attr *tb[__INSTANCE_ATTR_MAX];
	struct blob_attr *cur, *cur2;
	struct stat s;
	int rem, r;

	blobmsg_parse(instance_attr, __INSTANCE_ATTR_MAX, tb,
		blobmsg_data(in->config), blobmsg_data_len(in->config));

	if (!tb[INSTANCE_ATTR_BUNDLE] && !instance_config_parse_command(in, tb))
			return false;

	if (tb[INSTANCE_ATTR_TERMTIMEOUT])
		in->term_timeout = blobmsg_get_u32(tb[INSTANCE_ATTR_TERMTIMEOUT]);
	if (tb[INSTANCE_ATTR_RESPAWN]) {
		int i = 0;
		uint32_t vals[3] = { 3600, 5, 5};

		blobmsg_for_each_attr(cur2, tb[INSTANCE_ATTR_RESPAWN], rem) {
			if (i >= 3)
				break;

			if (blobmsg_type(cur2) != BLOBMSG_TYPE_STRING)
				continue;
			vals[i] = atoi(blobmsg_get_string(cur2));
			i++;
		}
		in->respawn = true;
		in->respawn_count = 0;
		in->respawn_threshold = vals[0];
		in->respawn_timeout = vals[1];
		in->respawn_retry = vals[2];
		in->respawn_max = vals[1];
		in->respawn_multiplier = 1000;
	}
	if (tb[INSTANCE_ATTR_RESPAWN_POLICY] &&
	    !instance_config_parse_respawn_policy(in, tb[INSTANCE_ATTR_RESPAWN_POLICY]))
		return false;
	if (tb[INSTANCE_ATTR_TRIGGER]) {
		in->trigger = tb[INSTANCE_ATTR_TRIGGER];
		trigger_add(in->trigger, in);
	}

	if (tb[INSTANCE_ATTR_WATCH]) {
		blobmsg_for_each_attr(cur2, tb[INSTANCE_ATTR_WATCH], rem) {
			if (blobmsg_type(cur2) != BLOBMSG_TYPE_STRING)
				continue;
			P_DEBUG(3, "watch for %s\n", blobmsg_get_string(cur2));
			watch_add(blobmsg_get_string(cur2), in);
		}
	}

	if ((cur = tb[INSTANCE_ATTR_NICE])) {
		in->nice = (int8_t) blobmsg_get_u32(cur);
		if (in->nice < -20 || in->nice > 20)
			return false;
	}

	if (tb[INSTANCE_ATTR_USER]) {
		const char *user = blobmsg_get_string(tb[INSTANCE_ATTR_USER]);
		struct passwd *p = getpwnam(user);
		if (p) {
			in->user = strdup(user);
			in->uid = p->pw_uid;
			in->gr_gid = in->pw_gid = p->pw_gid;
		}
	}

	if (tb[INSTANCE_ATTR_GROUP]) {
		const char *group = blobmsg_get_string(tb[INSTANCE_ATTR_GROUP]);
		struct group *p = getgrnam(group);
		if (p) {
			in->group = strdup(group);
			in->gr_gid = p->gr_gid;
		}
	}

	if (tb[INSTANCE_ATTR_WORKDIR]) {
		in->workdir = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_WORKDIR]));
		if (!in->workdir)
			return false;
	}

	if (tb[INSTANCE_ATTR_TRACE])
		in->trace = blobmsg_get_bool(tb[INSTANCE_ATTR_TRACE]);

	if (tb[INSTANCE_ATTR_NO_NEW_PRIVS])
		in->no_new_privs = blobmsg_get_bool(tb[INSTANCE_ATTR_NO_NEW_PRIVS]);

	if (!in->trace && tb[INSTANCE_ATTR_SECCOMP])
		in->seccomp = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_SECCOMP]));

	if (tb[INSTANCE_ATTR_SECCOMP_MODE])
		in->seccomp_mode = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_SECCOMP_MODE]));

	if (tb[INSTANCE_ATTR_SECCOMP_LOG])
		in->seccomp_log = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_SECCOMP_LOG]));

	if (tb[INSTANCE_ATTR_CAPABILITIES])
		in->capabilities = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_CAPABILITIES]));

	if (tb[INSTANCE_ATTR_VRF] && *blobmsg_get_string(tb[INSTANCE_ATTR_VRF])) {
		in->vrf = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_VRF]));
		in->vrf_ifindex = if_nametoindex(in->vrf);
	}

	if (tb[INSTANCE_ATTR_EXTROOT])
		in->extroot = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_EXTROOT]));

	if (tb[INSTANCE_ATTR_OVERLAYDIR])
		in->overlaydir = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_OVERLAYDIR]));

	if (tb[INSTANCE_ATTR_TMPOVERLAYSIZE])
		in->tmpoverlaysize = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_TMPOVERLAYSIZE]));

	if (tb[INSTANCE_ATTR_BUNDLE])
		in->bundle = strdup(blobmsg_get_string(tb[INSTANCE_ATTR_BUNDLE]));

	if (tb[INSTANCE_ATTR_PIDFILE]) {
		char *pidfile = blobmsg_get_string(tb[INSTANCE_ATTR_PIDFILE]);
		if (pidfile)
			in->pidfile = strdup(pidfile);
	}

	if (tb[INSTANCE_ATTR_RELOADSIG])
		in->reload_signal = blobmsg_get_u32(tb[INSTANCE_ATTR_RELOADSIG]);

	if (tb[INSTANCE_ATTR_STDOUT] && blobmsg_get_bool(tb[INSTANCE_ATTR_STDOUT]))
		in->_stdout.fd.fd = -1;

	if (tb[INSTANCE_ATTR_STDERR] && blobmsg_get_bool(tb[INSTANCE_ATTR_STDERR]))
		in->_stderr.fd.fd = -1;

	instance_fill_any(&in->data, tb[INSTANCE_ATTR_DATA]);

	if (!instance_fill_array(&in->env, tb[INSTANCE_ATTR_ENV], NULL, false))
		return false;

	if (!instance_fill_array(&in->netdev, tb[INSTANCE_ATTR_NETDEV], instance_netdev_update, true))
		return false;

	if (!instance_fill_array(&in->file, tb[INSTANCE_ATTR_FILE], instance_file_update, true))
		return false;

	if (!instance_fill_array(&in->limits, tb[INSTANCE_ATTR_LIMITS], NULL, false))
		return false;

	if (!instance_fill_array(&in->errors, tb[INSTANCE_ATTR_ERROR], NULL, true))
		return false;

	if (tb[INSTANCE_ATTR_FACILITY]) {
		int facility = syslog_facility_str_to_int(blobmsg_get_string(tb[INSTANCE_ATTR_FACILITY]));
		if (facility != -1) {
			in->syslog_facility = facility;
			P_DEBUG(3, "setting facility '%s'\n", blobmsg_get_string(tb[INSTANCE_ATTR_FACILITY]));
		} else
			P_DEBUG(3, "unknown syslog facility '%s' given, using default (LOG_DAEMON)\n", blobmsg_get_string(tb[INSTANCE_ATTR_FACILITY]));
	}

	if (tb[INSTANCE_ATTR_WATCHDOG]) {
		int i = 0;
		uint32_t vals[2] = { 0, 30 };

		blobmsg_for_each_attr(cur2, tb[INSTANCE_ATTR_WATCHDOG], rem) {
			if (i >= 2)
				break;

			if (blobmsg_type(cur2) != BLOBMSG_TYPE_STRING)
				continue;
			vals[i] = atoi(blobmsg_get_string(cur2));
			i++;
		}

		if (vals[0] >= 0 && vals[0] < __INSTANCE_WATCHDOG_MODE_MAX) {
			in->watchdog.mode = vals[0];
			P_DEBUG(3, "setting watchdog mode (%d)\n", vals[0]);
		} else {
			in->watchdog.mode = 0;
			P_DEBUG(3, "unknown watchdog mode (%d) given, using default (0)\n", vals[0]);
		}

		if (vals[1] > 0) {
			in->watchdog.freq = vals[1];
			P_DEBUG(3, "setting watchdog timeout (%d)\n", vals[1]);
		} else {
			in->watchdog.freq = 30;
			P_DEBUG(3, "invalid watchdog timeout (%d) given, using default (30)\n", vals[1]);
		}
	}

	/*
	 * ujail applies the seccomp filter, so a service which has one is
	 * run by ujail even when it asks for no jail.
	 */
	if (!in->trace && (tb[INSTANCE_ATTR_JAIL] || in->seccomp))
		in->has_jail = instance_jail_parse(in, tb[INSTANCE_ATTR_JAIL]);

	/*
	 * The VRF is looked up in our network namespace and its program is
	 * attached to the instance cgroup, which a container leaves.
	 */
	if (in->vrf && (in->bundle || in->jail.netns ||
			!avl_is_empty(&in->jail.setns.avl))) {
		ERROR("Cannot use vrf %s for service %s::%s with bundle, netns or setns\n",
				in->vrf, in->srv->name, in->name);
		return false;
	}

	if (in->has_jail) {
		r = stat(UJAIL_BIN_PATH, &s);
		if (r < 0) {
			if (in->require_jail) {
				ERROR("Cannot jail service %s::%s. %s: %m (%d)\n",
						in->srv->name, in->name, UJAIL_BIN_PATH, r);
				return false;
			}
			P_DEBUG(2, "unable to find %s: %m (%d)\n", UJAIL_BIN_PATH, r);
			if (in->seccomp)
				ULOG_WARN("No %s: starting %s::%s without its seccomp filter\n",
					  UJAIL_BIN_PATH, in->srv->name, in->name);
			in->has_jail = false;
		}
	}

	return true;
}

static void
instance_config_cleanup(struct service_instance *in)
{
	blobmsg_list_free(&in->env);
	blobmsg_list_free(&in->data);
	blobmsg_list_free(&in->netdev);
	blobmsg_list_free(&in->file);
	blobmsg_list_free(&in->limits);
	blobmsg_list_free(&in->errors);
	blobmsg_list_free(&in->jail.mount);
	blobmsg_list_free(&in->jail.setns);
}

static void
instance_config_move_strdup(char **dst, char *src)
{
	if (*dst) {
		free(*dst);
		*dst = NULL;
	}

	if (!src)
		return;

	*dst = strdup(src);
}

static void
instance_config_move(struct service_instance *in, struct service_instance *in_src)
{
	instance_config_cleanup(in);
	blobmsg_list_move(&in->env, &in_src->env);
	blobmsg_list_move(&in->data, &in_src->data);
	blobmsg_list_move(&in->netdev, &in_src->netdev);
	blobmsg_list_move(&in->file, &in_src->file);
	blobmsg_list_move(&in->limits, &in_src->limits);
	blobmsg_list_move(&in->errors, &in_src->errors);
	blobmsg_list_move(&in->jail.mount, &in_src->jail.mount);
	blobmsg_list_move(&in->jail.setns, &in_src->jail.setns);
	in->trigger = in_src->trigger;
	in->command = in_src->command;
	in->respawn = in_src->respawn;
	in->respawn_retry = in_src->respawn_retry;
	in->respawn_threshold = in_src->respawn_threshold;
	in->respawn_timeout = in_src->respawn_timeout;
	in->respawn_max = in_src->respawn_max;
	in->respawn_multiplier = in_src->respawn_multiplier;
	in->respawn_on_failure = in_src->respawn_on_failure;
	in->reload_signal = in_src->reload_signal;
	in->term_timeout = in_src->term_timeout;
	if (!in->watchdog.self_managed) {
		// Note: in->watchdog.timeout is in a linked list; do not copy
		in->watchdog.mode = in_src->watchdog.mode;
		in->watchdog.freq = in_src->watchdog.freq;
	}
	in->name = in_src->name;
	in->nice = in_src->nice;
	in->valid = in_src->valid;
	in->trace = in_src->trace;
	in->node.avl.key = in_src->node.avl.key;
	in->syslog_facility = in_src->syslog_facility;
	in->require_jail = in_src->require_jail;
	in->no_new_privs = in_src->no_new_privs;
	in->immediately = in_src->immediately;
	in->uid = in_src->uid;
	in->pw_gid = in_src->pw_gid;
	in->gr_gid = in_src->gr_gid;

	in->has_jail = in_src->has_jail;
	in->jail.flags = in_src->jail.flags;
	in->jail.stop_timeout = in_src->jail.stop_timeout;
	in->jail.create_timeout = in_src->jail.create_timeout;
	in->jail.argc = in_src->jail.argc;
	in->vrf_ifindex = in_src->vrf_ifindex;

	instance_config_move_strdup(&in->pidfile, in_src->pidfile);
	instance_config_move_strdup(&in->seccomp, in_src->seccomp);
	instance_config_move_strdup(&in->seccomp_mode, in_src->seccomp_mode);
	instance_config_move_strdup(&in->seccomp_log, in_src->seccomp_log);
	instance_config_move_strdup(&in->capabilities, in_src->capabilities);
	instance_config_move_strdup(&in->vrf, in_src->vrf);
	instance_config_move_strdup(&in->bundle, in_src->bundle);
	instance_config_move_strdup(&in->extroot, in_src->extroot);
	instance_config_move_strdup(&in->overlaydir, in_src->overlaydir);
	instance_config_move_strdup(&in->tmpoverlaysize, in_src->tmpoverlaysize);
	instance_config_move_strdup(&in->user, in_src->user);
	instance_config_move_strdup(&in->group, in_src->group);
	instance_config_move_strdup(&in->workdir, in_src->workdir);
	instance_config_move_strdup(&in->jail.name, in_src->jail.name);
	instance_config_move_strdup(&in->jail.hostname, in_src->jail.hostname);
	instance_config_move_strdup(&in->jail.pidfile, in_src->jail.pidfile);
	instance_config_move_strdup(&in->jail.consolesocket, in_src->jail.consolesocket);
	instance_config_move_strdup(&in->jail.envfile, in_src->jail.envfile);
	instance_config_move_strdup(&in->jail.statedir, in_src->jail.statedir);
	instance_config_move_strdup(&in->jail.datadir, in_src->jail.datadir);
	instance_config_move_strdup(&in->jail.resources, in_src->jail.resources);
	instance_config_move_strdup(&in->jail.started_by, in_src->jail.started_by);

	free(in->config);
	in->config = in_src->config;
	in_src->config = NULL;
}

void
instance_update(struct service_instance *in, struct service_instance *in_new)
{
	bool changed = instance_config_changed(in, in_new);
	bool running = in->proc.pending;
	bool stopping = in->halt;

	if (in_new->stdio_fd[1] > -1)
		instance_stdio_set(in, in_new->stdio_fd);

	if (in_new->notify_fd > -1)
		instance_notify_set(in, &in_new->notify_fd);

	if (!running || stopping) {
		instance_config_move(in, in_new);
		instance_start(in);
	} else {
		if (changed)
			instance_restart(in, in_new->valid);
		else if (!blobmsg_list_equal(&in->data, &in_new->data)) {
			service_data_trigger(&in->data);
			service_data_trigger(&in_new->data);
		}
		instance_config_move(in, in_new);
		/* restart happens in the child callback handler */
	}
}

static void
instance_free_stdio_fds(struct service_instance *in)
{
	int i;

	for (i = 0; i < 3; i++) {
		if (in->stdio_fd[i] < 0)
			continue;

		close(in->stdio_fd[i]);
		in->stdio_fd[i] = -1;
	}
}

void
instance_stdio_set(struct service_instance *in, int *fds)
{
	int i;

	instance_free_stdio_fds(in);

	for (i = 0; i < 3; i++) {
		in->stdio_fd[i] = fds[i];
		fds[i] = -1;
	}
}

static void
instance_free_notify_fd(struct service_instance *in)
{
	if (in->notify_fd < 0)
		return;

	close(in->notify_fd);
	in->notify_fd = -1;
}

void
instance_notify_set(struct service_instance *in, int *fd)
{
	instance_free_notify_fd(in);

	in->notify_fd = *fd;
	*fd = -1;
}

bool
instance_respawn_cancel(struct service_instance *in)
{
	if (!in->respawn_next || in->halt)
		return false;

	uloop_timeout_cancel(&in->timeout);
	in->respawn_next = 0;

	return true;
}

void
instance_free(struct service_instance *in)
{
	service_data_trigger(&in->data);
	instance_free_stdio(in);
	instance_free_stdio_fds(in);
	instance_free_notify_fd(in);
	instance_jail_status_close(in);
	instance_free_pidfd(in);
	uloop_process_delete(&in->proc);
	uloop_timeout_cancel(&in->timeout);
	uloop_timeout_cancel(&in->watchdog.timeout);
	instance_cgroup_wait_stop(in);
	trigger_del(in);
	watch_del(in);
	if (in->has_cgroup)
		instance_remove_cgroup(in->srv->name, in->name);

	instance_config_cleanup(in);
	free(in->config);
	free(in->data_blob);
	free(in->user);
	free(in->group);
	free(in->workdir);
	free(in->extroot);
	free(in->overlaydir);
	free(in->tmpoverlaysize);
	free(in->bundle);
	free(in->jail.name);
	free(in->jail.hostname);
	free(in->jail.pidfile);
	free(in->jail.idmap_offset);
	free(in->jail.consolesocket);
	free(in->jail.envfile);
	free(in->jail.statedir);
	free(in->jail.datadir);
	free(in->jail.resources);
	free(in->jail.started_by);
	free(in->seccomp);
	free(in->seccomp_mode);
	free(in->seccomp_log);
	free(in->capabilities);
	free(in->vrf);
	free(in->pidfile);
	free(in);
}

void
instance_init(struct service_instance *in, struct service *s, struct blob_attr *config)
{
	config = blob_memdup(config);
	in->srv = s;
	in->name = blobmsg_name(config);
	in->config = config;
	in->timeout.cb = instance_timeout;
	in->jail_create_timer.cb = instance_jail_create_timeout;
	in->proc.cb = instance_exit;
	in->cgroup_events.fd = -1;
	in->cgroup_events.cb = instance_cgroup_events_cb;
	in->cgroup_timeout.cb = instance_cgroup_timeout_cb;
	in->term_timeout = 5;
	in->syslog_facility = LOG_DAEMON;
	in->exit_code = 0;
	in->require_jail = false;
	in->immediately = false;

	in->stdio_fd[0] = in->stdio_fd[1] = in->stdio_fd[2] = -1;
	in->notify_fd = -1;
	in->proc_pidfd = -1;
	in->jail_status.fd = -1;

	in->_stdout.fd.fd = -2;
	in->_stdout.stream.string_data = true;
	in->_stdout.stream.notify_read = instance_stdout;

	in->_stderr.fd.fd = -2;
	in->_stderr.stream.string_data = true;
	in->_stderr.stream.notify_read = instance_stderr;

	in->console.fd.fd = -2;
	in->console.stream.string_data = true;
	in->console.stream.notify_read = instance_console;

	in->console_client.fd.fd = -2;
	in->console_client.stream.string_data = true;
	in->console_client.stream.notify_read = instance_console_client;

	blobmsg_list_init(&in->netdev, struct instance_netdev, node, instance_netdev_cmp);
	blobmsg_list_init(&in->file, struct instance_file, node, instance_file_cmp);
	blobmsg_list_simple_init(&in->env);
	blobmsg_list_simple_init(&in->data);
	blobmsg_list_simple_init(&in->limits);
	blobmsg_list_simple_init(&in->errors);
	blobmsg_list_simple_init(&in->jail.mount);
	blobmsg_list_simple_init(&in->jail.setns);

	in->watchdog.timeout.cb = instance_watchdog;

	in->valid = instance_config_parse(in);
	service_data_trigger(&in->data);
}

void instance_dump(struct blob_buf *b, struct service_instance *in, int verbose)
{
	void *i;

	if (!in->valid)
		return;

	i = blobmsg_open_table(b, in->name);
	blobmsg_add_u8(b, "running", in->proc.pending);
	if (in->proc.pending)
		blobmsg_add_u32(b, "pid", in->proc.pid);
	if (in->incarnation)
		blobmsg_add_u64(b, "incarnation", in->incarnation);
	if (in->jail_reporting) {
		blobmsg_add_string(b, "jail_state", instance_jail_state_name(in));
		blobmsg_add_u64(b, "jail_state_since", in->jail_state_since);
		if (in->jail_create_expired)
			blobmsg_add_u8(b, "jail_create_expired", 1);
	}
	if (in->command)
		blobmsg_add_blob(b, in->command);
	if (in->workdir)
		blobmsg_add_string(b, "workdir", in->workdir);
	if (in->bundle)
		blobmsg_add_string(b, "bundle", in->bundle);
	blobmsg_add_u32(b, "term_timeout", in->term_timeout);
	if (!in->proc.pending)
		blobmsg_add_u32(b, "exit_code", in->exit_code);

	if (!avl_is_empty(&in->errors.avl)) {
		struct blobmsg_list_node *var;
		void *e = blobmsg_open_array(b, "errors");
		blobmsg_list_for_each(&in->errors, var)
			blobmsg_add_string(b, NULL, blobmsg_data(var->data));
		blobmsg_close_table(b, e);
	}

	if (!avl_is_empty(&in->env.avl)) {
		struct blobmsg_list_node *var;
		void *e = blobmsg_open_table(b, "env");
		blobmsg_list_for_each(&in->env, var)
			blobmsg_add_string(b, blobmsg_name(var->data), blobmsg_data(var->data));
		blobmsg_close_table(b, e);
	}

	if (!avl_is_empty(&in->data.avl)) {
		struct blobmsg_list_node *var;
		void *e = blobmsg_open_table(b, "data");
		blobmsg_list_for_each(&in->data, var)
			blobmsg_add_blob(b, var->data);
		blobmsg_close_table(b, e);
	}

	if (!avl_is_empty(&in->limits.avl)) {
		struct blobmsg_list_node *var;
		void *e = blobmsg_open_table(b, "limits");
		blobmsg_list_for_each(&in->limits, var)
			blobmsg_add_string(b, blobmsg_name(var->data), blobmsg_data(var->data));
		blobmsg_close_table(b, e);
	}

	if (!avl_is_empty(&in->netdev.avl)) {
		struct blobmsg_list_node *var;
		void *n = blobmsg_open_array(b, "netdev");

		blobmsg_list_for_each(&in->netdev, var)
			blobmsg_add_string(b, NULL, blobmsg_data(var->data));
		blobmsg_close_array(b, n);
	}

	if (in->reload_signal)
		blobmsg_add_u32(b, "reload_signal", in->reload_signal);

	if (in->respawn && in->respawn_on_failure) {
		void *r = blobmsg_open_table(b, "respawn_policy");
		blobmsg_add_u32(b, "min", in->respawn_timeout);
		blobmsg_add_u32(b, "max", in->respawn_max);
		blobmsg_add_u32(b, "multiplier", in->respawn_multiplier);
		blobmsg_add_u32(b, "max_retries", in->respawn_retry);
		blobmsg_add_u32(b, "reset_period", in->respawn_threshold);
		blobmsg_close_table(b, r);
	} else if (in->respawn) {
		void *r = blobmsg_open_table(b, "respawn");
		blobmsg_add_u32(b, "threshold", in->respawn_threshold);
		blobmsg_add_u32(b, "timeout", in->respawn_timeout);
		blobmsg_add_u32(b, "retry", in->respawn_retry);
		blobmsg_close_table(b, r);
	}

	if (in->respawn || in->respawn_count)
		blobmsg_add_u32(b, "respawn_count", in->respawn_count);

	if (in->respawn_next)
		blobmsg_add_u64(b, "next_restart", in->respawn_next);

	if (in->respawn_last)
		blobmsg_add_u64(b, "last_restarted", in->respawn_last);

	if (in->trace)
		blobmsg_add_u8(b, "trace", true);

	if (in->no_new_privs)
		blobmsg_add_u8(b, "no_new_privs", true);

	if (in->seccomp)
		blobmsg_add_string(b, "seccomp", in->seccomp);

	if (in->capabilities)
		blobmsg_add_string(b, "capabilities", in->capabilities);

	if (in->vrf)
		blobmsg_add_string(b, "vrf", in->vrf);

	if (in->pidfile)
		blobmsg_add_string(b, "pidfile", in->pidfile);

	if (in->user)
		blobmsg_add_string(b, "user", in->user);

	if (in->group)
		blobmsg_add_string(b, "group", in->group);

	if (in->has_jail) {
		void *r = blobmsg_open_table(b, "jail");
		if (in->jail.name)
			blobmsg_add_string(b, "name", in->jail.name);
		if (!in->bundle) {
			if (in->jail.hostname)
				blobmsg_add_string(b, "hostname", in->jail.hostname);

			blobmsg_add_u8(b, "procfs", in->jail.procfs);
			blobmsg_add_u8(b, "sysfs", in->jail.sysfs);
			blobmsg_add_u8(b, "ubus", in->jail.ubus);
			blobmsg_add_u8(b, "log", in->jail.log);
			blobmsg_add_u8(b, "ronly", in->jail.ronly);
			blobmsg_add_u8(b, "netns", in->jail.netns);
			blobmsg_add_u8(b, "userns", in->jail.userns);
			blobmsg_add_u8(b, "cgroupsns", in->jail.cgroupsns);
		} else {
			if (in->jail.pidfile)
				blobmsg_add_string(b, "pidfile", in->jail.pidfile);

			if (in->jail.stop_timeout)
				blobmsg_add_u32(b, "stop_timeout", in->jail.stop_timeout);

			if (in->jail.create_timeout)
				blobmsg_add_u32(b, "create_timeout", in->jail.create_timeout);

			if (in->jail.statedir)
				blobmsg_add_string(b, "statedir", in->jail.statedir);

			if (in->jail.datadir)
				blobmsg_add_string(b, "datadir", in->jail.datadir);

			if (in->jail.resources)
				blobmsg_add_string(b, "resources", in->jail.resources);

			if (in->jail.started_by)
				blobmsg_add_string(b, "started_by", in->jail.started_by);

			blobmsg_add_u8(b, "immediately", in->immediately);
		}
		blobmsg_add_u8(b, "console", (in->console.fd.fd > -1));
		if (!avl_is_empty(&in->jail.mount.avl)) {
			struct blobmsg_list_node *var;
			void *e = blobmsg_open_table(b, "mount");
			blobmsg_list_for_each(&in->jail.mount, var)
				blobmsg_add_string(b, blobmsg_name(var->data), blobmsg_data(var->data));
			blobmsg_close_table(b, e);
		}

		if (!avl_is_empty(&in->jail.setns.avl)) {
			struct blobmsg_list_node *var;
			void *s = blobmsg_open_array(b, "setns");
			blobmsg_list_for_each(&in->jail.setns, var)
				blobmsg_add_blob(b, var->data);
			blobmsg_close_array(b, s);
		}
		blobmsg_close_table(b, r);
	}

	if (in->extroot)
		blobmsg_add_string(b, "extroot", in->extroot);
	if (in->overlaydir)
		blobmsg_add_string(b, "overlaydir", in->overlaydir);
	if (in->tmpoverlaysize)
		blobmsg_add_string(b, "tmpoverlaysize", in->tmpoverlaysize);

	if (verbose && in->trigger)
		blobmsg_add_blob(b, in->trigger);

	if (in->watchdog.mode != INSTANCE_WATCHDOG_MODE_DISABLED) {
		void *r = blobmsg_open_table(b, "watchdog");
		blobmsg_add_u32(b, "mode", in->watchdog.mode);
		blobmsg_add_u32(b, "timeout", in->watchdog.freq);
		blobmsg_close_table(b, r);
	}

	blobmsg_close_table(b, i);
}
