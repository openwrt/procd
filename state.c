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

#include <errno.h>
#include <fcntl.h>
#include <mntent.h>
#include <poll.h>
#include <pwd.h>
#include <stdbool.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <signal.h>

#include "container.h"
#include "procd.h"
#include "syslog.h"
#include "plug/hotplug.h"
#include "watchdog.h"
#include "service/service.h"
#include "utils/utils.h"

enum {
	STATE_NONE = 0,
	STATE_EARLY,
	STATE_UBUS,
	STATE_INIT,
	STATE_RUNNING,
	STATE_SHUTDOWN,
	STATE_HALT,
	__STATE_MAX,
};

static int state = STATE_NONE;
static int reboot_event;

static void set_stdio(const char* tty)
{
	if (patch_stdio(tty))
		ERROR("failed to set stdio\n");
	else
		fcntl(STDERR_FILENO, F_SETFL, fcntl(STDERR_FILENO, F_GETFL) | O_NONBLOCK);
}

static void set_console(void)
{
	const char* tty;
	char* split;
	char line[ 20 ];
	const char* try[] = { "tty0", "console", NULL }; /* Try the most common outputs */
	int f, i = 0;

	tty = get_cmdline_val("console",line,sizeof(line));
	if (tty != NULL) {
		split = strchr(tty, ',');
		if ( split != NULL )
			*split = '\0';
	} else {
		// Try a default
		tty=try[i];
		i++;
	}

	if (chdir("/dev")) {
		ERROR("failed to change dir to /dev: %m\n");
		return;
	}
	while (tty!=NULL) {
		f = open(tty, O_RDONLY|O_NOCTTY);
		if (f >= 0) {
			close(f);
			break;
		}

		tty=try[i];
		i++;
	}
	if (chdir("/"))
		ERROR("failed to change dir to /: %m\n");

	if (tty != NULL)
		set_stdio(tty);
}

#ifndef DISABLE_INIT
/* Fixed nsfs inode of init_pid_ns since Linux 3.8 (PID_NS_INIT_INO in 6.17+). */
#define PROC_PID_INIT_INO 0xEFFFFFFCU

#define EMERGENCY_REMOUNT_TIMEOUT_MS 10000
#define EMERGENCY_REMOUNT_POLL_MS 1000

static bool in_init_pid_ns(void)
{
	struct stat st;

	if (stat("/proc/self/ns/pid", &st) == 0)
		return st.st_ino == PROC_PID_INIT_INO;

	/* No CONFIG_PID_NS means non-init PID namespaces cannot exist. */
	if (errno == ENOENT)
		return true;

	ERROR("- failed to stat /proc/self/ns/pid: %m -\n");
	return false;
}

static void wait_emergency_remount(int kmsg_fd)
{
	struct timespec now, end;
	char buf[8192 + 1];
	time_t last_ping;

	watchdog_ping();

	if (kmsg_fd < 0 || clock_gettime(CLOCK_MONOTONIC, &end) < 0) {
		sleep(1);
		return;
	}

	last_ping = end.tv_sec;
	end.tv_sec += EMERGENCY_REMOUNT_TIMEOUT_MS / 1000;
	end.tv_nsec += (EMERGENCY_REMOUNT_TIMEOUT_MS % 1000) * 1000000L;
	if (end.tv_nsec >= 1000000000L) {
		end.tv_sec++;
		end.tv_nsec -= 1000000000L;
	}

	for (;;) {
		struct pollfd pfd = { .fd = kmsg_fd, .events = POLLIN };
		long long rem_ms;
		ssize_t n;
		int err = 0;
		int timeout_ms;
		int ret;

		n = read(kmsg_fd, buf, sizeof(buf) - 1);
		if (n > 0) {
			buf[n] = '\0';
			if (strstr(buf, "Emergency Remount complete"))
				return;
		} else if (n == 0) {
			ERROR("- unexpected EOF reading /dev/kmsg -\n");
			goto fallback;
		} else {
			err = errno;
			if (err != EINTR && err != EPIPE &&
			    err != EAGAIN && err != EWOULDBLOCK) {
				ERROR("- failed reading /dev/kmsg: %m -\n");
				goto fallback;
			}
		}

		if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
			goto fallback;

		if (now.tv_sec != last_ping) {
			watchdog_ping();
			last_ping = now.tv_sec;
		}

		rem_ms = (long long)(end.tv_sec - now.tv_sec) * 1000 +
			 (end.tv_nsec - now.tv_nsec) / 1000000;
		if (rem_ms <= 0)
			break;

		if (n > 0 || err == EINTR || err == EPIPE)
			continue;

		timeout_ms = rem_ms > EMERGENCY_REMOUNT_POLL_MS ?
			     EMERGENCY_REMOUNT_POLL_MS : (int)rem_ms;
		ret = poll(&pfd, 1, timeout_ms);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			ERROR("- poll(/dev/kmsg) failed: %m -\n");
			goto fallback;
		}
	}

	ERROR("- timed out waiting for emergency remount -\n");
	return;

fallback:
	watchdog_ping();
	sleep(1);
}

/*
 * Remount every block device filesystem but / read-only, without forcing it.
 * One that is still busy stays read-write.
 */
static void remount_block_ro(void)
{
	struct mntent *m;
	struct stat st;
	FILE *f;

	f = setmntent("/proc/self/mounts", "re");
	if (!f) {
		ERROR("- failed to open /proc/self/mounts: %m -\n");
		return;
	}

	while ((m = getmntent(f))) {
		if (!strcmp(m->mnt_dir, "/") ||
		    stat(m->mnt_fsname, &st) || !S_ISBLK(st.st_mode))
			continue;

		watchdog_ping();
		if (mount(NULL, m->mnt_dir, NULL, MS_REMOUNT | MS_RDONLY, NULL))
			ERROR("- remount %s read-only failed: %m -\n", m->mnt_dir);
	}
	endmntent(f);

	/* A loop mount may have written to its image on a read-write fs. */
	sync();
}

/*
 * sync() writes the data back but leaves ext4 needing journal recovery
 * and vfat marked dirty; only a remount read-only or an unmount cleans
 * them. The umount init script runs while services are still up, so
 * anything busy is left read-write, / included. Now only procd is left,
 * so finish the job.
 */
static void halt_filesystems(void)
{
	unsigned long proc_flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
	int fd, kmsg_fd;

	if (getpid() != 1)
		return;

	/* umount -a -r may have taken /proc down; mount it before checking
	 * the PID namespace so an undetected container cannot touch the host */
	if (access("/proc/self", F_OK) &&
	    mount("proc", "/proc", "proc", proc_flags, NULL)) {
		ERROR("- failed to mount /proc: %m -\n");
		return;
	}

	if (!in_init_pid_ns())
		return;

	LOG("- remount filesystems read-only -\n");
	watchdog_ping();

	/* umount -a -r may have left /proc read-only */
	if (access("/proc/sysrq-trigger", W_OK) && errno != ENOENT &&
	    mount(NULL, "/proc", NULL, MS_REMOUNT | proc_flags, NULL))
		ERROR("- failed to remount /proc read-write: %m -\n");

	sync();

	/*
	 * Fails with EBUSY if PID 1 still uses deleted files, e.g. after a
	 * procd or libc upgrade, or if the kernel holds a file open for writing,
	 * e.g. a loop image or swapfile. Do not force it: ext4 with orphan_file
	 * would be flagged as corrupted and may fail to mount on the next boot.
	 * Left read-write, it only needs a journal replay. sysrq u would force
	 * / too, so remount the other filesystems one by one instead.
	 */
	if (mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY, NULL)) {
		ERROR("- remount / read-only failed: %m -\n");
		remount_block_ro();
		return;
	}

	/* Force whatever else is still read-write on a block device. */
	fd = open("/proc/sysrq-trigger", O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		if (errno != ENOENT)
			ERROR("- failed to open /proc/sysrq-trigger: %m -\n");
		return;
	}

	kmsg_fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (kmsg_fd >= 0 && lseek(kmsg_fd, 0, SEEK_END) < 0) {
		close(kmsg_fd);
		kmsg_fd = -1;
	}

	if (write(fd, "u", 1) != 1) {
		ERROR("- emergency remount failed: %m -\n");
		close(fd);
		if (kmsg_fd >= 0)
			close(kmsg_fd);
		return;
	}
	close(fd);

	wait_emergency_remount(kmsg_fd);
	if (kmsg_fd >= 0)
		close(kmsg_fd);
}

static void perform_halt()
{
	if (!is_container())
		halt_filesystems();

	if (reboot_event == RB_POWER_OFF)
		LOG("- power down -\n");
	else
		LOG("- reboot -\n");

	/* Allow time for last message to reach serial console, etc */
	sleep(1);

	if (is_container()) {
		reboot(reboot_event);
		exit(EXIT_SUCCESS);
		return;
	}

	/* We have to fork here, since the kernel calls do_exit(EXIT_SUCCESS)
	 * in linux/kernel/sys.c, which can cause the machine to panic when
	 * the init process exits... */
	if (!vfork()) { /* child */
		reboot(reboot_event);
		_exit(EXIT_SUCCESS);
	}

	while (1)
		sleep(1);
}
#endif

static void state_shutdown_run(void)
{
	procd_inittab_run("shutdown");
	sync();
}

static void state_enter(void)
{
	char ubus_cmd[] = "/sbin/ubusd";
	struct passwd *p;

	switch (state) {
	case STATE_EARLY:
		LOG("- early -\n");
		watchdog_init(0);
		hotplug("/etc/hotplug.json");
		procd_coldplug();
		break;

	case STATE_UBUS:
		// try to reopen incase the wdt was not available before coldplug
		watchdog_init(0);
		set_stdio("console");
		p = getpwnam("ubus");
		if (p) {
			int ret;
			LOG("- ubus -\n");
			mkdir(p->pw_dir, 0755);
			ret = chown(p->pw_dir, p->pw_uid, p->pw_gid);
			if (ret)
				LOG("- ubus - failed to chown(%s)\n", p->pw_dir);
		} else {
			LOG("- ubus (running as root!) -\n");
		}

		procd_connect_ubus();
		service_start_early("ubus", ubus_cmd, p?"ubus":NULL, p?"ubus":NULL);
		break;

	case STATE_INIT:
		LOG("- init -\n");
		procd_inittab();
		procd_inittab_run("respawn");
		procd_inittab_run("askconsole");
		procd_inittab_run("askfirst");
		procd_inittab_run("sysinit");

		// switch to syslog log channel
		ulog_open(ULOG_SYSLOG, LOG_DAEMON, "procd");
		break;

	case STATE_RUNNING:
		LOG("- init complete -\n");
		procd_inittab_run("respawnlate");
		procd_inittab_run("askconsolelate");
		break;

	case STATE_SHUTDOWN:
		ulog_open(ULOG_KMSG, LOG_DAEMON, "procd");
		/* Redirect output to the console for the users' benefit */
		set_console();
		LOG("- shutdown -\n");
		procd_inittab_stop(state_shutdown_run);
		break;

	case STATE_HALT:
		// To prevent killed processes from interrupting the sleep
		signal(SIGCHLD, SIG_IGN);
		LOG("- SIGTERM processes -\n");
		kill(-1, SIGTERM);
		sync();
		sleep(1);
		LOG("- SIGKILL processes -\n");
		kill(-1, SIGKILL);
		sync();
		sleep(1);
#ifndef DISABLE_INIT
		perform_halt();
#else
		exit(EXIT_SUCCESS);
#endif
		break;

	default:
		ERROR("Unhandled state %d\n", state);
		return;
	};
}

void procd_state_next(void)
{
	DEBUG(4, "Change state %d -> %d\n", state, state + 1);
	state++;
	state_enter();
}

void procd_state_ubus_connect(void)
{
	if (state == STATE_UBUS)
		procd_state_next();
}

void procd_shutdown(int event)
{
	if (state >= STATE_SHUTDOWN)
		return;
	DEBUG(2, "Shutting down system with event %x\n", event);
	reboot_event = event;
	state = STATE_SHUTDOWN;
	state_enter();
}
