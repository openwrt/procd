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

#include <sys/utsname.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>

#include <json-c/json_tokener.h>
#include <libubox/blobmsg_json.h>
#include <libubox/uloop.h>

#include "procd.h"
#include "sysupgrade.h"
#include "watchdog.h"
#include "service/service.h"

#define POWER_STATE_PATH	"/sys/power/state"
#define POWER_MEM_SLEEP_PATH	"/sys/power/mem_sleep"
#define POWER_WAKEUP_IRQ_PATH	"/sys/power/pm_wakeup_irq"

enum suspend_phase {
	SUSPEND_IDLE,
	SUSPEND_PREPARE,
	SUSPEND_ENTER,
};

static struct blob_buf b;
static int notify;
static struct ubus_context *_ctx;
static struct ubus_notify_request suspend_nreq;
static struct uloop_process suspend_writer;
static enum suspend_phase suspend_phase;
static int64_t suspend_asleep_ns;
static struct ubus_object *suspend_obj;
static char *suspend_mem_sleep_prev;
static char *suspend_state;
static uint32_t suspend_id;
static int initramfs;

enum vjson_state {
	VJSON_ERROR,
	VJSON_CONTINUE,
	VJSON_SUCCESS,
};

static const char *system_rootfs_type(void) {
	const char proc_mounts[] = "/proc/self/mounts";
	static char fstype[16] = { 0 };
	char *mountstr = NULL, *mp = "/", *pos, *tmp;
	FILE *mounts;
	size_t len = 0;
	bool found = false;

	if (initramfs)
		return "initramfs";

	if (fstype[0])
		return fstype;

	mounts = fopen(proc_mounts, "r");
	if (!mounts)
		return NULL;

	while (getline(&mountstr, &len, mounts) != -1) {
		pos = strchr(mountstr, ' ');
		if (!pos)
			continue;

		tmp = pos + 1;
		pos = strchr(tmp, ' ');
		if (!pos)
			continue;

		*pos = '\0';
		if (strcmp(tmp, mp))
			continue;

		tmp = pos + 1;
		pos = strchr(tmp, ' ');
		if (!pos)
			continue;

		*pos = '\0';

		if (!strcmp(tmp, "overlay")) {
			/*
			 * there is no point in parsing overlay option string for
			 * lowerdir, as that can point to "/" being a previous
			 * overlay mount (after firstboot or sysuprade config
			 * restore). Hence just assume the lowerdir is "/rom" and
			 * restart searching for that instead if that's not
			 * already the case.
			 */
			if (!strcmp(mp, "/rom"))
				break;

			mp = "/rom";
			fseek(mounts, 0, SEEK_SET);
			continue;
		}

		found = true;
		break;
	}

	if (found)
		strncpy(fstype, tmp, sizeof(fstype) - 1);

	fstype[sizeof(fstype) - 1]= '\0';
	free(mountstr);
	fclose(mounts);

	if (found)
		return fstype;
	else
		return NULL;
}

#ifdef __riscv
static void system_board_riscv(char *isa)
{
	char buf[512];
	char *p;

	for (p = isa; *p; p++)
		if (*p == '_')
			*p = ' ';

	snprintf(buf, sizeof(buf), "RISC-V (%s)", isa);
	blobmsg_add_string(&b, "system", buf);
}
#endif

static bool power_line_read(const char *path, char *line, size_t len)
{
	bool ret;
	FILE *f;

	f = fopen(path, "r");
	if (!f)
		return false;

	ret = fgets(line, len, f) != NULL;
	fclose(f);

	return ret;
}

static char *power_word_next(char *line, char **save, bool *selected)
{
	char *word;
	size_t len;

	word = strtok_r(line, " \n", save);
	if (!word)
		return NULL;

	len = strlen(word);
	*selected = len > 2 && word[0] == '[' && word[len - 1] == ']';
	if (*selected) {
		word[len - 1] = '\0';
		word++;
	}

	return word;
}

static bool power_mem_supported(void)
{
	char line[256];
	bool selected;
	char *save;
	char *word;

	if (!power_line_read(POWER_STATE_PATH, line, sizeof(line)))
		return false;

	for (word = power_word_next(line, &save, &selected); word;
	     word = power_word_next(NULL, &save, &selected))
		if (!strcmp(word, "mem"))
			return true;

	return false;
}

static bool power_mem_sleep_read(char *line, size_t len)
{
	return power_mem_supported() &&
	       power_line_read(POWER_MEM_SLEEP_PATH, line, len);
}

static void system_board_suspend(void)
{
	char line[256];
	bool selected;
	char *save;
	char *word;
	void *c;

	c = blobmsg_open_array(&b, "suspend");

	if (power_mem_sleep_read(line, sizeof(line)))
		for (word = power_word_next(line, &save, &selected); word;
		     word = power_word_next(NULL, &save, &selected))
			blobmsg_add_string(&b, NULL, word);

	blobmsg_close_array(&b, c);
}

static int system_board(struct ubus_context *ctx, struct ubus_object *obj,
                 struct ubus_request_data *req, const char *method,
                 struct blob_attr *msg)
{
	void *c;
	char line[512];
	char *key, *val, *next;
	const char *rootfs_type = system_rootfs_type();
	struct utsname utsname;
	FILE *f;

	blob_buf_init(&b, 0);

	if (uname(&utsname) >= 0)
	{
		blobmsg_add_string(&b, "kernel", utsname.release);
		blobmsg_add_string(&b, "hostname", utsname.nodename);
	}

	if ((f = fopen("/proc/cpuinfo", "r")) != NULL)
	{
		while(fgets(line, sizeof(line), f))
		{
			key = strtok(line, "\t:");
			val = strtok(NULL, "\t\n");

			if (!key || !val || strlen(val) < 3)
				continue;

			val += 2;

#ifdef __aarch64__
			if (!strcasecmp(key, "CPU revision")) {
				snprintf(line, sizeof(line), "ARMv8 Processor rev %lu", strtoul(val, NULL, 16));
				blobmsg_add_string(&b, "system", line);
				break;
			}
#elif __riscv
			if (!strcasecmp(key, "isa")) {
				system_board_riscv(val);
				break;
			}
#else
			if (!strcasecmp(key, "system type") ||
			    !strcasecmp(key, "processor") ||
			    !strcasecmp(key, "cpu") ||
			    !strcasecmp(key, "model name"))
			{
				strtoul(val, &key, 0);

				if (key == (val) || *key != 0)
				{
					blobmsg_add_string(&b, "system", val);
					break;
				}
			}
#endif
		}

		fclose(f);
	}

	if ((f = fopen("/tmp/sysinfo/model", "r")) != NULL ||
	    (f = fopen("/proc/device-tree/model", "r")) != NULL)
	{
		if (fgets(line, sizeof(line), f))
		{
			val = strtok(line, "\t\n");

			if (val)
				blobmsg_add_string(&b, "model", val);
		}

		fclose(f);
	}
	else if ((f = fopen("/proc/cpuinfo", "r")) != NULL)
	{
		while(fgets(line, sizeof(line), f))
		{
			key = strtok(line, "\t:");
			val = strtok(NULL, "\t\n");

			if (!key || !val || strlen(val) < 3)
				continue;

			val += 2;

			if (!strcasecmp(key, "machine") ||
			    !strcasecmp(key, "hardware"))
			{
				blobmsg_add_string(&b, "model", val);
				break;
			}
		}

		fclose(f);
	}

	if ((f = fopen("/tmp/sysinfo/board_name", "r")) != NULL)
	{
		if (fgets(line, sizeof(line), f))
		{
			val = strtok(line, "\t\n");

			if (val)
				blobmsg_add_string(&b, "board_name", val);
		}

		fclose(f);
	}
	else if ((f = fopen("/proc/device-tree/compatible", "r")) != NULL)
	{
		if (fgets(line, sizeof(line), f))
		{
			val = strtok(line, "\t\n");

			if (val)
			{
				next = val;
				while ((next = strchr(next, ',')) != NULL)
				{
					*next = '-';
					next++;
				}

				blobmsg_add_string(&b, "board_name", val);
			}
		}

		fclose(f);
	}

	if (rootfs_type)
		blobmsg_add_string(&b, "rootfs_type", rootfs_type);

	if ((f = fopen("/tmp/sysinfo/image_type", "r")) != NULL)
	{
		/* Strictly optional, don't try to guess if it is
		 * not explicit.
		 */
		if (fgets(line, sizeof(line), f))
		{
			val = strtok(line, "\t\n");

			if (val)
				blobmsg_add_string(&b, "image_type", val);
		}

		fclose(f);
	}

	system_board_suspend();

	if ((f = fopen("/usr/lib/os-release", "r")) != NULL)
	{
		c = blobmsg_open_table(&b, "release");

		while (fgets(line, sizeof(line), f))
		{
			char *dest;
			char ch;

			key = line;
			val = strchr(line, '=');
			if (!val)
				continue;

			*(val++) = 0;

			if (!strcasecmp(key, "NAME"))
				key = "distribution";
			else if (!strcasecmp(key, "VERSION"))
				key = "version";
			else if (!strcasecmp(key, "BUILD_ID"))
				key = "revision";
			else if (!strcasecmp(key, "VERSION_CODENAME"))
				key = "codename";
			else if (!strcasecmp(key, "OPENWRT_BOARD"))
				key = "target";
			else if (!strcasecmp(key, "OPENWRT_RELEASE"))
				key = "description";
			else if (!strcasecmp(key, "OPENWRT_BUILD_DATE"))
				key = "builddate";
			else if (!strcasecmp(key, "FIRMWARE_URL"))
				key = "firmware_url";
			else if (!strcasecmp(key, "OPENWRT_DEVICE_MANUFACTURER"))
				key = "manufacturer";
			else
				continue;

			dest = blobmsg_alloc_string_buffer(&b, key, strlen(val));
			if (!dest) {
				ERROR("Failed to allocate blob.\n");
				continue;
			}

			while (val && (ch = *(val++)) != 0) {
				switch (ch) {
				case '\'':
				case '"':
					next = strchr(val, ch);
					if (next)
						*next = 0;

					strcpy(dest, val);

					if (next)
						val = next + 1;

					dest += strlen(dest);
					break;
				case '\\':
					*(dest++) = *(val++);
					break;
				}
			}
			blobmsg_add_string_buffer(&b);
		}

		blobmsg_close_array(&b, c);

		fclose(f);
	}

	ubus_send_reply(ctx, req, b.head);

	return UBUS_STATUS_OK;
}

static unsigned long
kscale(unsigned long b, unsigned long bs)
{
	return (b * (unsigned long long) bs + 1024/2) / 1024;
}

static int system_info(struct ubus_context *ctx, struct ubus_object *obj,
                struct ubus_request_data *req, const char *method,
                struct blob_attr *msg)
{
	time_t now;
	struct tm *tm;
#ifdef linux
	void *c;
	char line[256];
	char *key, *val;
	uint64_t uptime = 0, total = 0, free = 0, shared = 0;
	uint64_t buffered = 0, swap_total = 0, swap_free = 0;
	/* if linux < 3.14 MemAvailable is not in meminfo */
	unsigned long long available = 0, cached = 0;
	uint32_t loads[3] = { 0 };
	double up, load[3];
	FILE *f;
	int i;
	struct statvfs s;
	const char *fslist[] = {
		"/",    "root",
		"/tmp", "tmp",
	};

	if ((f = fopen("/proc/meminfo", "r"))) {
		while (fgets(line, sizeof(line), f)) {
			key = strtok(line, " :");
			val = strtok(NULL, " ");

			if (!key || !val)
				continue;

			if (!strcasecmp(key, "MemTotal"))
				total = 1024 * atoll(val);
			else if (!strcasecmp(key, "MemFree"))
				free = 1024 * atoll(val);
			else if (!strcasecmp(key, "Shmem"))
				shared = 1024 * atoll(val);
			else if (!strcasecmp(key, "Buffers"))
				buffered = 1024 * atoll(val);
			else if (!strcasecmp(key, "MemAvailable"))
				available = 1024 * atoll(val);
			else if (!strcasecmp(key, "Cached"))
				cached = 1024 * atoll(val);
			else if (!strcasecmp(key, "SwapTotal"))
				swap_total = 1024 * atoll(val);
			else if (!strcasecmp(key, "SwapFree"))
				swap_free = 1024 * atoll(val);
		}

		fclose(f);
	}

	if ((f = fopen("/proc/uptime", "r"))) {
		if (fscanf(f, "%lf", &up) == 1 && up > 0)
			uptime = (uint64_t)up;
		fclose(f);
	}

	if ((f = fopen("/proc/loadavg", "r"))) {
		if (fscanf(f, "%lf %lf %lf", &load[0], &load[1], &load[2]) == 3)
			for (i = 0; i < 3; i++)
				loads[i] = load[i] > 0 ?
					(uint32_t)(load[i] * 65536 + 0.5) : 0;
		fclose(f);
	}
#endif

	now = time(NULL);

	if (!(tm = localtime(&now)))
		return UBUS_STATUS_UNKNOWN_ERROR;

	blob_buf_init(&b, 0);

	blobmsg_add_u64(&b, "localtime", now + tm->tm_gmtoff);
	blobmsg_add_u64(&b, "unixtime", now);

#ifdef linux
	blobmsg_add_u32(&b, "uptime", (uint32_t)uptime);

	c = blobmsg_open_array(&b, "load");
	blobmsg_add_u32(&b, NULL, loads[0]);
	blobmsg_add_u32(&b, NULL, loads[1]);
	blobmsg_add_u32(&b, NULL, loads[2]);
	blobmsg_close_array(&b, c);

	c = blobmsg_open_table(&b, "memory");
	blobmsg_add_u64(&b, "total", total);
	blobmsg_add_u64(&b, "free", free);
	blobmsg_add_u64(&b, "shared", shared);
	blobmsg_add_u64(&b, "buffered", buffered);
	blobmsg_add_u64(&b, "available", available);
	blobmsg_add_u64(&b, "cached", cached);
	blobmsg_close_table(&b, c);

	for (i = 0; i < sizeof(fslist) / sizeof(fslist[0]); i += 2) {
		if (statvfs(fslist[i], &s))
			continue;

		c = blobmsg_open_table(&b, fslist[i+1]);

		if (!s.f_frsize)
			s.f_frsize = s.f_bsize;

		blobmsg_add_u64(&b, "total", kscale(s.f_blocks, s.f_frsize));
		blobmsg_add_u64(&b, "free",  kscale(s.f_bfree, s.f_frsize));
		blobmsg_add_u64(&b, "used", kscale(s.f_blocks - s.f_bfree, s.f_frsize));
		blobmsg_add_u64(&b, "avail", kscale(s.f_bavail, s.f_frsize));

		blobmsg_close_table(&b, c);
	}

	c = blobmsg_open_table(&b, "swap");
	blobmsg_add_u64(&b, "total", swap_total);
	blobmsg_add_u64(&b, "free", swap_free);
	blobmsg_close_table(&b, c);
#endif

	ubus_send_reply(ctx, req, b.head);

	return UBUS_STATUS_OK;
}

static int power_write(const char *path, const char *val)
{
	int ret = 0;
	int fd;

	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return errno;

	if (write(fd, val, strlen(val)) < 0)
		ret = errno;

	close(fd);

	return ret;
}

static int64_t timespec_to_ns(const struct timespec *ts)
{
	return ts->tv_sec * 1000000000LL + ts->tv_nsec;
}

static int64_t clock_asleep_ns(void)
{
	struct timespec monotonic;
	struct timespec boottime;

	clock_gettime(CLOCK_MONOTONIC, &monotonic);
	clock_gettime(CLOCK_BOOTTIME, &boottime);

	return timespec_to_ns(&boottime) - timespec_to_ns(&monotonic);
}

static uint64_t suspend_asleep_ms(void)
{
	int64_t ns = clock_asleep_ns() - suspend_asleep_ns;

	return ns > 0 ? ns / 1000000 : 0;
}

static void suspend_end(void)
{
	free(suspend_mem_sleep_prev);
	suspend_mem_sleep_prev = NULL;
	free(suspend_state);
	suspend_state = NULL;
	suspend_phase = SUSPEND_IDLE;
}

static void suspend_wakeup_irq_add(void)
{
	unsigned long irq;
	char line[256];
	char *end;

	if (!power_line_read(POWER_WAKEUP_IRQ_PATH, line, sizeof(line)))
		return;

	irq = strtoul(line, &end, 10);
	if (end == line)
		return;

	blobmsg_add_u32(&b, "wakeup_irq", irq);
}

static void suspend_resume_send(int result, uint64_t asleep_ms)
{
	int ret;

	blob_buf_init(&b, 0);
	blobmsg_add_u32(&b, "id", suspend_id);
	blobmsg_add_u32(&b, "result", result);
	blobmsg_add_string(&b, "state", suspend_state);
	blobmsg_add_u64(&b, "asleep_ms", asleep_ms);
	if (!result)
		suspend_wakeup_irq_add();

	ret = ubus_notify(_ctx, suspend_obj, "resume", b.head, -1);
	if (ret)
		ERROR("Failed to notify resume: %s\n", ubus_strerror(ret));

	suspend_end();
}

static void suspend_writer_run(void)
{
	int ret;

	if (suspend_mem_sleep_prev) {
		ret = power_write(POWER_MEM_SLEEP_PATH, suspend_state);
		if (ret)
			_exit(ret);
	}

	ret = power_write(POWER_STATE_PATH, "mem");

	if (suspend_mem_sleep_prev)
		power_write(POWER_MEM_SLEEP_PATH, suspend_mem_sleep_prev);

	_exit(ret);
}

static void suspend_writer_exit(struct uloop_process *p, int ret)
{
	int result = -EINTR;

	if (WIFEXITED(ret))
		result = -WEXITSTATUS(ret);

	suspend_resume_send(result, suspend_asleep_ms());
}

static void suspend_writer_start(void)
{
	sigset_t oldset;
	pid_t pid;
	int err;

	suspend_asleep_ns = clock_asleep_ns();

	procd_signal_block(&oldset);

	pid = fork();
	if (pid < 0) {
		err = errno;
		procd_signal_restore(&oldset);
		suspend_resume_send(-err, 0);
		return;
	}

	if (!pid) {
		procd_signal_reset();
		procd_signal_restore(&oldset);
		suspend_writer_run();
	}

	procd_signal_restore(&oldset);

	suspend_phase = SUSPEND_ENTER;
	suspend_writer.pid = pid;
	suspend_writer.cb = suspend_writer_exit;
	uloop_process_add(&suspend_writer);
}

static void suspend_status_cb(struct ubus_notify_request *nreq, int idx,
			      int ret)
{
	if (ret)
		LOG("Suspend %u: subscriber %08x replied: %s\n", suspend_id,
		    nreq->id[idx], ubus_strerror(ret));
}

static void suspend_complete_cb(struct ubus_notify_request *nreq, int idx,
				int ret)
{
	if (nreq->req.status_code) {
		suspend_end();
		return;
	}

	if (!procd_state_running()) {
		suspend_resume_send(-ECANCELED, 0);
		return;
	}

	suspend_writer_start();
}

static void suspend_notify(void)
{
	int ret;

	blob_buf_init(&b, 0);
	blobmsg_add_u32(&b, "id", suspend_id);
	blobmsg_add_string(&b, "state", suspend_state);

	ret = ubus_notify_async(_ctx, suspend_obj, "suspend", b.head,
				&suspend_nreq);
	if (ret) {
		ERROR("Failed to notify suspend: %s\n", ubus_strerror(ret));
		suspend_end();
		return;
	}

	suspend_nreq.status_cb = suspend_status_cb;
	suspend_nreq.complete_cb = suspend_complete_cb;
	ubus_complete_request_async(_ctx, &suspend_nreq.req);
}

static void suspend_cancel(void)
{
	if (suspend_phase != SUSPEND_PREPARE)
		return;

	ubus_abort_request(_ctx, &suspend_nreq.req);
	suspend_resume_send(-ECANCELED, 0);
}

static int suspend_prepare(struct ubus_object *obj, const char *want,
			   const char *current)
{
	suspend_state = strdup(want ? want : current);
	if (!suspend_state)
		return UBUS_STATUS_UNKNOWN_ERROR;

	if (want && strcmp(want, current)) {
		suspend_mem_sleep_prev = strdup(current);
		if (!suspend_mem_sleep_prev) {
			suspend_end();
			return UBUS_STATUS_UNKNOWN_ERROR;
		}
	}

	suspend_obj = obj;
	suspend_id++;
	suspend_phase = SUSPEND_PREPARE;

	return 0;
}

static int suspend_state_check(char *line, size_t len, const char *want,
			       char **current)
{
	bool offered = !want;
	bool selected;
	char *save;
	char *word;

	*current = NULL;

	if (!power_mem_sleep_read(line, len))
		return UBUS_STATUS_NOT_SUPPORTED;

	for (word = power_word_next(line, &save, &selected); word;
	     word = power_word_next(NULL, &save, &selected)) {
		if (selected)
			*current = word;
		if (want && !strcmp(word, want))
			offered = true;
	}

	if (!*current || !offered)
		return UBUS_STATUS_NOT_SUPPORTED;

	return 0;
}

static int system_reboot(struct ubus_context *ctx, struct ubus_object *obj,
			 struct ubus_request_data *req, const char *method,
			 struct blob_attr *msg)
{
	suspend_cancel();
	procd_shutdown(RB_AUTOBOOT);
	return 0;
}

static int system_poweroff(struct ubus_context *ctx, struct ubus_object *obj,
			   struct ubus_request_data *req, const char *method,
			   struct blob_attr *msg)
{
	suspend_cancel();
	procd_shutdown(RB_POWER_OFF);
	return 0;
}

enum {
	SUSPEND_STATE,
	__SUSPEND_MAX
};

static const struct blobmsg_policy suspend_policy[__SUSPEND_MAX] = {
	[SUSPEND_STATE] = { .name = "state", .type = BLOBMSG_TYPE_STRING },
};

static int system_suspend(struct ubus_context *ctx, struct ubus_object *obj,
			  struct ubus_request_data *req, const char *method,
			  struct blob_attr *msg)
{
	struct blob_attr *tb[__SUSPEND_MAX];
	bool start = false;
	const char *want;
	char line[256];
	char *current;
	int ret;

	blobmsg_parse(suspend_policy, __SUSPEND_MAX, tb,
		      msg ? blob_data(msg) : NULL, msg ? blob_len(msg) : 0);
	want = tb[SUSPEND_STATE] ? blobmsg_get_string(tb[SUSPEND_STATE]) : NULL;

	if (!procd_state_running())
		return UBUS_STATUS_UNKNOWN_ERROR;

	ret = suspend_state_check(line, sizeof(line), want, &current);
	if (ret)
		return ret;

	if (suspend_phase == SUSPEND_IDLE) {
		ret = suspend_prepare(obj, want, current);
		if (ret)
			return ret;
		start = true;
	}

	blob_buf_init(&b, 0);
	blobmsg_add_u32(&b, "id", suspend_id);
	ubus_send_reply(ctx, req, b.head);

	if (start)
		suspend_notify();

	return 0;
}

enum {
	WDT_FREQUENCY,
	WDT_TIMEOUT,
	WDT_MAGICCLOSE,
	WDT_STOP,
	__WDT_MAX
};

static const struct blobmsg_policy watchdog_policy[__WDT_MAX] = {
	[WDT_FREQUENCY] = { .name = "frequency", .type = BLOBMSG_TYPE_INT32 },
	[WDT_TIMEOUT] = { .name = "timeout", .type = BLOBMSG_TYPE_INT32 },
	[WDT_MAGICCLOSE] = { .name = "magicclose", .type = BLOBMSG_TYPE_BOOL },
	[WDT_STOP] = { .name = "stop", .type = BLOBMSG_TYPE_BOOL },
};

static int watchdog_set(struct ubus_context *ctx, struct ubus_object *obj,
			struct ubus_request_data *req, const char *method,
			struct blob_attr *msg)
{
	struct blob_attr *tb[__WDT_MAX];
	const char *status;

	if (!msg)
		return UBUS_STATUS_INVALID_ARGUMENT;

	blobmsg_parse(watchdog_policy, __WDT_MAX, tb, blob_data(msg), blob_len(msg));
	if (tb[WDT_FREQUENCY]) {
		unsigned int timeout = tb[WDT_TIMEOUT] ? blobmsg_get_u32(tb[WDT_TIMEOUT]) :
						watchdog_timeout(0);
		unsigned int freq = blobmsg_get_u32(tb[WDT_FREQUENCY]);

		if (freq) {
			if (freq > timeout / 2)
				freq = timeout / 2;
			watchdog_frequency(freq);
		}
	}

	if (tb[WDT_TIMEOUT]) {
		unsigned int timeout = blobmsg_get_u32(tb[WDT_TIMEOUT]);
		unsigned int frequency = watchdog_frequency(0);

		if (timeout <= frequency)
			timeout = frequency * 2;
		watchdog_timeout(timeout);
	}

	if (tb[WDT_MAGICCLOSE])
		watchdog_set_magicclose(blobmsg_get_bool(tb[WDT_MAGICCLOSE]));

	if (tb[WDT_STOP])
		watchdog_set_stopped(blobmsg_get_bool(tb[WDT_STOP]));

	if (watchdog_fd() == NULL)
		status = "offline";
	else if (watchdog_get_stopped())
		status = "stopped";
	else
		status = "running";

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "status", status);
	blobmsg_add_u32(&b, "timeout", watchdog_timeout(0));
	blobmsg_add_u32(&b, "frequency", watchdog_frequency(0));
	blobmsg_add_u8(&b, "magicclose", watchdog_get_magicclose());
	ubus_send_reply(ctx, req, b.head);

	return 0;
}

enum {
	SIGNAL_PID,
	SIGNAL_NUM,
	__SIGNAL_MAX
};

static const struct blobmsg_policy signal_policy[__SIGNAL_MAX] = {
	[SIGNAL_PID] = { .name = "pid", .type = BLOBMSG_TYPE_INT32 },
	[SIGNAL_NUM] = { .name = "signum", .type = BLOBMSG_TYPE_INT32 },
};

static int proc_signal(struct ubus_context *ctx, struct ubus_object *obj,
			struct ubus_request_data *req, const char *method,
			struct blob_attr *msg)
{
	struct blob_attr *tb[__SIGNAL_MAX];

	if (!msg)
		return UBUS_STATUS_INVALID_ARGUMENT;

	blobmsg_parse(signal_policy, __SIGNAL_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[SIGNAL_PID] || !tb[SIGNAL_NUM])
		return UBUS_STATUS_INVALID_ARGUMENT;

	kill(blobmsg_get_u32(tb[SIGNAL_PID]), blobmsg_get_u32(tb[SIGNAL_NUM]));

	return 0;
}

__attribute__((format (printf, 2, 3)))
static enum vjson_state vjson_error(char **b, const char *fmt, ...)
{
	static char buf[256] = { 0 };
	const char *pfx = "Firmware image couldn't be validated: ";
	va_list va;
	int r;

	r = snprintf(buf, sizeof(buf), "%s", pfx);
	if (r < 0) {
		*b = "vjson_error() snprintf failed";
		return VJSON_ERROR;
	}

	va_start(va, fmt);
	r = vsnprintf(buf+r, sizeof(buf)-r, fmt, va);
	if (r < 0) {
		*b = "vjson_error() vsnprintf failed";
		return VJSON_ERROR;
	}
	va_end(va);

	*b = buf;
	return VJSON_ERROR;
}

static enum vjson_state vjson_parse_token(json_tokener *tok, char *buf, ssize_t len, char **err)
{
	json_object *jsobj = NULL;

	jsobj = json_tokener_parse_ex(tok, buf, len);
	if (json_tokener_get_error(tok) == json_tokener_continue)
		return VJSON_CONTINUE;

	if (json_tokener_get_error(tok) == json_tokener_success) {
		if (json_object_get_type(jsobj) != json_type_object) {
			json_object_put(jsobj);
			return vjson_error(err, "result is not an JSON object");
		}

		blobmsg_add_object(&b, jsobj);
		json_object_put(jsobj);
		return VJSON_SUCCESS;
	}

	return vjson_error(err, "failed to parse JSON: %s (%d)",
			   json_tokener_error_desc(json_tokener_get_error(tok)),
			   json_tokener_get_error(tok));
}

static enum vjson_state vjson_parse(int fd, char **err)
{
	enum vjson_state r = VJSON_ERROR;
	size_t read_count = 0;
	char buf[64] = { 0 };
	json_tokener *tok;
	ssize_t len;
	int _errno;

	tok = json_tokener_new();
	if (!tok)
		return vjson_error(err, "json_tokener_new() failed");

	vjson_error(err, "incomplete JSON input");

	while ((len = read(fd, buf, sizeof(buf)))) {
		if (len < 0 && errno == EINTR)
			continue;

		if (len < 0) {
			_errno = errno;
			json_tokener_free(tok);
			return vjson_error(err, "read() failed: %s (%d)",
					   strerror(_errno), _errno);
		}

		read_count += len;
		r = vjson_parse_token(tok, buf, len, err);
		if (r != VJSON_CONTINUE)
			break;

		memset(buf, 0, sizeof(buf));
	}

	if (read_count == 0)
		vjson_error(err, "no JSON input");

	json_tokener_free(tok);
	return r;
}

/**
 * validate_firmware_image_call - perform validation & store result in global b
 *
 * @file: firmware image path
 */
static enum vjson_state validate_firmware_image_call(const char *file, char **err)
{
	const char *path = "/usr/libexec/validate_firmware_image";
	enum vjson_state ret = VJSON_ERROR;
	int _errno;
	int fds[2];
	int fd;

	blob_buf_init(&b, 0);
	vjson_error(err, "unhandled error");

	if (pipe(fds)) {
		_errno = errno;
		return vjson_error(err, "pipe() failed: %s (%d)",
				   strerror(_errno), _errno);
	}

	switch (fork()) {
	case -1:
		_errno = errno;

		close(fds[0]);
		close(fds[1]);

		return vjson_error(err, "fork() failed: %s (%d)",
				   strerror(_errno), _errno);
	case 0:
		/* Set stdin & stderr to /dev/null */
		fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			dup2(fd, 0);
			dup2(fd, 2);
			close(fd);
		}

		/* Set stdout to the shared pipe */
		dup2(fds[1], 1);
		close(fds[0]);
		close(fds[1]);

		execl(path, path, file, NULL);
		exit(errno);
	}

	/* Parent process */
	close(fds[1]);

	ret = vjson_parse(fds[0], err);
	close(fds[0]);

	return ret;
}

enum {
	VALIDATE_FIRMWARE_IMAGE_PATH,
	__VALIDATE_FIRMWARE_IMAGE_MAX,
};

static const struct blobmsg_policy validate_firmware_image_policy[__VALIDATE_FIRMWARE_IMAGE_MAX] = {
	[VALIDATE_FIRMWARE_IMAGE_PATH] = { .name = "path", .type = BLOBMSG_TYPE_STRING },
};

static int validate_firmware_image(struct ubus_context *ctx,
				   struct ubus_object *obj,
				   struct ubus_request_data *req,
				   const char *method, struct blob_attr *msg)
{
	struct blob_attr *tb[__VALIDATE_FIRMWARE_IMAGE_MAX];
	enum vjson_state ret = VJSON_ERROR;
	char *err;

	if (!msg)
		return UBUS_STATUS_INVALID_ARGUMENT;

	blobmsg_parse(validate_firmware_image_policy, __VALIDATE_FIRMWARE_IMAGE_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[VALIDATE_FIRMWARE_IMAGE_PATH])
		return UBUS_STATUS_INVALID_ARGUMENT;

	ret = validate_firmware_image_call(blobmsg_get_string(tb[VALIDATE_FIRMWARE_IMAGE_PATH]), &err);
	if (ret != VJSON_SUCCESS)
		return UBUS_STATUS_UNKNOWN_ERROR;

	ubus_send_reply(ctx, req, b.head);

	return UBUS_STATUS_OK;
}

enum {
	SYSUPGRADE_PATH,
	SYSUPGRADE_FORCE,
	SYSUPGRADE_BACKUP,
	SYSUPGRADE_PREFIX,
	SYSUPGRADE_COMMAND,
	SYSUPGRADE_OPTIONS,
	__SYSUPGRADE_MAX
};

static const struct blobmsg_policy sysupgrade_policy[__SYSUPGRADE_MAX] = {
	[SYSUPGRADE_PATH] = { .name = "path", .type = BLOBMSG_TYPE_STRING },
	[SYSUPGRADE_FORCE] = { .name = "force", .type = BLOBMSG_TYPE_BOOL },
	[SYSUPGRADE_BACKUP] = { .name = "backup", .type = BLOBMSG_TYPE_STRING },
	[SYSUPGRADE_PREFIX] = { .name = "prefix", .type = BLOBMSG_TYPE_STRING },
	[SYSUPGRADE_COMMAND] = { .name = "command", .type = BLOBMSG_TYPE_STRING },
	[SYSUPGRADE_OPTIONS] = { .name = "options", .type = BLOBMSG_TYPE_TABLE },
};

static void sysupgrade_error(struct ubus_context *ctx,
			     struct ubus_request_data *req,
			     const char *message)
{
	void *c;

	blob_buf_init(&b, 0);

	c = blobmsg_open_table(&b, "error");
	blobmsg_add_string(&b, "message", message);
	blobmsg_close_table(&b, c);

	ubus_send_reply(ctx, req, b.head);
}

static int sysupgrade(struct ubus_context *ctx, struct ubus_object *obj,
		      struct ubus_request_data *req, const char *method,
		      struct blob_attr *msg)
{
	enum {
		VALIDATION_VALID,
		VALIDATION_FORCEABLE,
		VALIDATION_ALLOW_BACKUP,
		__VALIDATION_MAX
	};
	static const struct blobmsg_policy validation_policy[__VALIDATION_MAX] = {
		[VALIDATION_VALID] = { .name = "valid", .type = BLOBMSG_TYPE_BOOL },
		[VALIDATION_FORCEABLE] = { .name = "forceable", .type = BLOBMSG_TYPE_BOOL },
		[VALIDATION_ALLOW_BACKUP] = { .name = "allow_backup", .type = BLOBMSG_TYPE_BOOL },
	};
	struct blob_attr *validation[__VALIDATION_MAX];
	struct blob_attr *tb[__SYSUPGRADE_MAX];
	bool valid, forceable, allow_backup;
	enum vjson_state ret = VJSON_ERROR;
	char *err;

	if (!msg)
		return UBUS_STATUS_INVALID_ARGUMENT;

	blobmsg_parse(sysupgrade_policy, __SYSUPGRADE_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[SYSUPGRADE_PATH] || !tb[SYSUPGRADE_PREFIX])
		return UBUS_STATUS_INVALID_ARGUMENT;

	ret = validate_firmware_image_call(blobmsg_get_string(tb[SYSUPGRADE_PATH]), &err);
	if (ret != VJSON_SUCCESS) {
		sysupgrade_error(ctx, req, err);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	blobmsg_parse(validation_policy, __VALIDATION_MAX, validation, blob_data(b.head), blob_len(b.head));

	if (!validation[VALIDATION_VALID] || !validation[VALIDATION_FORCEABLE] ||
	    !validation[VALIDATION_ALLOW_BACKUP]) {
		sysupgrade_error(ctx, req, "Validation script provided invalid input");
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	valid = validation[VALIDATION_VALID] && blobmsg_get_bool(validation[VALIDATION_VALID]);
	forceable = validation[VALIDATION_FORCEABLE] && blobmsg_get_bool(validation[VALIDATION_FORCEABLE]);
	allow_backup = validation[VALIDATION_ALLOW_BACKUP] && blobmsg_get_bool(validation[VALIDATION_ALLOW_BACKUP]);

	if (!valid) {
		if (!forceable) {
			sysupgrade_error(ctx, req, "Firmware image is broken and cannot be installed");
			return UBUS_STATUS_NOT_SUPPORTED;
		} else if (!tb[SYSUPGRADE_FORCE] || !blobmsg_get_bool(tb[SYSUPGRADE_FORCE])) {
			sysupgrade_error(ctx, req, "Firmware image is invalid");
			return UBUS_STATUS_NOT_SUPPORTED;
		}
	} else if (!allow_backup && tb[SYSUPGRADE_BACKUP]) {
		sysupgrade_error(ctx, req, "Firmware image doesn't allow preserving a backup");
		return UBUS_STATUS_NOT_SUPPORTED;
	}

	service_stop_all();

	sysupgrade_exec_upgraded(blobmsg_get_string(tb[SYSUPGRADE_PREFIX]),
				 blobmsg_get_string(tb[SYSUPGRADE_PATH]),
				 tb[SYSUPGRADE_BACKUP] ? blobmsg_get_string(tb[SYSUPGRADE_BACKUP]) : NULL,
				 tb[SYSUPGRADE_COMMAND] ? blobmsg_get_string(tb[SYSUPGRADE_COMMAND]) : NULL,
				 tb[SYSUPGRADE_OPTIONS]);

	/* sysupgrade_exec_upgraded() will never return unless something has gone wrong */
	return UBUS_STATUS_UNKNOWN_ERROR;
}

static void
procd_subscribe_cb(struct ubus_context *ctx, struct ubus_object *obj)
{
	notify = obj->has_subscribers;
}


static const struct ubus_method system_methods[] = {
	UBUS_METHOD_NOARG("board", system_board),
	UBUS_METHOD_NOARG("info",  system_info),
	UBUS_METHOD_NOARG("reboot", system_reboot),
	UBUS_METHOD_NOARG("poweroff", system_poweroff),
	UBUS_METHOD("suspend", system_suspend, suspend_policy),
	UBUS_METHOD("watchdog", watchdog_set, watchdog_policy),
	UBUS_METHOD("signal", proc_signal, signal_policy),
	UBUS_METHOD("validate_firmware_image", validate_firmware_image, validate_firmware_image_policy),
	UBUS_METHOD("sysupgrade", sysupgrade, sysupgrade_policy),
};

static struct ubus_object_type system_object_type =
	UBUS_OBJECT_TYPE("system", system_methods);

static struct ubus_object system_object = {
	.name = "system",
	.type = &system_object_type,
	.methods = system_methods,
	.n_methods = ARRAY_SIZE(system_methods),
	.subscribe_cb = procd_subscribe_cb,
};

void
procd_bcast_event(char *event, struct blob_attr *msg)
{
	int ret;

	if (!notify)
		return;

	ret = ubus_notify(_ctx, &system_object, event, msg, -1);
	if (ret)
		fprintf(stderr, "Failed to notify log: %s\n", ubus_strerror(ret));
}

void ubus_init_system(struct ubus_context *ctx)
{
	int ret;

	_ctx = ctx;

	initramfs = !!getenv("INITRAMFS");
	if (initramfs)
		unsetenv("INITRAMFS");

	ret = ubus_add_object(ctx, &system_object);
	if (ret)
		ERROR("Failed to add object: %s\n", ubus_strerror(ret));
}
