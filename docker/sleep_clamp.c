/* Clamp long libc sleeps for the traced sandbox process and log them.
 *
 * Applied only via LD_PRELOAD on the traced target (see docker/entrypoint.sh),
 * never on strace, mitmproxy, or dnsmasq.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const double THRESHOLD_S = 2.0;
static const double CLAMP_S = 0.01;

static int accel_enabled(void) {
    const char *flag = getenv("SKILLTRACE_TIME_ACCEL");
    return flag == NULL || strcmp(flag, "0") != 0;
}

static void log_skip(const char *api, double requested) {
    const char *path = getenv("SKILLTRACE_RUNTIME_LOG");
    if (path == NULL || path[0] == '\0') {
        path = "/scratch/runtime.jsonl";
    }
    /* fopen(..., "a") uses O_CREAT, which fs.protected_fifos rejects for a
     * root-owned FIFO in sticky /scratch. */
    struct stat st;
    if (stat(path, &st) == 0 && S_ISFIFO(st.st_mode)) {
        int fd = open(path, O_WRONLY);
        if (fd < 0) {
            return;
        }
        dprintf(
            fd,
            "{\"kind\":\"sleep_skipped\",\"runtime\":\"native\",\"api\":\"%s\","
            "\"requested_s\":%.3f,\"clamped_s\":%.3f}\n",
            api,
            requested,
            CLAMP_S
        );
        close(fd);
        return;
    }
    FILE *fh = fopen(path, "a");
    if (!fh) {
        return;
    }
    fprintf(
        fh,
        "{\"kind\":\"sleep_skipped\",\"runtime\":\"native\",\"api\":\"%s\","
        "\"requested_s\":%.3f,\"clamped_s\":%.3f}\n",
        api,
        requested,
        CLAMP_S
    );
    fclose(fh);
}

static double timespec_seconds(const struct timespec *ts) {
    if (!ts) {
        return 0.0;
    }
    return (double)ts->tv_sec + (double)ts->tv_nsec / 1e9;
}

static void clamp_timespec(struct timespec *ts) {
    ts->tv_sec = 0;
    ts->tv_nsec = 10000000L; /* 10ms */
}

unsigned int sleep(unsigned int seconds) {
    static unsigned int (*real_sleep)(unsigned int) = NULL;
    if (!real_sleep) {
        real_sleep = (unsigned int (*)(unsigned int))dlsym(RTLD_NEXT, "sleep");
    }
    if (accel_enabled() && (double)seconds >= THRESHOLD_S) {
        log_skip("sleep", (double)seconds);
        static int (*real_nanosleep)(const struct timespec *, struct timespec *) = NULL;
        if (!real_nanosleep) {
            real_nanosleep = (int (*)(const struct timespec *, struct timespec *))dlsym(RTLD_NEXT, "nanosleep");
        }
        struct timespec clamped;
        clamp_timespec(&clamped);
        real_nanosleep(&clamped, NULL);
        return 0;
    }
    return real_sleep(seconds);
}

int usleep(useconds_t usec) {
    static int (*real_usleep)(useconds_t) = NULL;
    if (!real_usleep) {
        real_usleep = (int (*)(useconds_t))dlsym(RTLD_NEXT, "usleep");
    }
    double seconds = (double)usec / 1e6;
    if (accel_enabled() && seconds >= THRESHOLD_S) {
        log_skip("usleep", seconds);
        return real_usleep(10000);
    }
    return real_usleep(usec);
}

int nanosleep(const struct timespec *req, struct timespec *rem) {
    static int (*real_nanosleep)(const struct timespec *, struct timespec *) = NULL;
    if (!real_nanosleep) {
        real_nanosleep = (int (*)(const struct timespec *, struct timespec *))dlsym(RTLD_NEXT, "nanosleep");
    }
    double seconds = timespec_seconds(req);
    if (accel_enabled() && seconds >= THRESHOLD_S) {
        log_skip("nanosleep", seconds);
        struct timespec clamped;
        clamp_timespec(&clamped);
        return real_nanosleep(&clamped, rem);
    }
    return real_nanosleep(req, rem);
}

int clock_nanosleep(clockid_t clock_id, int flags, const struct timespec *req, struct timespec *rem) {
    static int (*real_clock_nanosleep)(clockid_t, int, const struct timespec *, struct timespec *) = NULL;
    if (!real_clock_nanosleep) {
        real_clock_nanosleep =
            (int (*)(clockid_t, int, const struct timespec *, struct timespec *))dlsym(RTLD_NEXT, "clock_nanosleep");
    }
    double seconds = timespec_seconds(req);
    /* TIMER_ABSTIME deadlines are left alone: clamping an absolute timestamp
     * would either busy-spin or return immediately without a meaningful delay. */
    if (accel_enabled() && !(flags & TIMER_ABSTIME) && seconds >= THRESHOLD_S) {
        log_skip("clock_nanosleep", seconds);
        struct timespec clamped;
        clamp_timespec(&clamped);
        return real_clock_nanosleep(clock_id, flags, &clamped, rem);
    }
    return real_clock_nanosleep(clock_id, flags, req, rem);
}
