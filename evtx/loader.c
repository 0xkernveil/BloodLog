// The parser owns its Rust worker pool. Keep one library reference resident
// until exit so thread-local destructors never point at an unloaded image.
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

_Static_assert(sizeof(uintptr_t) == sizeof(uint64_t), "BloodLog requires a 64-bit target");

typedef struct {
    void *(*open)(const char *, uint64_t);
    int32_t (*read)(void *, uint8_t *, size_t, size_t *);
    void (*destroy)(void *);
} EvtxApi;

static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
static EvtxApi api;

static int load(const char *path) {
    if (api.open) return 0;
    void *image = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!image) return 1;
    EvtxApi candidate = {
        .open = dlsym(image, "bloodlog_evtx_v1_open"),
        .read = dlsym(image, "bloodlog_evtx_v1_read"),
        .destroy = dlsym(image, "bloodlog_evtx_v1_free"),
    };
    if (!candidate.open || !candidate.read || !candidate.destroy) {
        dlclose(image);
        return 2;
    }
    api = candidate;
    return 0;
}

int32_t bl_evtx_open(const char *library, const char *path, uint64_t jobs, uintptr_t *out) {
    if (!library || library[0] != '/' || !path || !out) return 1;
    pthread_mutex_lock(&init_lock);
    int rc = load(library);
    pthread_mutex_unlock(&init_lock);
    if (rc) return rc;
    *out = (uintptr_t)api.open(path, jobs);
    return *out ? 0 : 3;
}

int32_t bl_evtx_read(uintptr_t handle, uint8_t *dst, size_t capacity, size_t *written) {
    return api.read((void *)handle, dst, capacity, written);
}

void bl_evtx_close(uintptr_t handle) {
    api.destroy((void *)handle);
}
