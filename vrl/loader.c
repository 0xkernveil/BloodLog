// Typed, versioned interface to the optional Rust library. Blood's local
// packages call named C functions. They never hold function pointers.
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    void *plan;
    void (*destroy)(void *);
    void *(*scratch)(void);
    void (*release)(void *);
    int32_t (*compile)(void *, void *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t);
    int32_t (*apply)(const void *, void *, const uint8_t *, size_t);
    int32_t (*detect)(const void *, void *, const uint8_t *, size_t);
    size_t (*read)(const void *, uint8_t *, size_t);
} Module;

_Static_assert(sizeof(uintptr_t) == sizeof(uint64_t), "BloodLog requires a 64-bit target");

// Keep the image resident until exit. Rust TLS destructors may still be
// registered on worker threads after their last partition has completed.
int32_t bl_vrl_open(const char *path, const uint8_t *tz, size_t len, uintptr_t *out) {
    if (!path || path[0] != '/') return 1;
    void *image = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!image) return 1;
    void *(*create)(const uint8_t *, size_t) = dlsym(image, "bloodlog_vrl_v1_new");
    Module m = {
        .destroy = dlsym(image, "bloodlog_vrl_v1_free"),
        .scratch = dlsym(image, "bloodlog_vrl_v1_scratch"),
        .release = dlsym(image, "bloodlog_vrl_v1_release"),
        .compile = dlsym(image, "bloodlog_vrl_v1_compile"),
        .apply = dlsym(image, "bloodlog_vrl_v1_apply"),
        .detect = dlsym(image, "bloodlog_vrl_v1_detect"),
        .read = dlsym(image, "bloodlog_vrl_v1_read"),
    };
    if (!create || !m.destroy || !m.scratch || !m.release || !m.compile || !m.apply || !m.detect || !m.read)
        return 2;
    Module *module = malloc(sizeof(*module));
    if (!module) return 4;
    m.plan = create(tz, len);
    if (!m.plan) {
        free(module);
        return 3;
    }
    *module = m;
    *out = (uintptr_t)module;
    return 0;
}

void bl_vrl_close(uintptr_t handle) {
    Module *m = (Module *)handle;
    m->destroy(m->plan);
    free(m);
}

uintptr_t bl_vrl_scratch(uintptr_t handle) {
    return (uintptr_t)((const Module *)handle)->scratch();
}

void bl_vrl_release(uintptr_t handle, uintptr_t work) {
    ((const Module *)handle)->release((void *)work);
}

int32_t bl_vrl_compile(uintptr_t handle, uintptr_t work, const uint8_t *name, size_t n,
                       const uint8_t *source, size_t len, uint8_t mode) {
    const Module *m = (const Module *)handle;
    return m->compile(m->plan, (void *)work, name, n, source, len, mode);
}

int32_t bl_vrl_apply(uintptr_t handle, uintptr_t work, const uint8_t *data, size_t len) {
    const Module *m = (const Module *)handle;
    return m->apply(m->plan, (void *)work, data, len);
}

size_t bl_vrl_read(uintptr_t handle, uintptr_t work, uint8_t *dst, size_t capacity) {
    return ((const Module *)handle)->read((const void *)work, dst, capacity);
}

int32_t bl_vrl_detect(uintptr_t handle, uintptr_t work, const uint8_t *data, size_t len) {
    const Module *m = (const Module *)handle;
    return m->detect(m->plan, (void *)work, data, len);
}
