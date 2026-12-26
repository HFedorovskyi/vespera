#ifndef SN_REBIND_H
#define SN_REBIND_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *name;
    void *orig_addr;
    void *replacement;
} sn_rebind_pair_t;

void sn_rebind_app_images(const sn_rebind_pair_t *pairs, size_t count, uintptr_t skip_image_addr);

#ifdef __cplusplus
}
#endif

#endif /* SN_REBIND_H */
