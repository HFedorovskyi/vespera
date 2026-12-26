#include "sn_rebind.h"

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_region.h>
#include <stdbool.h>
#include <string.h>

static uintptr_t strip_ptr(uintptr_t p) {
    return p & 0x0000007fffffffffULL;
}

static bool write_slot_ptr(uintptr_t slot_addr, uintptr_t new_val) {
    uintptr_t *cell = (uintptr_t *)slot_addr;
    if (strip_ptr(*cell) == strip_ptr(new_val)) return false;

    vm_address_t page = (vm_address_t)(slot_addr & ~(uintptr_t)0x3fffULL);
    vm_size_t psz = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    bool need_prot = true;
    if (vm_region_64(mach_task_self(), &page, &psz, VM_REGION_BASIC_INFO_64,
                     (vm_region_info_t)&info, &cnt, &obj) == KERN_SUCCESS) {
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (info.protection & VM_PROT_WRITE) need_prot = false;
    }

    if (need_prot) {
        if (vm_protect(mach_task_self(), (vm_address_t)slot_addr, sizeof(uintptr_t),
                       FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
            return false;
        }
    }
    *cell = new_val;
    if (need_prot) {
        vm_protect(mach_task_self(), (vm_address_t)slot_addr, sizeof(uintptr_t),
                   FALSE, VM_PROT_READ);
    }
    return true;
}

static bool section_is_ptr_table(const struct section_64 *sec) {
    uint32_t stype = sec->flags & SECTION_TYPE;
    if (stype == S_LAZY_SYMBOL_POINTERS || stype == S_NON_LAZY_SYMBOL_POINTERS) {
        return true;
    }
    if (strncmp(sec->sectname, "__got", 5) == 0 ||
        strncmp(sec->sectname, "__auth_got", 10) == 0 ||
        strncmp(sec->sectname, "__la_symbol_ptr", 15) == 0 ||
        strncmp(sec->sectname, "__nl_symbol_ptr", 15) == 0) {
        return true;
    }
    return false;
}

static void rebind_single_image(const struct mach_header_64 *mh,
                                intptr_t slide,
                                const sn_rebind_pair_t *pairs,
                                size_t count) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const uint8_t *lc = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *cmd = (const struct load_command *)lc;
        if (cmd->cmdsize == 0) break;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__DATA") == 0 ||
                strcmp(seg->segname, "__DATA_CONST") == 0 ||
                strcmp(seg->segname, "__AUTH_CONST") == 0) {
                const struct section_64 *secs = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    if (!section_is_ptr_table(&secs[s]) || secs[s].size < sizeof(uintptr_t)) {
                        continue;
                    }
                    uintptr_t start = (uintptr_t)secs[s].addr + (uintptr_t)slide;
                    size_t n = (size_t)secs[s].size / sizeof(uintptr_t);
                    const uintptr_t *slots = (const uintptr_t *)start;
                    for (size_t k = 0; k < n; k++) {
                        uintptr_t cur = strip_ptr(slots[k]);
                        if (cur == 0) continue;
                        for (size_t p = 0; p < count; p++) {
                            if (!pairs[p].orig_addr || !pairs[p].replacement) continue;
                            if (cur == strip_ptr((uintptr_t)pairs[p].orig_addr)) {
                                write_slot_ptr(start + k * sizeof(uintptr_t), (uintptr_t)pairs[p].replacement);
                                break;
                            }
                        }
                    }
                }
            }
        }
        lc += cmd->cmdsize;
    }
}

void sn_rebind_app_images(const sn_rebind_pair_t *pairs, size_t count, uintptr_t skip_image_addr) {
    if (!pairs || count == 0) return;
    uint32_t icnt = _dyld_image_count();
    for (uint32_t i = 0; i < icnt; i++) {
        const struct mach_header *hdr = _dyld_get_image_header(i);
        const char *name = _dyld_get_image_name(i);
        if (!hdr || !name) continue;
        if ((uintptr_t)hdr == strip_ptr(skip_image_addr)) continue;
        if (!strstr(name, "/Bundle/Application/")) continue;
        if (strstr(name, "Vespera")) continue;
        rebind_single_image((const struct mach_header_64 *)hdr,
                            _dyld_get_image_vmaddr_slide(i),
                            pairs, count);
    }
}
